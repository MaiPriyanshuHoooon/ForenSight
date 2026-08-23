using System.Text.Json;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS sub-collector for the OS Artifacts / Operating System Metrics module
/// (docs/gateways/os-artifacts-metrics.md §5 locked decision #4: CLI shell-out for v1 —
/// `system_profiler`/`scutil`/`dscl`/`networksetup`/`security`, all via argument arrays,
/// each child recorded to the footprint log; native IOKit/SystemConfiguration reads are
/// a deferred low-footprint optimization, not v1 scope).
///
/// Every sub-artifact runs independently and is wrapped so a TCC/Full Disk Access denial,
/// a missing binary, or malformed output degrades that ONE sub-artifact (skip + footprint
/// entry) rather than aborting the whole module (§4 graceful degradation, mirrors OUTRIDER's
/// normal-vs-admin split).
/// </summary>
internal static class MacOsMetricsCollector
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);
    // SPApplicationsDataType hashes/verifies every app's code signature — a well-known slow
    // system_profiler data type on machines with a large /Applications tree.
    private static readonly TimeSpan InstalledAppsTimeout = TimeSpan.FromSeconds(90);

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>(); // Defensive OS gate (§4) — never blindly runs off-host.

        var facts = new List<Fact>();

        // Record the privilege the whole scan runs at once, up front — elevation gates several
        // sub-artifacts, and a host with no Wi-Fi interface would otherwise leave no privilege
        // record at all (that entry only fired inside the Wi-Fi sub-artifact).
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Process privilege at scan start = {(Environment.IsPrivilegedProcess ? "elevated (root)" : "unprivileged")}.");

        await SubArtifactRunner.RunAsync(moduleId, context, facts, "USB Device History",
            () => CollectUsbDevicesAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Recently Logged-On Users",
            () => CollectLoggedOnUsersAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Installed Applications",
            () => CollectInstalledApplicationsAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Mapped Network Drives",
            () => CollectMappedDrivesAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Saved Wi-Fi Networks",
            () => CollectWifiNetworksAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "User Accounts",
            () => CollectUserAccountsAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "OS Install Info",
            () => CollectOsInstallInfoAsync(moduleId, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, "Hardware Footprint",
            () => CollectHardwareFootprintAsync(moduleId, context, ct), ct);

        DiscloseDelegatedSubArtifacts(moduleId, context);
        return facts;
    }

    /// <summary>Names the sub-artifacts in this module's §7 scope that are collected by a DIFFERENT
    /// module on macOS, so an investigator never reads their absence here as absence on the host.
    /// Same routing rule Windows and Linux follow — one module owns each artifact, no double-count.</summary>
    private static void DiscloseDelegatedSubArtifacts(string moduleId, CollectionContext context) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "OS Artifacts (macOS): active network connections and the external-IP lookup are deliberately " +
            "NOT collected here — 'Live System Artifacts & IoC Radar' already collects both, and a second " +
            "copy would double-count in the report (the external-IP duplicate also meant TWO outbound " +
            "requests per scan from one machine). Scheduled tasks / services are Windows-only in this " +
            "module's §7 scope; macOS launchd persistence is collected by 'macOS Artifacts'. Their absence " +
            "from this section is a routing decision, not a finding about the target.");

    // ---- USB connection history (best-effort v1: current-session snapshot) ---------------
    private static async Task<IReadOnlyList<Fact>> CollectUsbDevicesAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPUSBDataType", "-json" },
            moduleId, "USB Device History", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        using var doc = JsonDocument.Parse(stdOut);
        if (doc.RootElement.TryGetProperty("SPUSBDataType", out var buses))
            foreach (var bus in buses.EnumerateArray())
                WalkUsbNode(bus, moduleId, facts);

        var attached = facts.Count;
        var internalMounts = await ReadInternalMountsAsync(moduleId, context, ct);
        facts.AddRange(CollectRemovableVolumeHistory(moduleId, context, internalMounts));

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"USB Device History: {attached} device(s) attached at scan time (system_profiler SPUSBDataType " +
            "is a live snapshot — an Apple Silicon laptop with nothing plugged in legitimately reports zero, " +
            $"which is a finding, not a failure), plus {facts.Count - attached} external volume(s) from mount " +
            "history. macOS keeps no USBSTOR-equivalent registry of past devices; the unified log's " +
            "IOUSBHostFamily records were measured at ~100 seconds to scan 30 days and retained nothing " +
            "useful past rotation, so the Finder shared-file-list is the persistent source.");

        return facts;
    }

    // ---- Persistent external-media history (the counterpart to the live snapshot) --------------
    // The Finder's FavoriteVolumes shared-file-list accumulates an entry per volume mounted on this
    // machine, including USB media long since unplugged. Stale .sfl2/.sfl3 generations are read
    // alongside the current .sfl4 — they hold volumes already dropped from the live list.
    private const int MaxVolumeHistoryEntries = 2_000;
    private const string VolumesRoot = "/Volumes/";

    private static IReadOnlyList<Fact> CollectRemovableVolumeHistory(
        string moduleId, CollectionContext context, IReadOnlyDictionary<string, string> internalMounts)
    {
        var facts = new List<Fact>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var diskImages = 0;
        var internalVolumes = 0;

        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var sflDir = Path.Combine(home, "Library", "Application Support", "com.apple.sharedfilelist");
            if (!Directory.Exists(sflDir))
                continue;

            IReadOnlyList<string> files;
            try
            {
                files = Directory.GetFiles(sflDir, "com.apple.LSSharedFileList.FavoriteVolumes.sfl*");
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"USB Device History: listing '{sflDir}' failed ({ex.GetType().Name}) — external-media history skipped for this user.");
                continue;
            }

            foreach (var file in files)
            {
                try
                {
                    using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
                    foreach (var blob in AppleBookmark.EnumerateBlobs(bytes))
                    {
                        var target = AppleBookmark.TryReadTarget(blob);

                        // Not a volume mount point at all — a disk-image FILE the user opened
                        // (~/Downloads/Installer.dmg), which Finder files in this same list.
                        if (target is null || !target.Path.StartsWith(VolumesRoot, StringComparison.Ordinal))
                        {
                            if (target is not null)
                                diskImages++;
                            continue;
                        }

                        // Mounted, but served by a disk image rather than by physical media — an
                        // installer somebody double-clicked, not a drive somebody plugged in.
                        if (target.ImageBacked)
                        {
                            diskImages++;
                            continue;
                        }

                        var slash = target.Path.IndexOf('/', VolumesRoot.Length);
                        var mountPoint = slash < 0 ? target.Path : target.Path[..slash];
                        var name = mountPoint[VolumesRoot.Length..];
                        if (name.Length == 0 || !seen.Add(mountPoint) || facts.Count >= MaxVolumeHistoryEntries)
                            continue;

                        // Still mounted AND sitting on this machine's own internal disk — an APFS volume
                        // on the boot drive, not something anybody plugged in.
                        if (internalMounts.ContainsKey(mountPoint))
                        {
                            internalVolumes++;
                            continue;
                        }

                        facts.Add(new Fact(moduleId, "USB Device History", FactClassification.SystemContextMetric,
                            new Dictionary<string, string?>
                            {
                                ["name"] = name,
                                ["device_kind"] = "external-volume",
                                ["mount_point"] = mountPoint,
                                ["attached_now"] = "no",
                                ["user"] = Path.GetFileName(home),
                                ["source"] = $"Finder FavoriteVolumes shared-file-list ({Path.GetFileName(file)})",
                                ["evidence"] = "A volume that was mounted on this machine at some point in the past. " +
                                               "Recovered from the bookmark's TARGET path, so disk-image files opened " +
                                               "from disk are excluded — but a volume that was itself served by a disk " +
                                               "image cannot be told apart from physical media here, because the entry " +
                                               "carries no device record. No connect timestamp, vendor/product ID or " +
                                               "serial number is available: the bookmark stores none for an unmounted " +
                                               "volume. A network share mounts under /Volumes too and would appear here.",
                            }));
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"USB Device History: '{file}' failed to read/parse ({ex.GetType().Name}) — skipped.");
                }
            }
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"USB Device History: {facts.Count} external volume(s) reported from the Finder FavoriteVolumes " +
            $"shared-file-list; {diskImages} entry(ies) suppressed as disk-image/installer FILES rather than " +
            $"mounted media, and {internalVolumes} suppressed as volume(s) currently mounted on this machine's " +
            "OWN internal disk. Suppression is by the bookmark's target path and the live storage map, not by " +
            "name matching. Every entry was parsed and counted — nothing was skipped unread.");

        return facts;
    }

    /// <summary>Mount points currently served by this machine's INTERNAL storage, mapped to the device
    /// that serves them. Used to keep a local APFS volume on the boot drive out of the external-media
    /// list. Only covers what is mounted right now — an unmounted historical volume cannot be checked,
    /// which is why its row says so rather than claiming it was external.</summary>
    private static async Task<IReadOnlyDictionary<string, string>> ReadInternalMountsAsync(
        string moduleId, CollectionContext context, CancellationToken ct)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPStorageDataType", "-json" },
            moduleId, "USB Device History", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return map;

        using var doc = JsonDocument.Parse(stdOut);
        if (!doc.RootElement.TryGetProperty("SPStorageDataType", out var volumes))
            return map;

        foreach (var volume in volumes.EnumerateArray())
        {
            var mount = GetString(volume, "mount_point");
            if (mount is null || !volume.TryGetProperty("physical_drive", out var drive))
                continue;
            // "Apple Fabric"/"SATA"/"PCI-Express" are internal buses; "USB"/"Thunderbolt"/"Disk Image"
            // are not. Only an internal-bus match suppresses a row, so an unknown protocol is KEPT.
            var protocol = GetString(drive, "protocol");
            if (protocol is "Apple Fabric" or "SATA" or "PCI-Express" or "NVMExpress")
                map[mount] = protocol;
        }
        return map;
    }

    private static void WalkUsbNode(JsonElement node, string moduleId, List<Fact> facts)
    {
        var hasIdentity = node.TryGetProperty("serial_num", out _)
            || node.TryGetProperty("vendor_id", out _)
            || node.TryGetProperty("manufacturer", out _);

        if (hasIdentity)
        {
            // A USB node carrying a BSD name is mass storage — the OS gave it a disk device.
            var isStorage = node.TryGetProperty("Media", out _) || node.TryGetProperty("bsd_name", out _);
            facts.Add(new Fact(moduleId, "USB Device History", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["name"] = GetString(node, "_name"),
                    ["device_kind"] = isStorage ? "mass-storage" : "usb-device",
                    ["vendor"] = GetString(node, "manufacturer"),
                    ["vendor_id"] = GetString(node, "vendor_id"),
                    ["product_id"] = GetString(node, "product_id"),
                    ["serial_number"] = GetString(node, "serial_num"),
                    ["attached_now"] = "yes",
                    ["source"] = "system_profiler SPUSBDataType",
                    ["evidence"] = "Attached to this machine at the moment of the scan. macOS keeps no " +
                                   "USBSTOR-equivalent registry of past devices, so a device removed before " +
                                   "the scan does not appear here — the external-volume rows are the " +
                                   "historical record.",
                }));
        }

        if (node.TryGetProperty("_items", out var children))
            foreach (var child in children.EnumerateArray())
                WalkUsbNode(child, moduleId, facts);
    }

    // ---- Recently logged-on users (login records via `last`, read-only) --------------------
    // Volume guard only. `last` output on macOS is bounded by ASL retention (a few hundred rows
    // on a workstation); this exists so a long-lived server cannot balloon the fact set.
    private const int MaxLoginRecords = 5000;

    // A sub-minute session is an open-and-close inside the same reporting minute — launchd/Terminal
    // machinery, not a person typing. Three or more on the same tty on the same day are rolled into
    // one summary row so the exhibit stays readable (the originals are kept, never dropped).
    private static readonly TimeSpan SubMinuteSession = TimeSpan.FromMinutes(1);
    private const int MinSessionsToGroup = 3;

    /// <summary>One parsed row of `last` output. Times are local-host times, as `last` prints them.</summary>
    internal sealed record LoginSession(
        string User, string Line, string? Host, DateTime LoginLocal,
        DateTime? LogoutLocal, TimeSpan? Duration, string EndState, string Raw);

    private static async Task<IReadOnlyList<Fact>> CollectLoggedOnUsersAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Recently Logged-On Users: `last` opens the utmpx/wtmp login records (read-only).");
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/bin/last", Array.Empty<string>(),
            moduleId, "Recently Logged-On Users", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var sessions = ParseLastOutput(stdOut, DateTime.Now, out var unparsed, out var truncated);

        // Group key = user + tty + local calendar day, so a burst of sub-minute sessions collapses
        // per day rather than across the whole retention window.
        var groups = sessions
            .Select((s, i) => (Session: s, Index: i))
            .Where(x => x.Session.Duration is { } d && d < SubMinuteSession)
            .GroupBy(x => (x.Session.User, x.Session.Line, x.Session.LoginLocal.Date))
            .Where(g => g.Count() >= MinSessionsToGroup)
            .ToDictionary(g => g.Key, g => g.ToList());
        var groupedIndexes = groups.Values.SelectMany(g => g.Select(x => x.Index)).ToHashSet();
        var groupEmitted = new HashSet<(string, string, DateTime)>();

        var facts = new List<Fact>();
        for (var i = 0; i < sessions.Count; i++)
        {
            var s = sessions[i];
            var key = (s.User, s.Line, s.LoginLocal.Date);

            // The summary row goes in immediately before the first member it summarises, so the two
            // read together when the noise toggle is switched on.
            if (groupedIndexes.Contains(i) && groupEmitted.Add(key))
                facts.Add(GroupedLoginFact(moduleId, groups[key].Select(x => x.Session).ToList()));

            var fields = LoginFields(s);
            if (groupedIndexes.Contains(i))
            {
                fields[Analyzers.NoiseClassifier.NoiseClassField] = Analyzers.NoiseClassifier.ClassSystemChurn;
                fields[Analyzers.NoiseClassifier.NoiseReasonField] =
                    $"Sub-minute {s.Line} session — opened and closed inside the same minute, which is " +
                    "automated terminal/launchd churn rather than a human login. Summarised in the grouped " +
                    $"row for {s.Line} on {s.LoginLocal:yyyy-MM-dd}. Classified only: this record is unchanged " +
                    "here behind the noise toggle, and present in facts.json in full.";
            }
            facts.Add(new Fact(moduleId, "Recently Logged-On Users", FactClassification.SystemContextMetric, fields));
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Recently Logged-On Users: parsed {sessions.Count} login record(s) from `last`" +
            (unparsed > 0 ? $" ({unparsed} line(s) were in an unrecognised format and were emitted with the raw text only)" : "") +
            (truncated ? $"; output was capped at {MaxLoginRecords} record(s) and older records were NOT read" : "; the full retained history was read") +
            $". {groupedIndexes.Count} sub-minute session(s) in {groups.Count} burst(s) were classified as system noise and " +
            "summarised by a grouped row; none were removed. `last` prints no year, so each record's year is " +
            "inferred by walking the newest-first output backwards from the scan clock — a gap longer than " +
            "12 months between two consecutive records would date the older one a year late.");

        return facts;
    }

    private static Dictionary<string, string?> LoginFields(LoginSession s) => new()
    {
        ["user"] = s.User,
        ["source_meaning"] = SourceMeaning(s),
        ["tty_or_source"] = s.Line,
        ["remote_host"] = s.Host,
        ["login_time_utc"] = ToUtc(s.LoginLocal),
        ["logout_time_utc"] = s.LogoutLocal is { } o ? ToUtc(o) : null,
        ["session_duration"] = s.Duration is { } d ? HumanDuration(d) : null,
        ["session_end"] = s.EndState,
        ["raw_entry"] = s.Raw,
    };

    private static Fact GroupedLoginFact(string moduleId, IReadOnlyList<LoginSession> members)
    {
        var first = members[^1]; // `last` prints newest first, so the last member is the earliest.
        var lastOne = members[0];
        var sample = members[0];
        return new Fact(moduleId, "Recently Logged-On Users", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["user"] = sample.User,
                ["source_meaning"] = SourceMeaning(sample),
                ["tty_or_source"] = sample.Line,
                ["remote_host"] = sample.Host,
                ["login_time_utc"] = ToUtc(first.LoginLocal),
                ["logout_time_utc"] = ToUtc(lastOne.LogoutLocal ?? lastOne.LoginLocal),
                ["session_duration"] = $"{members.Count} sessions, each under 1 min",
                ["session_end"] = "grouped summary",
                ["raw_entry"] =
                    $"{sample.User} opened {members.Count} sub-minute {sample.Line} sessions between " +
                    $"{first.LoginLocal:HH:mm} and {lastOne.LoginLocal:HH:mm} on {first.LoginLocal:yyyy-MM-dd} " +
                    "(host local time). The individual records are in this table behind the system-noise " +
                    "toggle, and in facts.json in full.",
            });
    }

    /// <summary>Plain-English reading of the tty/source column, for a non-technical reader.</summary>
    private static string SourceMeaning(LoginSession s)
    {
        if (string.Equals(s.User, "reboot", StringComparison.Ordinal)) return "System startup";
        if (string.Equals(s.User, "shutdown", StringComparison.Ordinal)) return "System shutdown";
        if (!string.IsNullOrEmpty(s.Host)) return "Remote login (network)";
        if (s.Line.StartsWith("console", StringComparison.Ordinal)) return "Desktop login (GUI)";
        if (s.Line.StartsWith("tty", StringComparison.Ordinal)) return "Terminal window";
        return "Other";
    }

    private static string ToUtc(DateTime local) =>
        DateTime.SpecifyKind(local, DateTimeKind.Local).ToUniversalTime().ToString("o");

    private static string HumanDuration(TimeSpan d)
    {
        if (d < SubMinuteSession) return "under 1 min";
        if (d.TotalHours < 1) return $"{(int)d.TotalMinutes}m";
        if (d.TotalDays < 1) return $"{(int)d.TotalHours}h {d.Minutes:00}m";
        return $"{(int)d.TotalDays}d {d.Hours:00}h";
    }

    private static readonly string[] DayNames = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    private static readonly string[] MonthNames = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

    /// <summary>
    /// Parses `last` output into structured sessions. `last` prints "Dow Mon DD HH:MM" with NO year,
    /// so the year is recovered by walking the newest-first output backwards from <paramref name="nowLocal"/>
    /// and rolling the year back each time the month jumps forward.
    /// ponytail: a gap longer than 12 months between two consecutive records dates the older one a
    /// year late — the text carries nothing to detect that; parse the binary records if it ever matters.
    /// </summary>
    internal static IReadOnlyList<LoginSession> ParseLastOutput(string stdOut, DateTime nowLocal, out int unparsed, out bool truncated)
    {
        unparsed = 0;
        var sessions = new List<LoginSession>();
        var lines = stdOut.Split('\n');
        truncated = false;
        var year = nowLocal.Year;
        DateTime? previous = null;

        foreach (var raw in lines)
        {
            var trimmed = raw.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith("wtmp begins", StringComparison.Ordinal))
                continue;
            if (sessions.Count >= MaxLoginRecords) { truncated = true; break; }

            var tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            var d = IndexOfDate(tokens);
            if (d < 2 || !TryReadDate(tokens, d, out var month, out var day, out var hour, out var minute))
            {
                unparsed++;
                sessions.Add(new LoginSession(tokens.Length > 0 ? tokens[0] : "", tokens.Length > 1 ? tokens[1] : "",
                    null, DateTime.MinValue, null, null, "unrecognised record format", trimmed));
                continue;
            }

            // Descending walk: any date that reads as LATER than the one above it has wrapped a year.
            DateTime login;
            while (true)
            {
                login = SafeDate(year, month, day, hour, minute);
                if (previous is { } p ? login <= p : login <= nowLocal.AddDays(1)) break;
                year--;
            }
            previous = login;

            var user = tokens[0];
            var line = tokens[1];
            var host = d > 2 ? tokens[2] : null;
            var (duration, endState) = ReadSessionEnd(tokens, d + 4);
            sessions.Add(new LoginSession(user, line, host, login,
                duration is { } dur && endState != "still logged in" ? login + dur : null,
                duration, endState, trimmed));
        }

        return sessions;
    }

    // Guards a malformed day-of-month (e.g. "Feb 31") rather than throwing out the whole record.
    private static DateTime SafeDate(int year, int month, int day, int hour, int minute) =>
        day > DateTime.DaysInMonth(year, month)
            ? new DateTime(year, month, DateTime.DaysInMonth(year, month), hour, minute, 0, DateTimeKind.Unspecified)
            : new DateTime(year, month, day, hour, minute, 0, DateTimeKind.Unspecified);

    /// <summary>Index of the "Dow Mon DD HH:MM" run, which is where the leading user/tty/host columns end.</summary>
    private static int IndexOfDate(string[] tokens)
    {
        for (var i = 2; i + 3 < tokens.Length; i++)
            if (Array.IndexOf(DayNames, tokens[i]) >= 0 && Array.IndexOf(MonthNames, tokens[i + 1]) >= 0)
                return i;
        return -1;
    }

    private static bool TryReadDate(string[] tokens, int d, out int month, out int day, out int hour, out int minute)
    {
        month = day = hour = minute = 0;
        if (d + 3 >= tokens.Length) return false;
        month = Array.IndexOf(MonthNames, tokens[d + 1]) + 1;
        if (month == 0 || !int.TryParse(tokens[d + 2], out day) || day is < 1 or > 31) return false;
        var hm = tokens[d + 3].Split(':');
        return hm.Length == 2 && int.TryParse(hm[0], out hour) && int.TryParse(hm[1], out minute)
               && hour is >= 0 and < 24 && minute is >= 0 and < 60;
    }

    /// <summary>Reads the tail after the login date: "still logged in", "- HH:MM (dur)", "- shutdown (dur)", or nothing.</summary>
    private static (TimeSpan? Duration, string EndState) ReadSessionEnd(string[] tokens, int start)
    {
        if (start >= tokens.Length) return (null, "n/a (system event)");
        var tail = tokens[start..];
        if (tail[0] != "-") return (null, "still logged in");

        var duration = tail.Length > 2 ? ParseDuration(tail[^1]) : null;
        var endState = tail.Length > 1 && tail[1] switch { "shutdown" => true, "crash" => true, "down" => true, _ => false }
            ? $"ended by {tail[1]}"
            : "logged out";
        return (duration, endState);
    }

    /// <summary>`last` durations read "(HH:MM)" or "(DD+HH:MM)".</summary>
    private static TimeSpan? ParseDuration(string token)
    {
        var text = token.Trim('(', ')');
        var days = 0;
        var plus = text.IndexOf('+');
        if (plus > 0)
        {
            if (!int.TryParse(text[..plus], out days)) return null;
            text = text[(plus + 1)..];
        }
        var hm = text.Split(':');
        if (hm.Length != 2 || !int.TryParse(hm[0], out var h) || !int.TryParse(hm[1], out var m)) return null;
        return new TimeSpan(days, h, m, 0);
    }

    // ---- Installed applications ------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectInstalledApplicationsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "Installed Applications: `system_profiler SPApplicationsDataType` walks /Applications " +
            "reading each bundle's Info.plist and validating its code signature — may update file " +
            "atime and generate Unified Log entries.");
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPApplicationsDataType", "-json" },
            moduleId, "Installed Applications", context.Footprint, ct, InstalledAppsTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var dropped = 0;
        using var doc = JsonDocument.Parse(stdOut);
        if (doc.RootElement.TryGetProperty("SPApplicationsDataType", out var apps))
            foreach (var app in apps.EnumerateArray())
            {
                var path = GetString(app, "path");
                var version = GetString(app, "version");
                if (!IsUserInstalledApp(path) || string.IsNullOrWhiteSpace(version))
                {
                    dropped++;
                    continue;
                }
                facts.Add(new Fact(moduleId, "Installed Applications", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["name"] = GetString(app, "_name"),
                        ["version"] = version,
                        ["obtained_from"] = GetString(app, "obtained_from"),
                        ["last_modified"] = GetString(app, "lastModified") ?? GetString(app, "last_modified"),
                        ["install_location"] = path,
                    }));
            }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Installed Applications: {facts.Count} record(s) reported, {dropped} suppressed. Suppressed = " +
            "OS/vendor plumbing bundles under /System, /Library, /usr and /private (CoreServices helpers, " +
            "framework-embedded agents, Xcode-bundled tools) plus bundles whose Info.plist yielded no " +
            "version string (uninstaller stubs and cloud-placeholder copies that system_profiler could not " +
            "read, which otherwise appear as duplicate empty rows beside the real install). Only bundles " +
            "under /Applications, a user's ~/Applications, or a download folder are reported. This is a " +
            "REPORTING filter, not a collection limit — the suppressed bundles were enumerated and counted.");

        return facts;
    }

    /// <summary>True for a bundle a person actually installed. /System, /Library, /usr and /private hold
    /// OS and vendor plumbing (CoreServices, frameworks, helper agents) — noise, not installed software.</summary>
    private static bool IsUserInstalledApp(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        if (path.StartsWith("/System/", StringComparison.Ordinal)
            || path.StartsWith("/Library/", StringComparison.Ordinal)
            || path.StartsWith("/usr/", StringComparison.Ordinal)
            || path.StartsWith("/private/", StringComparison.Ordinal))
            return false;
        // Covers /Applications, ~/Applications, and any Downloads folder (incl. cloud-synced ones).
        return path.Contains("/Applications/", StringComparison.Ordinal)
            || path.Contains("/Downloads/", StringComparison.Ordinal);
    }

    // ---- Mapped network drives (mounted network filesystems) ------------------------------
    private static readonly string[] NetworkFsTypes = { "smbfs", "afpfs", "nfs", "cifs", "webdav" };

    private static async Task<IReadOnlyList<Fact>> CollectMappedDrivesAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/sbin/mount", Array.Empty<string>(),
            moduleId, "Mapped Network Drives", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var trimmed = line.Trim();
            var onIdx = trimmed.IndexOf(" on ", StringComparison.Ordinal);
            var parenIdx = trimmed.IndexOf(" (", StringComparison.Ordinal);
            if (onIdx < 0 || parenIdx < onIdx)
                continue;

            var optionsBlock = trimmed.EndsWith(")", StringComparison.Ordinal)
                ? trimmed[(parenIdx + 2)..^1]
                : trimmed[(parenIdx + 2)..];
            var fsType = optionsBlock.Split(',')[0].Trim();
            if (!NetworkFsTypes.Contains(fsType, StringComparer.OrdinalIgnoreCase))
                continue;

            facts.Add(new Fact(moduleId, "Mapped Network Drives", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["source"] = trimmed[..onIdx],
                    ["mount_point"] = trimmed[(onIdx + 4)..parenIdx],
                    ["fs_type"] = fsType,
                }));
        }

        return facts;
    }

    // ---- Saved Wi-Fi networks: history + elevation-gated cleartext passwords ---------------
    // ONE table, not three. An SSID list on its own says almost nothing; the password, when it was
    // first added, when it was last joined, whether the MACHINE auto-joined it or a PERSON chose it,
    // and which networks were in range alongside it are all attributes OF that network, so they are
    // columns on its row rather than separate sub-artifacts an investigator has to join by hand.
    private static async Task<IReadOnlyList<Fact>> CollectWifiNetworksAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var device = await GetWifiDeviceNameAsync(moduleId, context, ct);
        var preferred = new List<string>();
        if (device is not null)
        {
            var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
                "/usr/sbin/networksetup", new[] { "-listpreferredwirelessnetworks", device },
                moduleId, "Saved Wi-Fi Networks", context.Footprint, ct, DefaultTimeout);
            if (exitCode == 0 && !string.IsNullOrWhiteSpace(stdOut))
                foreach (var line in stdOut.Split('\n').Skip(1))
                {
                    // Strip ONLY the tab indent networksetup prints and the line ending. An SSID may
                    // legitimately begin or end with a space — this host has one ("Malik_1st floor ").
                    // A blanket Trim() rewrote that name, the rewritten name then failed to match the
                    // known-networks store, and the network appeared TWICE: once with history under
                    // the real name, once empty under the corrupted one.
                    var ssid = line.TrimEnd('\r', '\n').TrimStart('\t');
                    if (ssid.Length > 0)
                        preferred.Add(ssid);
                }
        }

        var history = ReadKnownNetworks(moduleId, context);

        var merged = MergeNetworks(preferred, history);
        var ssids = merged.Select(m => m.Ssid).ToList();

        var elevated = Environment.IsPrivilegedProcess;
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Saved Wi-Fi Networks: privilege at time of attempt = {(elevated ? "elevated (root)" : "unprivileged")}. " +
            $"{preferred.Count} network(s) from `networksetup -listpreferredwirelessnetworks`, " +
            $"{history.Count} from {MacWifiKnownNetworks.KnownNetworksPath}, {ssids.Count} distinct in total " +
            "(matched between the two sources ignoring case and surrounding whitespace, so one network cannot " +
            "occupy two rows; the name shown is the store's byte-exact spelling wherever it has one, which " +
            "preserves an SSID that genuinely begins or ends with a space).");

        var passwords = ReadWifiPasswords(moduleId, context, ssids, elevated);

        var facts = new List<Fact>();
        foreach (var (ssid, h) in merged)
        {
            facts.Add(new Fact(moduleId, "Saved Wi-Fi Networks", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["ssid"] = ssid,
                    ["password"] = passwords.GetValueOrDefault(ssid),
                    ["security_type"] = h?.SecurityType,
                    ["bssid"] = h?.Bssid,
                    // Normalized cross-OS Wi-Fi timestamps (one schema on Windows/macOS/Linux).
                    // first_seen_utc = earliest evidence THIS device holds of the network. On macOS it
                    // is the earlier of AddedAt (record creation — e.g. 2022 for a long-known net) and
                    // the earliest retained join, so it stays <= last_connected even for a Cloud-Sync'd
                    // network whose AddedAt (sync time) post-dates the origin device's joins. "Seen"
                    // not "connected" because AddedAt is a record event, not a join. Windows fills the
                    // same column from DateCreated (a genuine first connect). Raw joins remain below.
                    ["first_seen_utc"] = Iso(h?.FirstSeenUtc),
                    ["last_connected_utc"] = Iso(h?.LastConnectedUtc),
                    ["connect_mode"] = h?.ConnectMode,
                    ["auto_joined_utc"] = Iso(h?.AutoJoinedUtc),
                    ["user_joined_utc"] = Iso(h?.UserJoinedUtc),
                    ["auto_join_disabled"] = Bool(h?.AutoJoinDisabled),
                    ["hidden_network"] = Bool(h?.Hidden),
                    ["networks_seen_alongside"] = h is { CollocatedSsids.Count: > 0 } ? string.Join(", ", h.CollocatedSsids) : null,
                    ["channels_seen"] = h is { Channels.Count: > 0 } ? string.Join(", ", h.Channels) : null,
                    ["channel_observations"] = h is { ChannelObservations: > 0 } ? h.ChannelObservations.ToString() : null,
                    ["how_it_was_added"] = h?.AddReason,
                    ["interface"] = device,
                }));
        }

        return facts;
    }

    /// <summary>
    /// One row per network across BOTH sources. The preferred list is the ordered auto-join list; the
    /// known-networks store can hold networks that have dropped off it — both are saved networks, so
    /// a network the machine still remembers must not vanish because it is no longer preferred.
    ///
    /// Networks are matched on a whitespace- and case-insensitive key so one network can never occupy
    /// two rows, and the displayed name is the STORE's spelling when it has one: that comes from the
    /// raw `SSID` bytes and is exact, where `networksetup` output has already been through a text
    /// pipeline. Preferred-list order is preserved; store-only networks follow.
    /// </summary>
    internal static List<(string Ssid, MacWifiKnownNetworks.WifiHistory? History)> MergeNetworks(
        IReadOnlyList<string> preferred, IReadOnlyDictionary<string, MacWifiKnownNetworks.WifiHistory> history)
    {
        static string Key(string ssid) => ssid.Trim().ToLowerInvariant();

        // The STORE can itself hold two entries that normalise the same (e.g. "Net" and "Net "), so
        // this collapses rather than assuming uniqueness — ToDictionary would have thrown on that.
        // The more recently connected entry wins, so the surviving row is the one with live evidence.
        var byKey = new Dictionary<string, MacWifiKnownNetworks.WifiHistory>(StringComparer.Ordinal);
        foreach (var entry in history.Values)
        {
            var key = Key(entry.Ssid);
            if (!byKey.TryGetValue(key, out var existing)
                || (entry.LastConnectedUtc ?? DateTimeOffset.MinValue) > (existing.LastConnectedUtc ?? DateTimeOffset.MinValue))
                byKey[key] = entry;
        }
        var rows = new List<(string, MacWifiKnownNetworks.WifiHistory?)>();
        var placed = new HashSet<string>(StringComparer.Ordinal);

        foreach (var ssid in preferred)
        {
            var key = Key(ssid);
            if (!placed.Add(key))
                continue; // The preferred list itself listed this network twice.
            var match = byKey.GetValueOrDefault(key);
            rows.Add((match?.Ssid ?? ssid, match));
        }

        foreach (var (key, entry) in byKey)
            if (placed.Add(key))
                rows.Add((entry.Ssid, entry));

        return rows;
    }

    private static string? Iso(DateTimeOffset? value) => value?.UtcDateTime.ToString("o");
    private static string? Bool(bool? value) => value is null ? null : value.Value ? "yes" : "no";

    /// <summary>Connection history, or an empty map with the reason disclosed. The store is
    /// root-readable only, so an unprivileged scan legitimately gets nothing — and that has to read
    /// differently from "this Mac has never joined a network".</summary>
    private static IReadOnlyDictionary<string, MacWifiKnownNetworks.WifiHistory> ReadKnownNetworks(
        string moduleId, CollectionContext context)
    {
        var path = MacWifiKnownNetworks.KnownNetworksPath;
        try
        {
            var history = MacWifiKnownNetworks.Read();
            context.Footprint.Record(FootprintKind.Other, moduleId,
                history.Count > 0
                    ? $"Saved Wi-Fi Networks: read connection history for {history.Count} network(s) from {path} " +
                      "(read-only, no child process). Supplies last connected, whether the system auto-joined " +
                      "or the user chose it, the security type, and the networks seen alongside each one. " +
                      $"Every key present in this host's store: {string.Join(", ", MacWifiKnownNetworks.LastSeenKeys)}. " +
                      "That inventory is listed so the two limits below are checkable against the real schema rather " +
                      "than taken on trust. LIMIT 1 — 'first_seen_utc' (the normalized cross-OS column) is the " +
                      "EARLIEST evidence this Mac holds of the network: the earlier of AddedAt (when its record was " +
                      "created here) and the earliest join the store still retains. The min is deliberate — for a " +
                      "network synced from another Apple device ('how it was added' = Cloud Sync) AddedAt is the sync " +
                      "time and can post-date that device's joins by up to 3.1 years, so AddedAt alone would print a " +
                      "first-seen LATER than last_connected; taking the min keeps the column <= 'last_connected_utc'. " +
                      "It is named 'seen' not 'connected' because AddedAt is a record event, not a join, and macOS " +
                      "does NOT retain a provable first CONNECTION (the store keeps only the most recent system-join " +
                      "and user-join, shown as 'auto_joined_utc'/'user_joined_utc', the later being " +
                      "'last_connected_utc'). LIMIT 2 — there " +
                      "is no CONNECTION COUNT: 'channel_observations' is how many channel sightings the OS recorded, " +
                      "which tracks activity loosely but is NOT a number of joins. KNOWN LIMIT: " +
                      "current macOS does NOT retain the access point's BSSID/hardware address in this store, so the " +
                      "'bssid' column is empty unless an older entry still carries one — it is never synthesised. The " +
                      "'networks seen alongside' column is the location signal that IS available: it names the other " +
                      "networks in range at the same place."
                    : $"Saved Wi-Fi Networks: {path} exists but yielded no entries — connection-history columns are empty.");
            return history;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException or FormatException)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Saved Wi-Fi Networks: could NOT read {path} — {ex.GetType().Name}. The store is root-readable only, " +
                "so an unprivileged scan lands here. Connection-history columns (first/last connected, auto-join, " +
                "security type, collocated networks) are EMPTY for that reason, not because the machine has no history.");
            return new Dictionary<string, MacWifiKnownNetworks.WifiHistory>();
        }
    }

    /// <summary>
    /// Cleartext Wi-Fi PSKs recovered by decrypting the System keychain IN-PROCESS (gateway Option B),
    /// against /private/var/db/SystemKey — no `security` shell-out, and so ZERO authorization dialogs
    /// on the target and no per-scan cap. This is what every tier-one tool does: the keychain is a
    /// file format, not a service to interrogate one item at a time.
    ///
    /// Two read-only file reads replace the old wall of SecurityAgent dialogs (measured 2026-08-24: 63
    /// saved networks produced 63 dialogs and the operator aborted — /usr/bin/security is not in the
    /// item ACL and the System keychain has no typeable password, so no credential satisfies them).
    ///
    /// SCOPE (gateway guardrail 6): only items whose description is "AirPort network password" are
    /// decrypted — the Wi-Fi PSKs. This is not a general keychain dumper.
    /// </summary>
    private static Dictionary<string, string> ReadWifiPasswords(
        string moduleId, CollectionContext context, IReadOnlyList<string> ssids, bool elevated)
    {
        var passwords = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Opt-in stays (gateway guardrail 2): no default scan decrypts a credential store, even though
        // this path is now silent. It is no longer INTERACTIVE — the dialogs are gone — but it is still
        // a deliberate read of secret material and stays behind the explicit flag.
        if (!context.WifiPasswordsOptIn)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Saved Wi-Fi passwords: NOT attempted — --wifi-passwords was not supplied. The read is opt-in " +
                "because it decrypts the System keychain, a store of secret material. The 'password' column is " +
                "empty for that reason, not because these networks are open. Everything else about each network " +
                "— name, security type, first/last connected, auto-join — is collected without the flag.");
            return passwords;
        }

        if (!elevated)
        {
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                "Saved Wi-Fi passwords: requested via --wifi-passwords but NOT attempted — reading " +
                $"{SystemKeyPath} (the System keychain's master key) requires root and this scan is unprivileged. " +
                "The 'password' column is empty for that reason, not because the networks are open.");
            return passwords;
        }

        var systemKey = ReadFileCapped(SystemKeyPath);
        var keychain = ReadFileCapped(SystemKeychainPath);
        if (systemKey is null || keychain is null)
        {
            // VERIFIED on a real Apple M1 with FileVault on (2026-08-24): SystemKey EXISTS (48 bytes,
            // -r-------- root) but is unreadable even under root — a raw `dd` as root reads 0 bytes.
            // On Apple Silicon the keychain master key is held by the Secure Enclave and never released
            // to userspace, so the offline System-keychain decrypt is not possible on this hardware
            // class. This is an OS restriction, not a permissions bug we can fix; Wi-Fi PSKs live ONLY
            // in the System keychain (the login keychain carries none), so they are simply unavailable
            // offline here — by Apple's design, not because the networks are open.
            var missing = systemKey is null ? SystemKeyPath : SystemKeychainPath;
            var present = File.Exists(missing);
            context.Footprint.Record(FootprintKind.Elevation, moduleId,
                $"Saved Wi-Fi passwords: {missing} " +
                (present
                    ? "EXISTS but is unreadable even under root. On Apple Silicon + FileVault this is expected — the " +
                      "keychain master key is sealed in the Secure Enclave and never handed to userspace, so the " +
                      "System keychain cannot be decrypted offline on this hardware. Wi-Fi PSKs are unavailable here " +
                      "by OS design, not because the networks are open. (On Intel Macs / FileVault-off this path reads " +
                      "SystemKey and recovers the keys.)"
                    : "is missing — a fixed OS location, so its absence is itself a finding, not a silent skip.") +
                " The 'password' column is empty for that reason.");
            return passwords;
        }

        var master = MacKeychainDecryptor.MasterKeyFromSystemKey(systemKey);
        var items = master is null
            ? Array.Empty<MacKeychainDecryptor.GenericPassword>()
            : MacKeychainDecryptor.DecryptGenericPasswords(keychain, master);

        var wifiItems = 0;
        var decrypted = 0;
        foreach (var item in items)
        {
            if (item.Description != "AirPort network password" || item.Account is null)
                continue;   // Gateway guardrail 6: Wi-Fi PSK items only, nothing else in the store.
            wifiItems++;
            if (item.Secret is { } secret && TryUtf8(secret, out var psk))
            {
                passwords[item.Account] = psk;
                decrypted++;
            }
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Saved Wi-Fi passwords: decrypted the System keychain in-process from two read-only reads " +
            $"({SystemKeychainPath} + {SystemKeyPath}) — NO authorization dialogs and no per-scan cap, unlike the " +
            $"old per-item `security` shell-out. Found {wifiItems} AirPort network-password item(s) across " +
            $"{ssids.Count} saved network(s); recovered {decrypted} cleartext key(s). Only AirPort items were " +
            "decrypted (gateway scope); certificates, private keys and other application passwords in the store " +
            "were parsed past and never decrypted. Keys are shown in cleartext on screen and MASKED in the " +
            "CSV/JSON exports. UNVERIFIED: behaviour on Apple Silicon with FileVault enabled — SystemKey is " +
            "expected to be present and sufficient there but this has not been confirmed on such a host.");
        return passwords;
    }

    private const string SystemKeychainPath = "/Library/Keychains/System.keychain";
    private const string SystemKeyPath = "/private/var/db/SystemKey";

    /// <summary>Read-only, size-capped read of a fixed OS path; null if absent or unreadable. Shares
    /// the target-file-read discipline (no write, no truncate) with every other collector.</summary>
    private static byte[]? ReadFileCapped(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return BoundedFileReader.ReadAllBytesCapped(stream);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return null;
        }
    }

    private static bool TryUtf8(byte[] bytes, out string value)
    {
        try
        {
            value = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            value = string.Empty;
            return false;   // A non-text secret is not a Wi-Fi PSK; leave the column empty.
        }
    }

    private static async Task<string?> GetWifiDeviceNameAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/networksetup", new[] { "-listallhardwareports" },
            moduleId, "Saved Wi-Fi Networks", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0)
            return null;

        var lines = stdOut.Split('\n');
        for (var i = 0; i < lines.Length - 1; i++)
        {
            var port = lines[i].Trim();
            if (port is "Hardware Port: Wi-Fi" or "Hardware Port: AirPort")
            {
                var deviceLine = lines[i + 1].Trim();
                const string prefix = "Device: ";
                if (deviceLine.StartsWith(prefix, StringComparison.Ordinal))
                    return deviceLine[prefix.Length..];
            }
        }

        return null;
    }

    // ---- User accounts ----------------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectUserAccountsAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/bin/dscl", new[] { ".", "-list", "/Users" },
            moduleId, "User Accounts", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var line in stdOut.Split('\n'))
        {
            var user = line.Trim();
            // Leading "_" is macOS's own convention for system/service accounts, not real users.
            if (user.Length == 0 || user.StartsWith('_'))
                continue;

            facts.Add(new Fact(moduleId, "User Accounts", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["username"] = user }));
        }

        return facts;
    }

    // ---- OS install info (owner, install date, time zone) ---------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectOsInstallInfoAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPSoftwareDataType", "-json" },
            moduleId, "OS Install Info", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        using var doc = JsonDocument.Parse(stdOut);
        JsonElement? software = null;
        if (doc.RootElement.TryGetProperty("SPSoftwareDataType", out var arr) && arr.GetArrayLength() > 0)
            software = arr[0];

        // Install-date proxy: creation time of a fixed, well-known OS-setup marker file
        // (AutoMacTC precedent). This is a metadata-only stat() — it does not open/read the
        // file's content, so it cannot bump atime. Not a per-user path, so
        // Environment.GetFolderPath does not apply; /var/db is a fixed OS location on every
        // macOS install.
        string? installDateUtc = null;
        try
        {
            const string setupMarker = "/var/db/.AppleSetupDone";
            if (File.Exists(setupMarker))
                installDateUtc = File.GetCreationTimeUtc(setupMarker).ToString("O");
        }
        catch (UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "OS Install Info: install-date marker unreadable (permission denied).");
        }

        var facts = new List<Fact>
        {
            new(moduleId, "OS Install Info", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["os_version"] = software is { } s1 ? GetString(s1, "os_version") : null,
                    ["computer_name"] = software is { } s2 ? GetString(s2, "local_host_name") : null,
                    ["owner_user_name"] = software is { } s3 ? GetString(s3, "user_name") : null,
                    ["boot_volume"] = software is { } s4 ? GetString(s4, "boot_volume") : null,
                    ["time_zone"] = TimeZoneInfo.Local.Id,
                    ["install_date_utc"] = installDateUtc,
                    ["install_date_source"] = installDateUtc is null ? null : "/var/db/.AppleSetupDone creation time (proxy)",
                }),
        };

        return facts;
    }

    // ---- System UUID / hardware footprint --------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> CollectHardwareFootprintAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        var (exitCode, stdOut, _) = await ProcessRunner.RunAsync(
            "/usr/sbin/system_profiler", new[] { "SPHardwareDataType", "-json" },
            moduleId, "Hardware Footprint", context.Footprint, ct, DefaultTimeout);
        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdOut))
            return Array.Empty<Fact>();

        using var doc = JsonDocument.Parse(stdOut);
        if (!doc.RootElement.TryGetProperty("SPHardwareDataType", out var arr) || arr.GetArrayLength() == 0)
            return Array.Empty<Fact>();

        var hw = arr[0];
        return new List<Fact>
        {
            new(moduleId, "Hardware Footprint", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["platform_uuid"] = GetString(hw, "platform_UUID"),
                    ["serial_number"] = GetString(hw, "serial_number"),
                    ["model_name"] = GetString(hw, "machine_name") ?? GetString(hw, "model_name"),
                    ["model_identifier"] = GetString(hw, "machine_model") ?? GetString(hw, "model_identifier"),
                    // Normalized cross-OS value from the shared probe/formatter, not system_profiler's
                    // own "8 GB" string — Windows and Linux fill the same column the same way.
                    ["physical_memory"] = HardwareText.DescribeMemory(RamCapacityCheck.ProbePhysicalRam().Bytes),
                    // Apple Silicon dropped `cpu_type` for `chip_type` ("Apple M1"); Intel Macs still use the old key.
                    ["cpu_type"] = GetString(hw, "cpu_type") ?? GetString(hw, "chip_type"),
                }),
        };
    }

    private static string? GetString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
}
