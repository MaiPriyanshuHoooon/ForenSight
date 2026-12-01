using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Gateway #26/#27 Phase 5: parsers over the text of an <c>adb bugreport</c> (dumpstate). Logic is written from the AOSP text formats
/// (dumpsys appops / adb / dropbox / package, tombstone and ANR headers, logcat -v threadtime); MVT and androidqf were used as a map of
/// which sections matter, never as code. Every function takes text and returns facts: no file or process access.
/// </summary>
internal static partial class AndroidSyslogsParsers
{
    internal const string SourceName = "Android bugreport (adb bugreport)";
    internal const string CrashHistory = "Crash History", PermissionUse = "Permission Use", TrustedAdbKeys = "Trusted ADB Keys",
        LogEvents = "Android Log Events", ProcessStarts = "Logged Process Starts";

    /// <summary>The phone's clock: a named zone (persist.sys.timezone), else a fixed offset seen in a tombstone or ANR header, else unknown (times then stay local and are never called UTC).</summary>
    internal sealed record Clock(TimeZoneInfo? Zone, TimeSpan? Fixed, string Describe)
    {
        public static readonly Clock Unknown = new(null, null, "unknown (the bugreport carries no zone): local phone times are reported as *_local and are not UTC, so they are not ordered against other evidence");
        public bool Known => Zone is not null || Fixed is not null;

        /// <summary>The zone is resolved by the shared <see cref="AdbSystemCollectors.FindZone"/>; when this computer cannot resolve it (no ICU, e.g. Windows in invariant mode), the phone's own offset
        /// (<c>date +%z</c>, else one seen in a tombstone/ANR header) is used for every time, with the DST caveat stated.</summary>
        public static Clock From(string? zoneId, TimeSpan? phoneOffset, TimeSpan? seenOffset)
        {
            if (AdbSystemCollectors.FindZone(zoneId) is { } z)
                return new Clock(z, null, $"{zoneId} (persist.sys.timezone in the bugreport)");
            var why = zoneId is { Length: > 0 } ? $"the zone '{zoneId}' could not be resolved on this computer, so " : "the bugreport names no zone, so ";
            if (phoneOffset is { } p) return new Clock(null, p, why + OffsetText(p) + " (the phone's own 'date +%z' at scan time) is used for every time; a daylight-saving change in the months covered is not applied");
            if (seenOffset is { } o) return new Clock(null, o, why + OffsetText(o) + " (from a tombstone or ANR header) is used for every time; a daylight-saving change in the months covered is not applied");
            return Unknown;
        }

        private static string OffsetText(TimeSpan o) => $"UTC{(o < TimeSpan.Zero ? "-" : "+")}{o.Duration():hh\\:mm}";

        public DateTimeOffset? ToUtc(DateTime local)
        {
            try
            {
                if (Zone is { } z)
                    return new DateTimeOffset(local, z.GetUtcOffset(local));
                return Fixed is { } f ? new DateTimeOffset(local, f) : null;
            }
            catch (ArgumentException) { return null; } // an offset or instant out of range is an undated row, never a crash
        }
    }

    private static void PutTime(Dictionary<string, string?> f, string name, DateTime local, Clock clock)
    {
        if (clock.ToUtc(local) is { } t) f[name + "_utc"] = PhoneFacts.Utc(t);
        else f[name + "_local"] = local.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
    }

    private static Fact Fact(string moduleId, string sub, Dictionary<string, string?> fields, string sourceFile)
    {
        fields["source"] = SourceName;
        fields["source_file"] = sourceFile;
        return PhoneFacts.Make(moduleId, sub, fields);
    }

    private static string Num(long n) => n.ToString(CultureInfo.InvariantCulture);
    private static string Cap(string s, int n) => s.Length <= n ? s : s[..n];

    // ---------------------------------------------------------------- crash history

    [GeneratedRegex(@"^(?<d>\d{4}-\d\d-\d\d) (?<t>\d\d:\d\d:\d\d)(?:\.(?<f>\d+))?(?<o>[+-]\d{4})?")] private static partial Regex StampRx();

    /// <summary>"2025-11-02 17:18:16.622860364+0530" → an instant (offset kept) or, with no offset, a local time.</summary>
    internal static (DateTime Local, TimeSpan? Offset)? ParseStamp(string text)
    {
        var m = StampRx().Match(text.Trim());
        if (!m.Success || !DateTime.TryParseExact($"{m.Groups["d"]} {m.Groups["t"]}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
            return null;
        return (local, m.Groups["o"].Success ? AdbSystemCollectors.ParseOffset(m.Groups["o"].Value) : null);
    }

    private static DateTimeOffset? ToUtcSafe(DateTime local, TimeSpan o)
    {
        try { return new DateTimeOffset(local, o); } catch (ArgumentException) { return null; }
    }

    private static void PutStamp(Dictionary<string, string?> f, (DateTime Local, TimeSpan? Offset)? stamp, Clock clock)
    {
        if (stamp is not { } s) return;
        if (s.Offset is { } o && ToUtcSafe(s.Local, o) is { } t) f["timestamp_utc"] = PhoneFacts.Utc(t);
        else PutTime(f, "timestamp", s.Local, clock);
    }

    [GeneratedRegex(@"^pid:\s*(?<pid>\d+),\s*tid:\s*(?<tid>\d+),\s*name:\s*(?<name>.*?)\s*>>>\s*(?<cmd>.*?)\s*<<<")] private static partial Regex TombHeadRx();
    [GeneratedRegex(@"^signal\s+(?<n>\d+)\s+\((?<sig>[A-Z0-9_]+)\)(?:,\s*code\s+(?<c>-?\d+)\s+\((?<code>[^)]*)\))?")] private static partial Regex SignalRx();
    [GeneratedRegex(@"^\s*#\d+\s+pc\s+[0-9a-fA-F]+\s+(?<path>/\S+)")] private static partial Regex FrameRx();

    /// <summary>Process name → package id (":service" suffix removed) when it is a real package name.</summary>
    internal static string? PackageOf(string? process)
    {
        if (string.IsNullOrEmpty(process)) return null;
        var p = process.Split(':')[0];
        return AdbClient.IsPackageName(p) ? p : null;
    }

    /// <summary>One tombstone (text twin). Null when it has neither a process nor a signal (not a tombstone).</summary>
    internal static Fact? Tombstone(string moduleId, string fileName, IReadOnlyList<string> lines, Clock clock)
    {
        string? cmdline = null, name = null, pid = null, uid = null, signal = null, cause = null, abort = null, image = null, stampText = null;
        var inTrace = false;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (line.StartsWith("Timestamp:", StringComparison.Ordinal)) stampText ??= line[10..];
            else if (line.StartsWith("Cmdline:", StringComparison.Ordinal)) cmdline ??= line[8..].Trim();
            else if (TombHeadRx().Match(line) is { Success: true } h)
            {
                pid ??= h.Groups["pid"].Value; name ??= h.Groups["name"].Value;
                if (cmdline is null && h.Groups["cmd"].Value.Length > 0) cmdline = h.Groups["cmd"].Value;
            }
            else if (line.StartsWith("uid:", StringComparison.Ordinal)) uid ??= line[4..].Trim();
            else if (signal is null && SignalRx().Match(line) is { Success: true } s)
                signal = s.Groups["sig"].Value + (s.Groups["code"].Success ? $" ({s.Groups["code"].Value})" : "");
            else if (line.StartsWith("Cause:", StringComparison.Ordinal)) cause ??= Cap(line[6..].Trim(), 240);
            else if (line.StartsWith("Abort message:", StringComparison.Ordinal)) abort ??= Cap(line[14..].Trim().Trim('\''), 240);
            else if (line.StartsWith("backtrace:", StringComparison.Ordinal)) inTrace = true;
            else if (inTrace && image is null && FrameRx().Match(line) is { Success: true } fr) image = fr.Groups["path"].Value;
        }
        var process = cmdline is { Length: > 0 } c ? c.Split(' ')[0] : name;
        if (process is not { Length: > 0 } && signal is null) return null;
        var f = new Dictionary<string, string?>
        {
            ["crash_kind"] = "Native crash",
            ["process"] = process,
            ["process_name"] = name is { Length: > 0 } ? name : null,
            ["package"] = PackageOf(process),
            ["process_id"] = pid,
            ["user_id"] = uid,
            ["signal"] = signal,
            ["crash_cause"] = cause ?? abort,
            ["image_path"] = image,
            ["record_count"] = "1",
        };
        PutStamp(f, stampText is null ? null : ParseStamp(stampText), clock);
        return Fact(moduleId, CrashHistory, f, fileName);
    }

    /// <summary>One ANR trace (a /data/anr file, or the "VM TRACES AT LAST ANR" section). The key is (pid, second) so the section and the file merge into one row.</summary>
    internal static (Fact Row, string Key)? Anr(string moduleId, string fileName, IReadOnlyList<string> lines, Clock clock)
    {
        string? subject = null, cmd = null, pid = null;
        (DateTime, TimeSpan?)? stamp = null;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (subject is null && line.StartsWith("Subject:", StringComparison.Ordinal)) subject = Cap(line[8..].Trim(), 240);
            else if (cmd is null && line.StartsWith("Cmd line:", StringComparison.Ordinal)) cmd = line[9..].Trim();
            else if (stamp is null && AnrHeadRx().Match(line) is { Success: true } m)
            {
                pid = m.Groups["pid"].Value;
                stamp = ParseStamp(m.Groups["t"].Value);
            }
            if (cmd is not null && stamp is not null && subject is not null) break;
        }
        if (cmd is null && pid is null) return null;
        var f = new Dictionary<string, string?>
        {
            ["crash_kind"] = "App not responding",
            ["process"] = cmd,
            ["package"] = PackageOf(cmd),
            ["process_id"] = pid,
            ["crash_cause"] = subject,
            ["record_count"] = "1",
        };
        PutStamp(f, stamp, clock);
        var key = pid + "|" + (stamp is { } s ? s.Item1.ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture) : "");
        return (Fact(moduleId, CrashHistory, f, fileName), key);
    }

    [GeneratedRegex(@"^-----\s+pid\s+(?<pid>\d+)\s+at\s+(?<t>\S+ \S+)\s+-----")] private static partial Regex AnrHeadRx();

    [GeneratedRegex(@"^(?<t>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?<tag>\S+) \((?<kind>[^,)]+)(?:, (?<n>\d+) bytes)?\)")] private static partial Regex DropRx();

    /// <summary>Tags that record a crash, hang or restart; every other tag (wtf, strict mode, low memory, boot progress…) is a diagnostic the OS writes whether or not anyone is present.</summary>
    internal static bool IsCrashTag(string tag) =>
        tag.EndsWith("_crash", StringComparison.OrdinalIgnoreCase) || tag.EndsWith("_anr", StringComparison.OrdinalIgnoreCase)
        || tag.EndsWith("_watchdog", StringComparison.OrdinalIgnoreCase) || tag.Equals("SYSTEM_TOMBSTONE", StringComparison.OrdinalIgnoreCase)
        || tag.Equals("SYSTEM_RESTART", StringComparison.OrdinalIgnoreCase) || tag.Equals("SYSTEM_LAST_KMSG", StringComparison.OrdinalIgnoreCase);

    /// <summary>The "DUMP OF SERVICE dropbox" entry list: crash-class entries become rows; the rest are counted by tag.</summary>
    internal static (List<Fact> Rows, int Entries, Dictionary<string, int> Removed) Dropbox(string moduleId, IReadOnlyList<string> lines, Clock clock)
    {
        var rows = new List<Fact>();
        var removed = new Dictionary<string, int>(StringComparer.Ordinal);
        var entries = 0;
        for (var i = 0; i < lines.Count; i++)
        {
            if (DropRx().Match(lines[i]) is not { Success: true } m) continue;
            entries++;
            var tag = m.Groups["tag"].Value;
            if (!IsCrashTag(tag)) { removed[tag] = removed.GetValueOrDefault(tag) + 1; continue; }
            string? process = null;
            for (var j = i + 1; j < lines.Count && j <= i + 8 && !DropRx().IsMatch(lines[j]) && lines[j].Length > 0; j++)
                if (lines[j].TrimStart().StartsWith("Process:", StringComparison.Ordinal)) { process = lines[j].TrimStart()[8..].Trim(); break; }
            var f = new Dictionary<string, string?>
            {
                ["crash_kind"] = "Logged " + tag,
                ["process"] = process,
                ["package"] = PackageOf(process),
                ["crash_cause"] = $"dropbox entry '{tag}'" + (m.Groups["n"].Success ? $" ({m.Groups["n"].Value} bytes)" : ""),
                ["record_count"] = "1",
            };
            if (DateTime.TryParseExact(m.Groups["t"].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
                PutTime(f, "timestamp", local, clock);
            rows.Add(Fact(moduleId, CrashHistory, f, "dumpsys dropbox"));
        }
        return (rows, entries, removed);
    }

    // ---------------------------------------------------------------- permission use

    /// <summary>The privacy-relevant app-ops and the plain-language name of each. Any other op (storage, wake lock, vibrate, notifications…) is not permission-use evidence.</summary>
    internal static readonly Dictionary<string, string> PrivacyOps = new(StringComparer.Ordinal)
    {
        ["CAMERA"] = "Camera", ["PHONE_CALL_CAMERA"] = "Camera during a call", ["RECORD_AUDIO"] = "Microphone", ["PHONE_CALL_MICROPHONE"] = "Microphone during a call",
        ["RECORD_BACKGROUND_AUDIO"] = "Microphone in the background", ["FINE_LOCATION"] = "Precise location", ["COARSE_LOCATION"] = "Approximate location",
        ["MONITOR_LOCATION"] = "Location monitoring", ["MONITOR_HIGH_POWER_LOCATION"] = "High-power location monitoring",
        ["READ_SMS"] = "Read text messages", ["WRITE_SMS"] = "Write text messages", ["SEND_SMS"] = "Send text messages", ["RECEIVE_SMS"] = "Receive text messages",
        ["RECEIVE_MMS"] = "Receive picture messages", ["RECEIVE_WAP_PUSH"] = "Receive WAP push", ["READ_CELL_BROADCASTS"] = "Read cell broadcasts",
        ["READ_CONTACTS"] = "Read contacts", ["WRITE_CONTACTS"] = "Change contacts", ["READ_CALL_LOG"] = "Read call log", ["WRITE_CALL_LOG"] = "Change call log",
        ["CALL_PHONE"] = "Place phone calls", ["PROCESS_OUTGOING_CALLS"] = "See outgoing calls", ["ANSWER_PHONE_CALLS"] = "Answer phone calls",
        ["READ_PHONE_STATE"] = "Read phone identity and state", ["READ_PHONE_NUMBERS"] = "Read phone number", ["READ_DEVICE_IDENTIFIERS"] = "Read device identifiers",
        ["READ_CALENDAR"] = "Read calendar", ["WRITE_CALENDAR"] = "Change calendar", ["BODY_SENSORS"] = "Body sensors", ["ACTIVITY_RECOGNITION"] = "Activity recognition",
        ["PROJECT_MEDIA"] = "Record or cast the screen", ["SYSTEM_ALERT_WINDOW"] = "Draw over other apps", ["GET_USAGE_STATS"] = "Read app usage",
        ["READ_CLIPBOARD"] = "Read the clipboard", ["ACCESS_ACCESSIBILITY"] = "Accessibility service", ["ACCESS_NOTIFICATIONS"] = "Read notifications",
        ["ACCESS_MEDIA_LOCATION"] = "Photo location data", ["MANAGE_EXTERNAL_STORAGE"] = "Access all files",
    };

    [GeneratedRegex(@"^  Uid (?<uid>\S+):")] private static partial Regex UidRx();
    [GeneratedRegex(@"^u(?<user>\d+)(?<kind>[ai])(?<n>\d+)$")] private static partial Regex UidNameRx();

    /// <summary>Android 12 prints a uid as 1000 (platform) or u0a123 (app 10123, user 0) or u0i5 (isolated); anything else is treated as the platform.</summary>
    internal static int UidNumber(string text)
    {
        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n)) return n;
        if (UidNameRx().Match(text) is not { Success: true } m || !long.TryParse(m.Groups["user"].Value, out var user) || !long.TryParse(m.Groups["n"].Value, out var idx)) return 0;
        var v = user * 100000 + (m.Groups["kind"].Value == "a" ? 10000 : 99000) + idx;
        return v > int.MaxValue ? int.MaxValue : (int)v;
    }
    [GeneratedRegex(@"^    Package (?<pkg>\S+):\s*$")] private static partial Regex AppOpPkgRx();
    [GeneratedRegex(@"^      (?<op>[A-Z][A-Z0-9_]+) \((?<mode>[a-z_]+)\):")] private static partial Regex OpRx();
    [GeneratedRegex(@"^\s+(?<k>Access|Reject): \[(?<flags>[^\]]*)\]\s*(?<t>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?)(?:.*?duration=\+?(?<dur>[0-9dhms]+))?")] private static partial Regex UseRx();

    /// <summary>Special-access ops (not runtime permissions): a rejected-only record is the system or the app checking its own status at install or start, not an attempt to use the capability.</summary>
    internal static readonly HashSet<string> SpecialAccessOps = new(StringComparer.Ordinal) { "SYSTEM_ALERT_WINDOW", "MANAGE_EXTERNAL_STORAGE", "GET_USAGE_STATS", "READ_DEVICE_IDENTIFIERS", "WRITE_SMS" };

    internal sealed record PermissionStats(int PackageOps, int PlatformDropped, int NeverUsed, int NotPrivacy, int RejectOnlySpecial, int Rows, int UseLines);

    /// <summary>Per package and privacy op, the newest allowed and rejected use. System packages are labelled, never dropped on the label; uids below 10000 (the platform's own processes) and grants that were never exercised are removed and counted.</summary>
    internal static (List<Fact> Rows, PermissionStats Stats) Appops(string moduleId, IEnumerable<string> lines, IReadOnlyDictionary<string, bool> systemPackages, Clock clock)
    {
        var best = new Dictionary<(string Pkg, string Op, int User), (string Mode, DateTime? Allowed, string? Dur, DateTime? Rejected, int Uid)>();
        int platform = 0, notPrivacy = 0, useLines = 0;
        var seenOps = new HashSet<(string, string)>();
        var uid = -1;
        string? pkg = null, op = null, mode = null;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (UidRx().Match(line) is { Success: true } u) { uid = UidNumber(u.Groups["uid"].Value); pkg = op = null; continue; }
            if (uid < 0) continue;
            if (line.Length > 2 && line[0] == ' ' && line[1] == ' ' && line[2] != ' ') { uid = -1; pkg = op = null; continue; } // a new top-level block ends the uid list
            if (AppOpPkgRx().Match(line) is { Success: true } p) { pkg = p.Groups["pkg"].Value; op = null; continue; }
            if (pkg is null) continue;
            if (OpRx().Match(line) is { Success: true } o)
            {
                op = o.Groups["op"].Value; mode = o.Groups["mode"].Value;
                if (!PrivacyOps.ContainsKey(op)) { if (seenOps.Add((pkg, op))) notPrivacy++; op = null; continue; }
                if (uid < 10000) { if (seenOps.Add((pkg, op))) platform++; op = null; continue; }
                var key = (pkg, op, uid / 100000); // a work profile (user 10) keeps its own row for the same package
                if (!best.TryGetValue(key, out _)) best[key] = (mode, null, null, null, uid);
                continue;
            }
            if (op is null || UseRx().Match(line) is not { Success: true } use) continue;
            if (!DateTime.TryParse(use.Groups["t"].Value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) continue;
            useLines++;
            var cur = best[(pkg, op, uid / 100000)];
            if (use.Groups["k"].Value == "Access")
            {
                if (cur.Allowed is null || t > cur.Allowed) cur = cur with { Allowed = t, Dur = use.Groups["dur"].Success ? use.Groups["dur"].Value : null };
            }
            else if (cur.Rejected is null || t > cur.Rejected) cur = cur with { Rejected = t };
            best[(pkg, op, uid / 100000)] = cur;
        }
        var rows = new List<Fact>();
        int never = 0, rejectOnly = 0;
        foreach (var ((package, code, user), v) in best.OrderBy(k => k.Key.Pkg, StringComparer.Ordinal).ThenBy(k => k.Key.Op, StringComparer.Ordinal).ThenBy(k => k.Key.User))
        {
            if (v.Allowed is null && v.Rejected is null) { never++; continue; }
            if (v.Allowed is null && SpecialAccessOps.Contains(code)) { rejectOnly++; continue; }
            var f = new Dictionary<string, string?>
            {
                ["package"] = package,
                ["permission"] = PrivacyOps[code],
                ["permission_code"] = code,
                ["app_kind"] = systemPackages.TryGetValue(package, out var sys) ? (sys ? "Preinstalled system app" : "User-installed app") : "Not in the package list",
                ["current_setting"] = v.Mode,
                ["last_use_length"] = v.Dur,
                ["android_user"] = user > 0 ? user.ToString(CultureInfo.InvariantCulture) : null,
            };
            if (v.Allowed is { } a) PutTime(f, "last_allowed", a, clock);
            if (v.Rejected is { } r) PutTime(f, "last_rejected", r, clock);
            rows.Add(Fact(moduleId, PermissionUse, f, "dumpsys appops"));
        }
        return (rows, new PermissionStats(best.Count, platform, never, notPrivacy, rejectOnly, rows.Count, useLines));
    }

    [GeneratedRegex(@"^  Package \[(?<n>[^\]]+)\]")] private static partial Regex PkgRx();
    [GeneratedRegex(@"^    flags=\[(?<f>[^\]]*)\]")] private static partial Regex PkgFlagsRx();

    /// <summary>package → is a preinstalled system package, from the "Packages:" block of dumpsys package (the SYSTEM flag Android itself sets).</summary>
    internal static Dictionary<string, bool> PackageKinds(IEnumerable<string> lines)
    {
        var kinds = new Dictionary<string, bool>(StringComparer.Ordinal);
        var inPackages = false;
        string? cur = null;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (line == "Packages:") { inPackages = true; continue; }
            if (!inPackages) continue;
            if (line.Length > 0 && line[0] != ' ') { if (line.EndsWith(':')) inPackages = false; continue; } // "Hidden system packages:" etc. end the list
            if (PkgRx().Match(line) is { Success: true } p) { cur = p.Groups["n"].Value; kinds.TryAdd(cur, false); continue; }
            if (cur is not null && PkgFlagsRx().Match(line) is { Success: true } f)
            {
                kinds[cur] = f.Groups["f"].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries).Contains("SYSTEM");
                cur = null;
            }
        }
        return kinds;
    }

    // ---------------------------------------------------------------- trusted adb keys

    [GeneratedRegex(@"^\s*(?:[a-z_]*keys=)?(?<key>[A-Za-z0-9+/]{100,}={0,2})(?:\s+(?<label>\S.*?))?\s*$")] private static partial Regex KeyLineRx();
    [GeneratedRegex(@"last_key_received=(?<fp>[0-9A-Fa-f:]{16,})")] private static partial Regex LastKeyRx();
    [GeneratedRegex(@"lastConnection=""?(?<ms>\d{12,13})")] private static partial Regex LastConnRx();

    /// <summary>adb's key fingerprint: MD5 of the decoded key, colon-separated upper-case hex.</summary>
    internal static string? KeyFingerprint(string base64)
    {
        try { return string.Join(':', MD5.HashData(Convert.FromBase64String(base64)).Select(b => b.ToString("X2", CultureInfo.InvariantCulture))); }
        catch (FormatException) { return null; }
    }

    /// <summary>Computers this phone trusts for USB debugging. The last-connected time is filled only where the text carries it (Android 12 keeps it in a binary store the bugreport cannot hold intact).</summary>
    internal static List<Fact> AdbKeys(string moduleId, IEnumerable<string> lines)
    {
        var all = lines.Select(l => l.TrimEnd('\r')).ToList();
        string? lastFp = all.Select(l => LastKeyRx().Match(l)).FirstOrDefault(m => m.Success)?.Groups["fp"].Value;
        var rows = new List<Fact>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var line in all)
        {
            var m = KeyLineRx().Match(line);
            if (!m.Success) continue;
            var fp = KeyFingerprint(m.Groups["key"].Value);
            if (fp is null || !seen.Add(fp)) continue;
            var ms = LastConnRx().Match(line);
            rows.Add(Fact(moduleId, TrustedAdbKeys, new()
            {
                ["computer_label"] = m.Groups["label"].Success ? Cap(m.Groups["label"].Value, 200) : null,
                ["key_fingerprint"] = fp,
                ["connected_at_capture"] = lastFp is null ? "unknown" : PhoneFacts.Bool(string.Equals(lastFp, fp, StringComparison.OrdinalIgnoreCase)),
                ["last_connected_utc"] = ms.Success ? PhoneFacts.FromUnixMs(long.Parse(ms.Groups["ms"].Value, CultureInfo.InvariantCulture)) : null,
            }, "dumpsys adb"));
        }
        return rows;
    }

    // ---------------------------------------------------------------- running processes

    internal static (List<Fact> Rows, int Threads, int Kernel, int Recovered, int Truncated) Processes(string moduleId, IEnumerable<string> lines, IReadOnlyDictionary<int, string> fullNames)
    {
        var rows = new List<Fact>();
        int threads = 0, kernel = 0, recovered = 0, truncated = 0;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var header = false;
        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (!header) { header = line.StartsWith("LABEL", StringComparison.Ordinal) && line.Contains("PID", StringComparison.Ordinal); continue; }
            var c = line.Split((char[]?)null, 17, StringSplitOptions.RemoveEmptyEntries);
            if (c.Length < 17 || !c[0].StartsWith("u:", StringComparison.Ordinal)) continue;
            if (c[2] != c[3]) { threads++; continue; } // a thread row, not a process
            if (c[4] == "2" || c[2] == "2" || c[5] == "0") { kernel++; continue; } // kernel threads (parent kthreadd, no memory image)
            if (!seen.Add(c[2])) continue;
            // ps prints the kernel's 15-character thread name (Android keeps the TAIL of a long process name: 58 of 59 matched on the real phone); the full name comes from the activity manager's pid list or an am_proc_start line, accepted only when it extends the printed name.
            var name = c[16].Trim();
            if (int.TryParse(c[2], NumberStyles.None, CultureInfo.InvariantCulture, out var pid) && fullNames.TryGetValue(pid, out var full)
                && full.Length > name.Length && (full.EndsWith(name, StringComparison.Ordinal) || full.StartsWith(name, StringComparison.Ordinal))) { name = full; recovered++; }
            var cut = name.Length == 15;
            if (cut) truncated++;
            rows.Add(Fact(moduleId, PhoneFacts.RunningProcesses, new()
            {
                ["process_name"] = name,
                ["name_truncated"] = cut ? "true" : null,
                ["user_account"] = c[1],
                ["process_id"] = c[2],
                ["parent_process_id"] = c[4],
                ["cpu_time"] = c[15],
                ["security_label"] = c[0],
                ["process_kind"] = c[1].StartsWith("u0_a", StringComparison.Ordinal) || c[1].StartsWith("u", StringComparison.Ordinal) && c[1].Contains("_a", StringComparison.Ordinal) ? "App process" : "System process",
            }, "ps -A -T"));
        }
        return (rows, threads, kernel, recovered, truncated);
    }

    // ---------------------------------------------------------------- logcat curation

    [GeneratedRegex(@"^(?<mo>\d\d)-(?<d>\d\d) (?<h>\d\d):(?<mi>\d\d):(?<s>\d\d)\.(?<ms>\d{3})\s+(?:(?<uid>\S+)\s+)?(?<pid>\d+)\s+(?<tid>\d+) (?<lvl>[VDIWEFS]) (?<tag>[^:]*?)\s*: (?<msg>.*)$")] private static partial Regex LogRx();
    [GeneratedRegex(@"(?:ACTION_PACKAGE_|android\.intent\.action\.PACKAGE_)(?<a>ADDED|REMOVED|FULLY_REMOVED|REPLACED)\b")] private static partial Regex PkgActRx();
    [GeneratedRegex(@"(?:package|pkg)\s*[:=]\s*(?<p>[A-Za-z][\w]*(?:\.[\w]+)+)")] private static partial Regex PkgNameRx();
    [GeneratedRegex(@"USB_STATE=(?<s>CONNECTED|DISCONNECTED)")] private static partial Regex UsbRx();

    internal sealed class LogRule
    {
        public int Lines, Rows;
    }

    internal sealed record LogResult(List<Fact> Events, List<Fact> Starts, List<(Fact Row, string Process, string? Pid, DateTimeOffset? At)> Crashes,
        Dictionary<string, LogRule> Rules, Dictionary<string, int> LinesByBuffer, int Unparsed, int SystemStartsDropped, Dictionary<int, string> PidNames,
        Dictionary<string, LogSpan> Spans, Dictionary<string, DateTime> FirstLocalByEvent);

    /// <summary>Every dated line of one log buffer, to state its earliest and latest time. A phone whose clock was not yet set stamps early lines years back (1970/1971): lines more than 30 days before the latest are counted apart, not used as the start.</summary>
    internal sealed class LogSpan
    {
        private readonly List<DateTime> _times = new();
        public void Add(DateTime t) => _times.Add(t);
        public int Count => _times.Count;

        public (DateTime Earliest, DateTime Latest, int ClockUnset)? Range()
        {
            if (_times.Count == 0) return null;
            var max = _times.Max();
            var floor = max.AddDays(-30);
            var kept = _times.Where(t => t >= floor).ToList();
            return (kept.Min(), max, _times.Count - kept.Count);
        }

        public string Describe(string name)
        {
            if (Range() is not { } r) return $"{name}: no dated lines";
            var span = r.Latest - r.Earliest;
            return $"{name}: {r.Earliest:yyyy-MM-dd HH:mm:ss} to {r.Latest:yyyy-MM-dd HH:mm:ss} phone time ({(span.TotalHours >= 1 ? $"{(int)span.TotalHours} h {span.Minutes} min" : $"{(int)span.TotalMinutes} min")}, {Count:N0} dated line{(Count == 1 ? "" : "s")}" +
                   (r.ClockUnset > 0 ? $"; {r.ClockUnset:N0} line{(r.ClockUnset == 1 ? "" : "s")} stamped before the phone's clock was set were left out of the start" : "") + ")";
        }
    }

    private sealed record Hit(DateTime Local, string Kind, string Key, string? Package, string Detail, string Raw, string Buffer);

    /// <summary>Act-level events from the SYSTEM / EVENT / RADIO sections. One act is one row: a burst of lines about the same thing (an install broadcast and its follow-ups, an unlock and its receivers) is merged, every original line is kept in raw_lines.</summary>
    internal static LogResult Logcat(string moduleId, IEnumerable<(string Buffer, string Line)> lines, DateTime dumpLocal, Clock clock)
    {
        // Every rule is named up front so a rule that matched nothing prints "0 -> 0" instead of vanishing from the disclosure.
        var rules = RuleNames.ToDictionary(n => n, _ => new LogRule(), StringComparer.Ordinal);
        var pidNames = new Dictionary<int, string>();
        var byBuffer = new Dictionary<string, int>(StringComparer.Ordinal);
        var spans = new Dictionary<string, LogSpan>(StringComparer.Ordinal);
        LogRule R(string n) => rules.TryGetValue(n, out var r) ? r : rules[n] = new LogRule();
        var hits = new List<Hit>();
        var procs = new Dictionary<string, (string Uid, DateTime First, DateTime Last, int Count, HashSet<string> Kinds, string Raw)>(StringComparer.Ordinal);
        var crashHits = new List<(DateTime T, string Kind, string Process, string? Pid, string Detail, string Raw)>();
        int unparsed = 0, sysStarts = 0;
        var screenToggled = false;
        var powerStates = new List<Hit>();
        foreach (var (buffer, raw) in lines)
        {
            byBuffer[buffer] = byBuffer.GetValueOrDefault(buffer) + 1;
            var m = LogRx().Match(raw);
            if (!m.Success) { if (raw.Length > 0 && !raw.StartsWith("---------", StringComparison.Ordinal)) unparsed++; continue; }
            var month = int.Parse(m.Groups["mo"].Value, CultureInfo.InvariantCulture);
            var year = month > dumpLocal.Month ? dumpLocal.Year - 1 : dumpLocal.Year;
            if (!int.TryParse(m.Groups["d"].Value, out var day) || !int.TryParse(m.Groups["h"].Value, out var h) || !int.TryParse(m.Groups["mi"].Value, out var mi) || !int.TryParse(m.Groups["s"].Value, out var s))
                continue;
            DateTime t;
            try { t = new DateTime(year, month, day, h, mi, s); } catch (ArgumentOutOfRangeException) { continue; }
            if (!spans.TryGetValue(buffer, out var span)) spans[buffer] = span = new LogSpan();
            span.Add(t);
            var tag = m.Groups["tag"].Value;
            var msg = m.Groups["msg"].Value;
            var rawCapped = Cap(raw, 400);
            switch (tag)
            {
                case "screen_toggled":
                    screenToggled = true;
                    R("screen on/off").Lines++;
                    hits.Add(new(t, "screen", msg.Trim() == "1" ? "Screen turned on" : "Screen turned off", null, "", rawCapped, buffer));
                    continue;
                case "power_screen_state":
                    R("screen on/off").Lines++;
                    powerStates.Add(new(t, "screen", msg.TrimStart('[').StartsWith('1') ? "Screen turned on" : "Screen turned off", null, "", rawCapped, buffer));
                    continue;
                case "boot_progress_start":
                    R("phone started up").Lines++;
                    hits.Add(new(t, "boot", "Phone started up", null, "", rawCapped, buffer));
                    continue;
                case "am_crash" or "am_anr":
                {
                    R("app crash or not-responding").Lines++;
                    var parts = msg.Trim('[', ']', ' ').Split(',', 6);
                    if (parts.Length >= 5)
                        crashHits.Add((t, tag == "am_crash" ? "App crash (system log)" : "App not responding (system log)", parts[2], parts[1],
                            Cap(string.Join(", ", parts.Skip(4)), 240), rawCapped));
                    continue;
                }
                case "am_proc_start":
                {
                    var parts = msg.Trim('[', ']', ' ').Split(',', 6);
                    if (parts.Length < 5) continue;
                    if (int.TryParse(parts[1], out var ppid) && parts[3].Length > 0) pidNames[ppid] = parts[3];
                    if (!int.TryParse(parts[2], out var puid) || puid < 10000) { sysStarts++; continue; } // uids under 10000 are the platform's own processes
                    var pn = parts[3];
                    var (_, first, last, count, kinds, rawFirst) = procs.GetValueOrDefault(pn, (parts[2], t, t, 0, new HashSet<string>(StringComparer.Ordinal), rawCapped));
                    kinds.Add(parts[4]);
                    procs[pn] = (parts[2], t < first ? t : first, t > last ? t : last, count + 1, kinds, rawFirst);
                    R("process start (app uids)").Lines++;
                    continue;
                }
            }
            if (msg.Contains("ACTION_USER_PRESENT", StringComparison.Ordinal) || msg.Contains("android.intent.action.USER_PRESENT", StringComparison.Ordinal))
            {
                R("phone unlocked").Lines++;
                hits.Add(new(t, "unlock", "Phone unlocked", null, "", rawCapped, buffer));
            }
            else if (PkgActRx().Match(msg) is { Success: true } pa)
            {
                var pk = PkgNameRx().Match(msg);
                if (!pk.Success) { R("package broadcast with no app name (kept in the raw bugreport, not a row)").Lines++; continue; } // which app? unknown: no act can be stated
                R("app installed or removed").Lines++;
                hits.Add(new(t, "pkg", pa.Groups["a"].Value, pk.Groups["p"].Value, "", rawCapped, buffer));
            }
            else if (tag == "UsbDeviceManager" && UsbRx().Match(msg) is { Success: true } us)
            {
                R("USB cable connected or removed").Lines++;
                hits.Add(new(t, "usb", us.Groups["s"].Value == "CONNECTED" ? "USB cable connected" : "USB cable disconnected", null, "", rawCapped, buffer));
            }
            else if (tag == "AdbDebuggingManager" && msg.StartsWith("Logging key", StringComparison.Ordinal))
            {
                R("USB debugging used by a computer").Lines++;
                hits.Add(new(t, "adb", "USB debugging used by a trusted computer", null, "", "AdbDebuggingManager: Logging key (the key itself is not copied)", buffer));
            }
        }
        if (!screenToggled) hits.AddRange(powerStates); // power_screen_state is the same act as screen_toggled: used only when the other is absent

        var events = new List<Fact>();
        var firstByEvent = new Dictionary<string, DateTime>(StringComparer.Ordinal);
        void Emit(string ev, string? package, string detail, List<Hit> group, string rule)
        {
            firstByEvent[ev] = firstByEvent.TryGetValue(ev, out var fe) && fe < group[0].Local ? fe : group[0].Local;
            var f = new Dictionary<string, string?>
            {
                ["event"] = ev, ["package"] = package, ["detail"] = detail.Length > 0 ? detail : null,
                ["log_buffer"] = string.Join("; ", group.Select(g => g.Buffer).Distinct()),
                ["record_count"] = Num(group.Count),
                ["raw_lines"] = string.Join(" || ", group.Select(g => g.Raw)),
            };
            PutTime(f, "timestamp", group[0].Local, clock);
            events.Add(Fact(moduleId, LogEvents, f, "logcat in the bugreport"));
            R(rule).Rows++;
        }
        foreach (var kindGroup in hits.GroupBy(h => h.Kind))
        {
            var ordered = kindGroup.OrderBy(h => h.Local).ThenBy(h => h.Key, StringComparer.Ordinal).ToList();
            if (kindGroup.Key == "pkg")
            {
                foreach (var byPkg in ordered.GroupBy(h => h.Package ?? "?" + h.Raw)) // an event with no package name is its own row: nameless events are never merged
                {
                    var burst = new List<Hit>();
                    void Flush()
                    {
                        if (burst.Count == 0) return;
                        var acts = burst.Select(b => b.Key).ToHashSet(StringComparer.Ordinal);
                        var ev = acts.Contains("FULLY_REMOVED") ? "App uninstalled" : acts.Contains("REPLACED") || acts.Contains("REMOVED") && acts.Contains("ADDED") ? "App updated"
                            : acts.Contains("ADDED") ? "App installed" : "App removed (to be replaced)";
                        Emit(ev, burst[0].Package, "", burst, "app installed or removed");
                        burst = new List<Hit>();
                    }
                    foreach (var h in byPkg.OrderBy(h => h.Local))
                    {
                        if (burst.Count > 0 && (h.Local - burst[^1].Local).TotalSeconds > 20) Flush();
                        burst.Add(h);
                    }
                    Flush();
                }
                continue;
            }
            var window = kindGroup.Key is "unlock" ? 5 : kindGroup.Key is "adb" ? 30 : 3;
            var cur = new List<Hit>();
            foreach (var h in ordered)
            {
                if (cur.Count > 0 && (h.Local - cur[^1].Local).TotalSeconds > window || cur.Count > 0 && cur[0].Key != h.Key)
                {
                    Emit(cur[0].Key, null, "", cur, RuleOf(kindGroup.Key));
                    cur = new List<Hit>();
                }
                cur.Add(h);
            }
            if (cur.Count > 0) Emit(cur[0].Key, null, "", cur, RuleOf(kindGroup.Key));
        }
        events = events.OrderBy(e => e.Fields.GetValueOrDefault("timestamp_utc") ?? e.Fields.GetValueOrDefault("timestamp_local"), StringComparer.Ordinal).ToList();

        var starts = new List<Fact>();
        foreach (var (name, v) in procs.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            var f = new Dictionary<string, string?>
            {
                ["process_name"] = name, ["package"] = PackageOf(name), ["user_id"] = v.Uid, ["start_count"] = Num(v.Count),
                ["start_reasons"] = string.Join("; ", v.Kinds.OrderBy(x => x, StringComparer.Ordinal)), ["record_count"] = Num(v.Count),
            };
            PutTime(f, "first_started", v.First, clock);
            PutTime(f, "last_started", v.Last, clock);
            starts.Add(Fact(moduleId, ProcessStarts, f, "event log in the bugreport"));
        }
        R("process start (app uids)").Rows = starts.Count;

        var crashes = new List<(Fact, string, string?, DateTimeOffset?)>();
        foreach (var c in crashHits)
        {
            var f = new Dictionary<string, string?>
            {
                ["crash_kind"] = c.Kind, ["process"] = c.Process, ["package"] = PackageOf(c.Process), ["process_id"] = c.Pid, ["crash_cause"] = c.Detail, ["record_count"] = "1",
                ["raw_lines"] = c.Raw,
            };
            PutTime(f, "timestamp", c.T, clock);
            crashes.Add((Fact(moduleId, CrashHistory, f, "event log in the bugreport"), c.Process, c.Pid, clock.ToUtc(c.T)));
        }
        return new LogResult(events, starts, crashes, rules, byBuffer, unparsed, sysStarts, pidNames, spans, firstByEvent);
    }

    // ---------------------------------------------------------------- older history: usage-statistics events and the boot-reason history

    [GeneratedRegex(@"^\s+time=""(?<t>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)""\s+type=(?<type>[A-Z_]+)")] private static partial Regex UsageEventRx();

    internal sealed record UsageResult(List<Fact> Rows, int Lines, int Duplicates, int KeyguardShown, int CoveredByLog, DateTime? Earliest, DateTime? Latest);

    /// <summary>'dumpsys usagestats' keeps the last 24 hours of device-level events with second precision, longer than the log buffers: screen on/off, lock-screen hidden (the phone was unlocked) and device shutdown.
    /// App foreground events are not read (App Usage owns them); KEYGUARD_SHOWN follows the screen going off, so it is counted, not a row. An event the live log already carries (at or after the log's first such row) is dropped: one act, one row.</summary>
    internal static UsageResult UsageEvents(string moduleId, IEnumerable<string> lines, Clock clock, IReadOnlyDictionary<string, DateTime> loggedFirst)
    {
        var rows = new List<Fact>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int n = 0, dup = 0, shown = 0, covered = 0;
        DateTime? min = null, max = null;
        foreach (var line in lines)
        {
            var m = UsageEventRx().Match(line);
            if (!m.Success || !DateTime.TryParseExact(m.Groups["t"].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) continue;
            var ev = m.Groups["type"].Value switch
            {
                "SCREEN_INTERACTIVE" => "Screen turned on", "SCREEN_NON_INTERACTIVE" => "Screen turned off",
                "KEYGUARD_HIDDEN" => "Phone unlocked", "DEVICE_SHUTDOWN" => "Phone shut down", "KEYGUARD_SHOWN" => "shown", _ => null,
            };
            if (ev is null) continue;
            if (ev == "shown") { shown++; continue; }
            n++;
            if (!seen.Add(m.Groups["t"].Value + "|" + ev)) { dup++; continue; } // the dump lists the same device event a second time
            if (loggedFirst.TryGetValue(ev, out var first) && t >= first) { covered++; continue; }
            min = min is null || t < min ? t : min;
            max = max is null || t > max ? t : max;
            var f = new Dictionary<string, string?>
            {
                ["event"] = ev, ["package"] = null, ["detail"] = "From the phone's usage-statistics history (last 24 hours before capture)",
                ["log_buffer"] = "usagestats", ["record_count"] = "1", ["raw_lines"] = Cap(line.Trim(), 400),
            };
            PutTime(f, "timestamp", t, clock);
            rows.Add(Fact(moduleId, LogEvents, f, "dumpsys usagestats in the bugreport"));
        }
        return new UsageResult(rows, n, dup, shown, covered, min, max);
    }

    /// <summary>persist.sys.boot.reason.history: the last boot reasons Android recorded, each with an epoch-seconds time. Older than any log buffer. Rows are "reason,epoch" (the reason may itself hold commas).</summary>
    internal static List<Fact> BootHistory(string moduleId, IEnumerable<string> propertyLines)
    {
        const string Key = "[persist.sys.boot.reason.history]: [";
        var rows = new List<Fact>();
        var block = new StringBuilder();
        var inside = false;
        foreach (var l in propertyLines)
        {
            if (!inside && l.StartsWith(Key, StringComparison.Ordinal)) { inside = true; block.Append(l[Key.Length..]).Append('\n'); }
            else if (inside) block.Append(l).Append('\n');
            if (inside && l.TrimEnd().EndsWith(']')) break;
            if (block.Length > 8192) break;
        }
        foreach (var entry in block.ToString().TrimEnd().TrimEnd(']').Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var cut = entry.LastIndexOf(',');
            if (cut <= 0 || !long.TryParse(entry[(cut + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var epoch) || epoch < 946684800 || epoch > 4102444800) continue;
            var reason = entry[..cut];
            var head = reason.Split(',')[0];
            var f = new Dictionary<string, string?>
            {
                ["event"] = head switch { "shutdown" => "Phone shut down", "reboot" => "Phone restarted", _ => "Phone boot reason recorded" },
                ["package"] = null, ["detail"] = "Boot reason recorded by Android: " + reason, ["log_buffer"] = "boot reason history", ["record_count"] = "1", ["raw_lines"] = Cap(entry, 400),
                ["timestamp_utc"] = PhoneFacts.Utc(DateTimeOffset.FromUnixTimeSeconds(epoch)),
            };
            rows.Add(Fact(moduleId, LogEvents, f, "persist.sys.boot.reason.history in the bugreport"));
        }
        return rows;
    }

    internal static readonly string[] RuleNames =
    {
        "screen on/off", "phone unlocked", "app installed or removed", "USB cable connected or removed", "USB debugging used by a computer",
        "phone started up", "app crash or not-responding", "process start (app uids)", "package broadcast with no app name (kept in the raw bugreport, not a row)",
    };

    private static string RuleOf(string kind) => kind switch
    {
        "screen" => "screen on/off", "boot" => "phone started up", "unlock" => "phone unlocked", "usb" => "USB cable connected or removed",
        "adb" => "USB debugging used by a computer", _ => "app installed or removed",
    };
}
