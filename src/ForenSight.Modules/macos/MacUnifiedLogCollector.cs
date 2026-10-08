using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Unified Logs sub-collector — Gateway #25 (docs/gateways/macos-unified-logs.md, APPROVED
/// 2026-10-09, Option A): ONE curated, OR'd <c>log show --style ndjson --predicate</c> pass over the
/// live host, keeping only rows that record an act a person performed (sudo, ssh, unlock, wrong
/// password, Gatekeeper/XProtect, manual profile install). Never <c>log collect</c>, never
/// <c>--info</c>/<c>--debug</c>. Parsing is a pure function (<see cref="Parse"/>) separate from the spawn.
/// </summary>
internal static class MacUnifiedLogCollector
{
    private const string Sub = "Unified Logs";
    private const string LogBinary = "/usr/bin/log";
    private const string UsersDir = "/var/db/dslocal/nodes/Default/users";
    private static readonly TimeSpan Timeout = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan MergeWindow = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan RxTimeout = TimeSpan.FromSeconds(1);

    // The cheap process/subsystem conjunct always comes first (§1: run time follows rows matched).
    internal const string Predicate =
        "(process == 'sudo' AND eventMessage CONTAINS 'COMMAND=') OR " +
        "((process == 'sshd' OR process == 'sshd-session') AND (eventMessage BEGINSWITH 'Accepted ' OR eventMessage BEGINSWITH 'Failed ' OR eventMessage BEGINSWITH 'Invalid user ')) OR " +
        "(process == 'screensharingd' AND eventMessage BEGINSWITH 'Authentication') OR " +
        "(process == 'loginwindow' AND (eventMessage CONTAINS 'com.apple.sessionagent.screenIsLocked, to value:0' OR eventMessage CONTAINS '[Login1 doLogin] | shortUsername' OR eventMessage CONTAINS 'APEventTouchID')) OR " +
        "(process == 'opendirectoryd' AND category == 'auth' AND (eventMessage BEGINSWITH 'Authentication failed for' OR eventMessage BEGINSWITH 'Password changed for' OR eventMessage BEGINSWITH 'Failed to change password')) OR " +
        "(process == 'CoreServicesUIAgent' AND (eventMessage CONTAINS 'malwareCheckEnded' OR eventMessage CONTAINS 'rejection record')) OR " +
        "(subsystem == 'com.apple.XProtectFramework.PluginAPI' AND category == 'XPEvent.structured' AND NOT eventMessage CONTAINS 'NoThreatDetected' AND NOT eventMessage CONTAINS '\"Success\"') OR " +
        "(subsystem == 'com.apple.ManagedClient' AND eventMessage CONTAINS 'Source: Manual')";

    private const string LabSub = "Unified Logs (Lab)";
    private static readonly TimeSpan LabTimeout = TimeSpan.FromMinutes(10);
    private const int MaxBtRaw = 20;
    private static readonly TimeSpan TouchIdWindow = TimeSpan.FromSeconds(10);

    // Gateway #25 §9: ONLY the Lab-only clauses — the Live clauses already run via macos.artifacts.
    internal const string LabPredicate =
        "(process == 'sharingd' AND ((category == 'Metrics' AND eventMessage CONTAINS 'AirDrop.TransferResult') OR eventMessage BEGINSWITH 'Successfully issued sandbox extension for')) OR " +
        "(process == 'bluetoothd' AND category == 'Server.TimeLine.Device' AND (eventMessage BEGINSWITH 'Device connected' OR eventMessage BEGINSWITH 'Device disconnected')) OR " +
        "(process == 'powerd' AND category == 'sleepWake' AND (eventMessage BEGINSWITH 'Entering Sleep state due to' OR eventMessage BEGINSWITH 'Wake from') AND NOT eventMessage CONTAINS 'Maintenance' AND NOT eventMessage CONTAINS 'Sleep Service' AND NOT eventMessage CONTAINS 'Notification Wake') OR " +
        "(process == 'loginwindow' AND (eventMessage CONTAINS 'com.apple.sessionagent.screenIsLocked, to value:1' OR eventMessage CONTAINS 'logout state: LogoutComplete')) OR " +
        "(process == 'ReportCrash' AND eventMessage BEGINSWITH 'recordCrashEvent') OR " +
        "(process == 'sysextd' AND eventMessage CONTAINS ' now in state ') OR " +
        "(process == 'NetAuthSysAgent' AND eventMessage BEGINSWITH 'URL = ') OR " +
        "(process == 'kernel' AND eventMessage CONTAINS 'USBMSC') OR " +
        "(process == 'securityd' AND eventMessage CONTAINS[c] 'Safe Storage' AND (eventMessage BEGINSWITH 'displaying keychain prompt' OR eventMessage BEGINSWITH 'ObjectAcl REJECTS')) OR " +
        "(process == 'socketfilterfw' AND eventMessage CONTAINS 'Deny')";

    private static readonly Regex BtId = new(@"cbuuid:\s*(?<v>[0-9A-Fa-f-]+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex BtName = new(@"devicename:\s*(?<v>[^,}]*)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SleepQuoted = new(@"'(?<v>[^']*)'", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex CrashLog = new(@"log: '(?<v>[^']*)'", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex CrashApp = new(@"^(?<v>.+?)-\d{4}-\d{2}-\d{2}-", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SysExt = new(@"extension (?<id>\S+?)/teamID\(""(?<t>[^""]*)""\) version (?<v>\S+) now in state (?<s>\S+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex UsbMsc = new(@"USBMSC Identifier \(non-unique\): (?<s>\S+) 0x(?<v>[0-9a-fA-F]+) 0x(?<p>[0-9a-fA-F]+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SandboxPath = new(@"^Successfully issued sandbox extension for (?<v>.+?)(?: to |$)", RegexOptions.Compiled | RegexOptions.Singleline, RxTimeout);

    private const int MaxRaw = 20; // raw messages kept per merged/collapsed fact
    private static readonly string[] TrustedPrefixes = { "/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/Library/Apple/" };
    private static readonly Regex ScreenUser = new(@"User Name:\s*(?<v>.+?)(?:\s+::\s+|\s*$)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex ScreenAddr = new(@"Viewer Address:\s*(?<v>\S+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SudoLine = new(@"^\s*(?<user>\S+)\s+:\s+(?<rest>.*)$", RegexOptions.Compiled | RegexOptions.Singleline, RxTimeout);
    private static readonly Regex SshAccepted = new(@"^Accepted (?<m>\S+) for (?<u>\S+) from (?<ip>\S+) port", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SshFailed = new(@"^Failed (?<m>\S+) for (?:invalid user )?(?<u>\S+) from (?<ip>\S+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SshInvalid = new(@"^Invalid user (?<u>\S*) from (?<ip>\S+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex ShortUser = new(@"shortUsername\W+(?<u>[^\s,;|]+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex OdGuid = new(@"for (?:<private>|\S+)\s*\((?<g>[0-9A-Fa-f-]{36})\)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex OdName = new(@"^(?:Password changed for|Failed to change password for)\s+(?<u>[^\s(]+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkUrl = new(@"LSDownloadDestinationURLKey = ""(?<v>[^""]*)""", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkRisk = new(@"LSDownloadRiskCategoryKey = (?<v>[^;\s]+)", RegexOptions.Compiled, RxTimeout);

    /// <summary>S1: SIP-protected install locations only (/usr/local is NOT trusted); with SIP disabled a root attacker can still write here.</summary>
    internal static bool IsTrustedImage(string path) =>
        path == "/kernel" || (path.Length > 0 && !path.Contains("/../", StringComparison.Ordinal) && !path.EndsWith("/..", StringComparison.Ordinal)
            && TrustedPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)));

    internal sealed record ParseStats(
        Dictionary<string, int> PerEvent, int Rows, int Malformed, int Merged, DateTimeOffset? First, DateTimeOffset? Last,
        int RawDropped = 0, int TouchIdFolded = 0, int BtCollapsed = 0, int SysextDeduped = 0, int Untrusted = 0,
        int Unrecognised = 0, int Exceptions = 0, int Skipped = 0);

    public static Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct) =>
        RunAsync(moduleId, context, ct, Sub, Predicate, Timeout);

    /// <summary>Gateway #25 §9 Lab tier: the Lab-only clauses, 10-minute timeout, own sub-artifact name.</summary>
    public static Task<IReadOnlyList<Fact>> CollectLabAsync(string moduleId, CollectionContext context, CancellationToken ct) =>
        RunAsync(moduleId, context, ct, LabSub, LabPredicate, LabTimeout);

    private static async Task<IReadOnlyList<Fact>> RunAsync(
        string moduleId, CollectionContext context, CancellationToken ct, string sub, string predicate, TimeSpan timeout)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();
        if (!File.Exists(LogBinary))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: '{LogBinary}' not present — skipped.");
            return Array.Empty<Fact>();
        }

        var users = LoadUsers(UsersDir, context, moduleId, sub);
        var acc = new Accumulator(users.ByGuid, users.ByUid);
        var timedOut = false;
        try
        {
            // S2: stdout streams line by line through the parser, so no output-size cap can discard the evidence.
            var r = await ProcessRunner.RunAsync(LogBinary, new[] { "show", "--style", "ndjson", "--predicate", predicate },
                moduleId, sub, context.Footprint, ct, timeout, stdoutLineSink: acc.AddLine);
            if (r.ExitCode != 0)
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: 'log show' exited {r.ExitCode} — parsing whatever it emitted. {Truncate(EncryptionScan.Sanitize(r.StdErr))}");
        }
        catch (TimeoutException) { timedOut = true; }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: 'log show' failed ({ex.GetType().Name}) — keeping the rows read before the failure.");
        }

        var facts = acc.Finish(moduleId, sub, out var stats);
        Disclose(moduleId, context, sub, facts.Count, stats, users.Readable, timedOut, timeout);
        return facts;
    }

    private static string Truncate(string s) => s.Length > 200 ? s[..200] : s;

    private static void Disclose(string moduleId, CollectionContext context, string sub, int factCount, ParseStats s, bool usersReadable, bool timedOut, TimeSpan timeout)
    {
        var perEvent = s.PerEvent.Count == 0 ? "none" : string.Join(", ", s.PerEvent.OrderBy(k => k.Key).Select(k => $"{k.Key} {k.Value:N0}"));
        var window = s.First is null ? "no rows" : $"{s.First.Value.ToUniversalTime():O} to {s.Last!.Value.ToUniversalTime():O}";
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: one curated 'log show --style ndjson' pass (no log collect, no --info/--debug) matched {s.Rows:N0} row(s) → {factCount:N0} fact(s): " +
            $"{s.Rows:N0} = {factCount:N0} emitted + {s.Merged:N0} merged within {MergeWindow.TotalSeconds:0} s per event+user+outcome+target + {s.TouchIdFolded:N0} Touch ID match(es) folded into unlocks + " +
            $"{s.BtCollapsed:N0} Bluetooth row(s) summarised per device-UTC-day + {s.SysextDeduped:N0} system-extension row(s) deduplicated. " +
            $"Also: {s.Untrusted:N0} row(s) from non-system binaries reported as 'Log Entry From Non-System Binary'; {s.Unrecognised:N0} matched-but-unrecognised row(s) dropped; {s.Skipped:N0} deliberately skipped (crash record with no report path); " +
            $"{s.Malformed:N0} malformed line(s); {s.Exceptions:N0} per-row exception(s) isolated. Per event: {perEvent}. " +
            $"Retained window of the matched rows: {window} — the unified log only holds what its ring buffer still retains, so earlier activity is NOT reported. " +
            (timedOut ? $"TRUNCATED BY TIMEOUT: 'log show' was killed after {timeout.TotalMinutes:0} min; the rows read before then are reported, window {window}. " : "") +
            (s.RawDropped > 0 ? $"Raw messages are capped at {MaxRaw} per merged/summarised fact; {s.RawDropped:N0} raw message(s) beyond the cap were dropped (counts stay exact in record_count and the *_count fields). " : "") +
            "Trust rule: a row is attributed to a system component only when its process image path starts with /System/, /usr/bin/, /usr/sbin/, /usr/libexec/ or /Library/Apple/ (or is the kernel); /usr/local/ is not trusted. " +
            "With SIP disabled a root attacker can still write to those locations, so the rule is a filter against ordinary user-compiled impostors, not proof of provenance. " +
            "Apple redacts dynamic arguments as <private> at write time and root does not unredact; opendirectoryd failed-password rows therefore carry only a GeneratedUID" +
            (usersReadable ? ", resolved to account names from the local directory plists where possible." : ", and the local directory plists were NOT readable at this privilege, so GUIDs and uids are shown unresolved.") +
            " user_account comes from the log message ('log message') or, only for a logging process uid of 500 or more, from that uid ('logging process uid'); a uid below 500 is the writing daemon and is never reported as the user." +
            " Reading the diagnostics store may update the atime of tracev3 files, /var/db/uuidtext and the dyld shared-cache string files, and the 'log' child is itself recorded in the unified log." +
            (sub == LabSub
                ? " Bluetooth days are UTC days. Declined categories (never queried): Wi-Fi association (every SSID is redacted), volume mounts (volume name is <private>), app launches (knowledgeC App Usage covers them), TCC prompts (TCC.db is collected)."
                : " USB attach events are NOT collected by this Live tier."));
    }

    // ---- account resolution (dslocal user plists; root-only on a live host, degrades to unresolved) ---------

    internal sealed record Users(Dictionary<string, string> ByGuid, Dictionary<int, string> ByUid, bool Readable);

    internal static Users LoadUsers(string dir, CollectionContext context, string moduleId, string sub = Sub)
    {
        var byGuid = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var byUid = new Dictionary<int, string>();
        var readable = false;
        try
        {
            foreach (var f in Directory.EnumerateFiles(dir, "*.plist"))
            {
                try
                {
                    using var fs = ReadOnlyOpen.Open(f);
                    if (PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(fs)) is not Dictionary<string, object?> d)
                        continue;
                    readable = true;
                    var name = First(d, "name");
                    if (name is null) continue;
                    if (First(d, "generateduid") is { } g) byGuid[g] = name;
                    if (int.TryParse(First(d, "uid"), NumberStyles.None, CultureInfo.InvariantCulture, out var uid)) byUid[uid] = name;
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: '{dir}' not readable ({ex.GetType().Name}) — account GUIDs/uids left unresolved.");
        }
        return new Users(byGuid, byUid, readable);

        static string? First(Dictionary<string, object?> d, string key) =>
            d.TryGetValue(key, out var v) && v is List<object?> l && l.Count > 0 ? l[0] as string : null;
    }

    // ---- pure parse: ndjson text → merged facts ----------------------------------------------------------

    private sealed class Row
    {
        public string Event = "";
        public DateTimeOffset Time, Last;
        public string? Account, AccountSource, Outcome, Command, RunAs, Cwd, Remote, Method, FilePath, Risk, Process, ProcessPath, Target;
        public Dictionary<string, string> Extra = new();
        public bool NoMerge;
        public int Count = 1;
        public List<string> Messages = new();
    }

    internal static IReadOnlyList<Fact> Parse(
        string moduleId, string ndjson, IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid, out ParseStats stats, string sub = Sub)
    {
        var acc = new Accumulator(byGuid, byUid);
        foreach (var line in ndjson.Split('\n'))
            acc.AddLine(line);
        return acc.Finish(moduleId, sub, out stats);
    }

    private sealed class Accumulator
    {
        private readonly List<Row> _rows = new();
        private readonly IReadOnlyDictionary<string, string> _byGuid;
        private readonly IReadOnlyDictionary<int, string> _byUid;
        private int _malformed, _exceptions, _unrecognised, _skipped, _untrusted;

        public Accumulator(IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid) { _byGuid = byGuid; _byUid = byUid; }

        // Never throws: one bad row must not abort the tier (it also runs on ProcessRunner's reader thread).
        public void AddLine(string line)
        {
            try
            {
                if (line.Trim().Length == 0) return;
                if (line[0] != '{') { _malformed++; return; }
                using var doc = JsonDocument.Parse(line);
                var r = doc.RootElement;
                if (r.ValueKind != JsonValueKind.Object) { _malformed++; return; }
                if (!r.TryGetProperty("eventMessage", out var m) || m.ValueKind != JsonValueKind.String)
                {
                    if (!r.TryGetProperty("finished", out _)) _malformed++; // count/finished trailer is not a row
                    return;
                }
                var ts = r.TryGetProperty("timestamp", out var tv) && tv.ValueKind == JsonValueKind.String ? tv.GetString() ?? "" : "";
                if (!TryTime(ts, out var time)) { _malformed++; return; }

                var path = EncryptionScan.Sanitize(r.TryGetProperty("processImagePath", out var pv) && pv.ValueKind == JsonValueKind.String ? pv.GetString() ?? "" : "");
                var trusted = IsTrustedImage(path);
                var row = Classify(r, m.GetString() ?? "", time, path, _byGuid, _byUid);
                if (row is { Event.Length: 0 }) { _skipped++; return; }
                if (row is null)
                {
                    if (trusted) { _unrecognised++; return; }
                    row = MakeRow(r, time, path, m.GetString() ?? "", _byUid);
                    row.Event = "";
                }
                if (!trusted)
                {
                    var impersonated = row.Event.Length == 0 ? "(message matched no known shape)" : row.Event;
                    row = new Row { Event = "Log Entry From Non-System Binary", Time = time, Last = time, Process = row.Process, ProcessPath = path, Messages = row.Messages, Target = impersonated + "\u0002" + path };
                    row.Extra["impersonated_event"] = impersonated;
                    _untrusted++;
                }
                _rows.Add(row);
            }
            catch (JsonException) { _malformed++; }
            catch (Exception ex) when (ex is not OperationCanceledException) { _exceptions++; }
        }

        public IReadOnlyList<Fact> Finish(string moduleId, string sub, out ParseStats stats)
        {
            var rows = _rows;
            int rawDropped = 0;

            // Touch ID (§9 A): each match is consumed by at most one unlock (nearest unclaimed match within 10 s before it).
            var matches = rows.Where(x => x.Event == "Touch ID Match").OrderBy(x => x.Time).ToList();
            var used = new HashSet<Row>();
            foreach (var u in rows.Where(x => x.Event == "Screen Unlocked").OrderBy(x => x.Time))
            {
                var hit = matches.LastOrDefault(t => !used.Contains(t) && t.Time <= u.Time && u.Time - t.Time <= TouchIdWindow);
                if (hit is not null) used.Add(hit);
                u.Extra["unlock_method"] = hit is not null ? "Touch ID" : "Password or other";
                u.Target = u.Extra["unlock_method"];
            }
            var perEvent = new Dictionary<string, int>();
            foreach (var row in rows) perEvent[row.Event] = perEvent.GetValueOrDefault(row.Event) + 1;
            var folded = matches.Count;
            rows = rows.Where(x => x.Event != "Touch ID Match").ToList();
            var all = rows;

            // §2c: same event + account + outcome + target within 2 s of the previous member is one act.
            var merged = new List<Row>();
            var open = new Dictionary<string, Row>();
            var mergedAway = 0;
            foreach (var row in rows.Where(x => !x.NoMerge).OrderBy(x => x.Time))
            {
                var key = $"{row.Event}\u0001{row.Account}\u0001{row.Outcome}\u0001{row.Target}";
                if (open.TryGetValue(key, out var prev) && row.Time - prev.Last <= MergeWindow)
                {
                    prev.Count++; prev.Last = row.Time; mergedAway++;
                    foreach (var msg in row.Messages)
                        if (prev.Messages.Count < MaxRaw) prev.Messages.Add(msg); else rawDropped++;
                    continue;
                }
                open[key] = row;
                merged.Add(row);
            }

            var bt = Collapse(all, "Bluetooth Device Activity", x => $"{x.Extra["device_id"]}\u0001{x.Time.UtcDateTime:yyyy-MM-dd}", (row, g) =>
            {
                row.Extra.Remove("kind");
                row.Extra["day_utc"] = row.Time.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                row.Extra["first_seen"] = row.Time.ToUniversalTime().ToString("O");
                row.Extra["last_seen"] = row.Last.ToUniversalTime().ToString("O");
                row.Extra["connect_count"] = g.Count(x => x.Extra["kind"] == "connect").ToString(CultureInfo.InvariantCulture);
                row.Extra["disconnect_count"] = g.Count(x => x.Extra["kind"] == "disconnect").ToString(CultureInfo.InvariantCulture);
            }, ref rawDropped);
            var sx = Collapse(all, "System Extension State", x => $"{x.Extra["extension"]}\u0001{x.Extra["version"]}\u0001{x.Extra["state"]}", (row, g) =>
            {
                row.Extra["first_seen"] = row.Time.ToUniversalTime().ToString("O");
                row.Extra["last_seen"] = row.Last.ToUniversalTime().ToString("O");
            }, ref rawDropped);
            merged.AddRange(bt); merged.AddRange(sx);

            var btRows = all.Count(x => x.Event == "Bluetooth Device Activity");
            var sxRows = all.Count(x => x.Event == "System Extension State");
            stats = new ParseStats(perEvent, _rows.Count, _malformed, mergedAway,
                _rows.Count == 0 ? null : _rows.Min(x => x.Time), _rows.Count == 0 ? null : _rows.Max(x => x.Time),
                rawDropped, folded, btRows - bt.Count, sxRows - sx.Count, _untrusted, _unrecognised, _exceptions, _skipped);
            return merged.OrderBy(x => x.Time).Select(row => ToFact(moduleId, row, sub)).ToList();
        }
    }

    // One row per group: first/last, count, raw messages capped at MaxRaw (overflow counted).
    private static List<Row> Collapse(List<Row> all, string ev, Func<Row, string> key, Action<Row, List<Row>> fill, ref int rawDropped)
    {
        var outRows = new List<Row>();
        foreach (var g in all.Where(x => x.Event == ev).GroupBy(key))
        {
            var ordered = g.OrderBy(x => x.Time).ToList();
            var first = ordered[0];
            var row = new Row { Event = ev, Time = first.Time, Last = ordered[^1].Time, Process = first.Process, ProcessPath = first.ProcessPath, Count = ordered.Count };
            var msgs = ordered.SelectMany(x => x.Messages).ToList();
            rawDropped += Math.Max(0, msgs.Count - MaxRaw);
            row.Messages = msgs.Take(MaxRaw).ToList();
            foreach (var (k, v) in first.Extra) row.Extra[k] = v;
            fill(row, ordered);
            outRows.Add(row);
        }
        return outRows;
    }

    private static Fact ToFact(string moduleId, Row r, string sub)
    {
        // Event Time is the FIRST record's; Last only drives the merge chain.
        var f = new Dictionary<string, string?> { ["event"] = r.Event, ["event_time"] = r.Time.ToUniversalTime().ToString("O") };
        void Put(string k, string? v) { if (!string.IsNullOrEmpty(v)) f[k] = v; }
        Put("user_account", r.Account); if (!string.IsNullOrEmpty(r.Account)) Put("user_source", r.AccountSource);
        Put("outcome", r.Outcome); Put("command", r.Command); Put("run_as", r.RunAs);
        Put("working_directory", r.Cwd); Put("remote_address", r.Remote); Put("auth_method", r.Method);
        Put("file_path", r.FilePath); Put("risk_indicator", r.Risk); Put("process", r.Process); Put("process_path", r.ProcessPath);
        foreach (var (k, v) in r.Extra) Put(k, v);
        if (r.Count > 1)
        {
            f["record_count"] = r.Count.ToString(CultureInfo.InvariantCulture);
            if (!f.ContainsKey("last_seen")) f["last_seen"] = r.Last.ToUniversalTime().ToString("O");
        }
        f["message"] = string.Join("\n---\n", r.Messages);
        return new Fact(moduleId, sub, FactClassification.SystemContextMetric, f);
    }

    private static Row MakeRow(JsonElement r, DateTimeOffset time, string path, string msgRaw, IReadOnlyDictionary<int, string> byUid)
    {
        var proc = path.Length == 0 ? "" : path[(path.LastIndexOf('/') + 1)..];
        var pid = r.TryGetProperty("processID", out var p) && p.ValueKind == JsonValueKind.Number && p.TryGetInt64(out var pv) ? pv.ToString(CultureInfo.InvariantCulture) : null;
        // M1: userID names the WRITING process; only a human-range uid (>= 500) is ever offered as the account.
        string? uidName = r.TryGetProperty("userID", out var u) && u.ValueKind == JsonValueKind.Number && u.TryGetInt32(out var uid) && uid >= 500
            ? byUid.TryGetValue(uid, out var n) ? n : $"uid {uid}" : null;
        return new Row
        {
            Time = time, Last = time, Process = pid is null ? proc : $"{proc} ({pid})", ProcessPath = path,
            Messages = { EncryptionScan.Sanitize(msgRaw, keepLineBreaks: true) },
            Account = uidName, AccountSource = uidName is null ? null : "logging process uid", Outcome = "Success",
        };
    }

    private static Row? Classify(JsonElement r, string msgRaw, DateTimeOffset time, string path,
        IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid)
    {
        string Str(string k) => r.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
        var msg = EncryptionScan.Sanitize(msgRaw, keepLineBreaks: true);
        var proc = path.Length == 0 ? "" : path[(path.LastIndexOf('/') + 1)..];
        var sub = Str("subsystem");
        var row = MakeRow(r, time, path, msgRaw, byUid);
        void Acct(string v) { row.Account = v; row.AccountSource = "log message"; }
        try
        {
            switch (proc)
            {
                case "sudo" when msg.Contains("COMMAND=", StringComparison.Ordinal):
                    var sm = SudoLine.Match(msg);
                    if (!sm.Success) return null;
                    var rest = sm.Groups["rest"].Value;
                    // COMMAND is always last: the command is everything after the first " ; COMMAND=", and the markers are read from the prefix only.
                    int cmdAt = rest.StartsWith("COMMAND=", StringComparison.Ordinal) ? 0 : rest.IndexOf(" ; COMMAND=", StringComparison.Ordinal) is var ci and >= 0 ? ci + 3 : -1;
                    if (cmdAt < 0) return null;
                    row.Command = rest[(cmdAt + 8)..].Trim();
                    var segs = rest[..cmdAt].Split(" ; ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    row.Event = "Sudo Command"; row.Outcome = "Success";
                    if (segs.Length > 0 && !segs[0].Contains('='))
                    {
                        row.Extra["failure_reason"] = segs[0];
                        row.Event = segs[0].Contains("NOT in sudoers", StringComparison.OrdinalIgnoreCase) || segs[0].Contains("command not allowed", StringComparison.OrdinalIgnoreCase)
                            ? "Sudo Denied" : "Sudo Authentication Failure";
                        row.Outcome = "Failure";
                    }
                    Acct(sm.Groups["user"].Value);
                    foreach (var part in segs)
                    {
                        if (part.StartsWith("PWD=", StringComparison.Ordinal)) row.Cwd = part[4..];
                        else if (part.StartsWith("USER=", StringComparison.Ordinal)) row.RunAs = part[5..];
                        else if (part.StartsWith("TTY=", StringComparison.Ordinal)) row.Extra["terminal"] = part[4..];
                    }
                    row.Target = row.Command;
                    return row;
                case "sshd" or "sshd-session":
                    Match s;
                    if ((s = SshAccepted.Match(msg)).Success) { row.Event = "SSH Login"; row.Method = s.Groups["m"].Value; }
                    else if ((s = SshFailed.Match(msg)).Success) { row.Event = "SSH Login Failed"; row.Method = s.Groups["m"].Value; row.Outcome = "Failure"; }
                    else if ((s = SshInvalid.Match(msg)).Success) { row.Event = "SSH Invalid User"; row.Outcome = "Failure"; }
                    else return null;
                    Acct(s.Groups["u"].Value); row.Remote = s.Groups["ip"].Value; row.Target = row.Remote;
                    return row;
                case "screensharingd":
                    row.Event = "Screen Sharing Authentication";
                    row.Outcome = msg.Contains("fail", StringComparison.OrdinalIgnoreCase) ? "Failure" : msg.Contains("succe", StringComparison.OrdinalIgnoreCase) ? "Success" : "Unknown";
                    if (ScreenUser.Match(msg) is { Success: true } su) Acct(su.Groups["v"].Value.Trim());
                    if (ScreenAddr.Match(msg) is { Success: true } sa) row.Remote = sa.Groups["v"].Value;
                    row.Target = row.Remote ?? row.Account;
                    return row;
                case "loginwindow":
                    if (msg.Contains("[Login1 doLogin]", StringComparison.Ordinal))
                    {
                        row.Event = "Console Login";
                        if (ShortUser.Match(msg) is { Success: true } lm) Acct(lm.Groups["u"].Value);
                    }
                    else if (msg.Contains("APEventTouchIDNoMatch", StringComparison.Ordinal)) { row.Event = "Touch ID Rejected"; row.Outcome = "Failure"; }
                    else if (msg.Contains("APEventTouchIDMatch", StringComparison.Ordinal)) row.Event = "Touch ID Match";
                    else if (msg.Contains("screenIsLocked, to value:1", StringComparison.Ordinal)) { row.Event = "Screen Locked"; row.Outcome = null; }
                    else if (msg.Contains("logout state: LogoutComplete", StringComparison.Ordinal)) { row.Event = "User Logout"; row.Outcome = null; }
                    else if (msg.Contains("screenIsLocked, to value:0", StringComparison.Ordinal)) row.Event = "Screen Unlocked";
                    else return null; // any other APEventTouchID variant is not an unlock
                    return row;
                case "sharingd":
                    row.Outcome = null;
                    row.Event = "AirDrop Transfer";
                    if (msg.StartsWith("Successfully issued sandbox extension for", StringComparison.Ordinal))
                    {
                        if (SandboxPath.Match(msg) is { Success: true } sp) row.FilePath = sp.Groups["v"].Value.Trim();
                        row.Target = row.FilePath;
                        return row;
                    }
                    var ji = msg.IndexOf("' : ", StringComparison.Ordinal);
                    if (ji < 0) return null;
                    using (var jd = JsonDocument.Parse(msg[(ji + 4)..], new JsonDocumentOptions { AllowTrailingCommas = true }))
                    {
                        var j = jd.RootElement;
                        row.Extra["direction"] = j.TryGetProperty("sender", out var sd) && sd.ValueKind == JsonValueKind.Number && sd.TryGetInt32(out var sv) && sv == 1 ? "Sent" : "Received";
                        if (j.TryGetProperty("totalBytesBucket", out var bb)) row.Extra["size_bucket"] = bb.ToString();
                        if (j.TryGetProperty("success", out var sc) && sc.ValueKind is JsonValueKind.True or JsonValueKind.False) row.Outcome = sc.GetBoolean() ? "Success" : "Failure";
                        if (j.TryGetProperty("bundleID", out var bi) && bi.ValueKind == JsonValueKind.String) row.Extra["source_app"] = bi.GetString() ?? "";
                    }
                    return row;
                case "bluetoothd":
                    var connected = msg.StartsWith("Device connected", StringComparison.Ordinal);
                    if (!connected && !msg.StartsWith("Device disconnected", StringComparison.Ordinal)) return null;
                    if (BtId.Match(msg) is not { Success: true } bid) return null;
                    row.Event = "Bluetooth Device Activity"; row.Outcome = null; row.NoMerge = true; row.Account = null; row.AccountSource = null;
                    row.Extra["kind"] = connected ? "connect" : "disconnect"; row.Extra["device_id"] = bid.Groups["v"].Value.ToUpperInvariant();
                    if (BtName.Match(msg) is { Success: true } bn) row.Extra["device_name"] = bn.Groups["v"].Value.Trim();
                    return row;
                case "powerd":
                    row.Outcome = null;
                    var due = msg.IndexOf("due to ", StringComparison.Ordinal);
                    if (msg.StartsWith("Entering Sleep state due to", StringComparison.Ordinal))
                    {
                        row.Event = "System Sleep";
                        row.Extra["reason"] = SleepQuoted.Match(msg) is { Success: true } q ? q.Groups["v"].Value : msg[(due + 7)..].Trim();
                    }
                    else if (msg.StartsWith("Wake from", StringComparison.Ordinal))
                    {
                        row.Event = "System Wake";
                        row.Extra["reason"] = (due >= 0 ? msg[(due + 7)..] : msg["Wake from".Length..]).Trim();
                    }
                    else return null;
                    row.Target = row.Extra["reason"];
                    return row;
                case "ReportCrash" when msg.StartsWith("recordCrashEvent", StringComparison.Ordinal):
                    row.Outcome = null;
                    if (CrashLog.Match(msg) is not { Success: true } cl || cl.Groups["v"].Value.Length == 0) return new Row { Event = "" }; // log: '' carries no report
                    row.Event = "Application Crash"; row.FilePath = cl.Groups["v"].Value; row.Target = row.FilePath;
                    var fname = row.FilePath[(row.FilePath.LastIndexOf('/') + 1)..];
                    row.Extra["application"] = CrashApp.Match(fname) is { Success: true } ca ? ca.Groups["v"].Value : fname;
                    return row;
                case "sysextd":
                    if (SysExt.Match(msg) is not { Success: true } se) return null;
                    row.Event = "System Extension State"; row.Outcome = null; row.NoMerge = true;
                    row.Extra["extension"] = se.Groups["id"].Value; row.Extra["team_id"] = se.Groups["t"].Value;
                    row.Extra["version"] = se.Groups["v"].Value; row.Extra["state"] = se.Groups["s"].Value;
                    return row;
                case "NetAuthSysAgent" when msg.StartsWith("URL = ", StringComparison.Ordinal):
                    row.Event = "Network Share Connection"; row.Outcome = null; row.Remote = msg[6..].Trim(); row.Target = row.Remote;
                    return row;
                case "kernel" when msg.Contains("USBMSC", StringComparison.Ordinal):
                    if (UsbMsc.Match(msg) is not { Success: true } us) return null;
                    row.Event = "USB Mass Storage Attached"; row.Outcome = null;
                    row.Extra["serial"] = us.Groups["s"].Value; row.Extra["vendor_id"] = "0x" + us.Groups["v"].Value; row.Extra["product_id"] = "0x" + us.Groups["p"].Value;
                    row.Target = row.Extra["serial"];
                    return row;
                case "securityd" when msg.Contains("Safe Storage", StringComparison.OrdinalIgnoreCase):
                    if (msg.StartsWith("displaying keychain prompt", StringComparison.Ordinal)) row.Outcome = "Prompted";
                    else if (msg.StartsWith("ObjectAcl REJECTS", StringComparison.Ordinal)) row.Outcome = "Denied";
                    else return null;
                    row.Event = "Browser Safe Storage Access"; row.Target = row.Outcome;
                    return row;
                case "socketfilterfw" when msg.Contains("Deny", StringComparison.Ordinal):
                    row.Event = "Firewall Blocked Connection"; row.Outcome = "Denied";
                    return row;
                case "opendirectoryd":
                    if (msg.StartsWith("Authentication failed for", StringComparison.Ordinal))
                    {
                        row.Event = "Password Rejected"; row.Outcome = "Failure";
                        var g = OdGuid.Match(msg);
                        if (g.Success) Acct(byGuid.TryGetValue(g.Groups["g"].Value, out var nm) ? nm : g.Groups["g"].Value);
                    }
                    else if (msg.StartsWith("Password changed for", StringComparison.Ordinal) || msg.StartsWith("Failed to change password", StringComparison.Ordinal))
                    {
                        var failed = msg.StartsWith("Failed", StringComparison.Ordinal);
                        row.Event = failed ? "Account Password Change Failed" : "Account Password Changed";
                        row.Outcome = failed ? "Failure" : "Success";
                        if (OdName.Match(msg) is { Success: true } om) Acct(om.Groups["u"].Value.TrimEnd(':'));
                    }
                    else return null;
                    return row;
                case "CoreServicesUIAgent":
                    row.Event = msg.Contains("rejection record", StringComparison.Ordinal) ? "Gatekeeper Blocked File" : "Downloaded File Opened (Gatekeeper/XProtect check)";
                    if (row.Event.StartsWith("Gatekeeper", StringComparison.Ordinal)) row.Outcome = "Failure";
                    string? rawUrl = null;
                    if (GkUrl.Match(msg) is { Success: true } um)
                    {
                        rawUrl = um.Groups["v"].Value;
                        if (Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) && uri.IsFile) row.FilePath = uri.LocalPath; // non-file values stay in message only
                    }
                    if (GkRisk.Match(msg) is { Success: true } rm) row.Risk = rm.Groups["v"].Value;
                    row.Target = row.FilePath ?? rawUrl; // merge key only, never a field
                    return row;
            }
        }
        catch (Exception ex) when (ex is RegexMatchTimeoutException or JsonException or ArgumentOutOfRangeException) { return null; }

        if (sub == "com.apple.XProtectFramework.PluginAPI")
        {
            row.Event = "XProtect Remediator Detection"; row.Outcome = "Detected";
            row.Process = proc; // the remediator name, e.g. XProtectRemediatorPirrit
            var risk = XProtectRisk(msg);
            row.Risk = risk;
            row.Target = risk;
            return row;
        }
        if (sub == "com.apple.ManagedClient")
        {
            row.Event = "Configuration Profile Change (manual)";
            row.Target = msg;
            return row;
        }
        return null;
    }

    // status_message + caused_by from the XPEvent JSON message; falls back to null (message is kept verbatim).
    private static string? XProtectRisk(string msg)
    {
        try
        {
            using var d = JsonDocument.Parse(msg);
            var parts = new List<string>();
            foreach (var k in new[] { "status_message", "caused_by" })
                if (d.RootElement.ValueKind == JsonValueKind.Object && d.RootElement.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String && !string.IsNullOrEmpty(v.GetString()))
                    parts.Add($"{k}: {v.GetString()}");
            return parts.Count == 0 ? null : string.Join("; ", parts);
        }
        catch (JsonException) { return null; }
    }

    // "2026-10-08 00:40:13.647284+0530" — insert the colon .NET's zzz wants.
    internal static bool TryTime(string raw, out DateTimeOffset t)
    {
        if (raw.Length > 5 && raw[^5] is '+' or '-' && raw[^3] != ':')
            raw = raw[..^2] + ":" + raw[^2..];
        return DateTimeOffset.TryParseExact(raw, "yyyy-MM-dd HH:mm:ss.ffffffzzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out t)
            || DateTimeOffset.TryParseExact(raw, "yyyy-MM-dd HH:mm:sszzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out t);
    }
}
