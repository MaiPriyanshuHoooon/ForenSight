using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;
using static ForenSight.Modules.Mobile.Android.AndroidSyslogsParsers;

namespace ForenSight.Modules.Mobile.Android;

/// <summary>
/// Phase 5 (Gateways #26/#27): reads an <c>adb bugreport</c> zip in-process. Nothing is extracted to disk: the zip is streamed, the main dumpstate text is read ONCE
/// and split on its section headers, and tombstones / ANR traces are read from their entries. Files are found by NAME PATTERN or SECTION HEADER, never by a fixed path,
/// because the layout drifts by Android version and maker.
/// </summary>
internal static partial class AndroidSyslogs
{
    private const long DumpstateCapChars = 1_500_000_000;
    private const int TraceCapChars = 16_000_000;
    private const int MaxLineChars = 32_768;           // a longer line is cut (a log line that long is not a record we read)
    private const long SectionCapChars = 400_000_000;  // per retained section
    [GeneratedRegex(@"^    PID #(?<pid>\d+): ProcessRecord\{\S+ \d+:(?<name>[^/\s}]+)/")] private static partial Regex PidRecordRx();
    private static readonly HashSet<string> WantedSections = new(StringComparer.Ordinal)
    {
        "SYSTEM LOG", "EVENT LOG", "RADIO LOG", "PROCESSES AND THREADS", "VM TRACES AT LAST ANR", "service:adb", "service:appops", "service:dropbox", "service:package", "service:usagestats", "SYSTEM PROPERTIES",
    };

    [GeneratedRegex(@"^------ (?<name>.+?)(?: \((?<cmd>.*)\))? ------$")] private static partial Regex HeaderRx();
    [GeneratedRegex(@"^------ [\d.]+s was the duration of '")] private static partial Regex FooterRx();
    [GeneratedRegex(@"^DUMP OF SERVICE (?:(?:CRITICAL|HIGH|NORMAL) )?(?<n>[A-Za-z0-9_.\-]+):$")] private static partial Regex ServiceRx();
    [GeneratedRegex(@"^-{9} [\d.]+s was the duration of dumpsys ")] private static partial Regex ServiceEndRx();
    [GeneratedRegex(@"^\[persist\.sys\.timezone\]: \[(?<z>[^\]]*)\]")] private static partial Regex ZoneRx();
    [GeneratedRegex(@"^== dumpstate: (?<t>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")] private static partial Regex DumpRx();
    [GeneratedRegex(@"(?:^|/)tombstones/(?<n>tombstone_\d+)(?<pb>\.pb)?$")] private static partial Regex TombRx();
    [GeneratedRegex(@"(?:^|/)anr/(?<n>anr_[^/]+?)(?<pb>\.pb)?$")] private static partial Regex AnrFileRx();

    /// <summary>What one pass over the zip found.</summary>
    internal sealed class Read
    {
        public string? MainName;
        public DateTime? DumpLocal;
        public string? ZoneId;
        public TimeSpan? SeenOffset;
        public readonly Dictionary<string, List<string>> Sections = new(StringComparer.Ordinal);
        public readonly List<(string Name, List<string> Lines)> Tombstones = new(), AnrFiles = new();
        public readonly HashSet<string> TombstoneTwins = new(StringComparer.Ordinal), AnrTwins = new(StringComparer.Ordinal);
        public int TombstonePbOnly, AnrPbOnly, OverCap, Entries;
        public bool Truncated;
        public int CutLines;
        public readonly HashSet<string> CappedSections = new(StringComparer.Ordinal);
        public readonly Dictionary<int, string> PidNames = new();
    }

    /// <summary>Lines with a hard length cap, read in chunks: a hostile file cannot make one line allocate without bound.</summary>
    private sealed class CappedLines(TextReader r)
    {
        private readonly char[] _buf = new char[1 << 16];
        private int _pos, _len;
        public int Cut;

        public string? Next()
        {
            StringBuilder? sb = null;
            var any = false;
            var cutThis = false;
            while (true)
            {
                if (_pos == _len)
                {
                    _len = r.Read(_buf, 0, _buf.Length);
                    _pos = 0;
                    if (_len == 0) return any ? (sb?.ToString() ?? "") : null;
                }
                var span = _buf.AsSpan(_pos, _len - _pos);
                var nl = span.IndexOf('\n');
                var take = nl < 0 ? span.Length : nl;
                any = true;
                sb ??= new StringBuilder();
                var room = MaxLineChars - sb.Length;
                if (take > room) { if (room > 0) sb.Append(span[..room]); if (!cutThis) { Cut++; cutThis = true; } }
                else sb.Append(span[..take]);
                _pos += take + (nl < 0 ? 0 : 1);
                if (nl >= 0) return sb.ToString();
            }
        }
    }

    private static List<string> ReadLines(Stream st, long capChars, out bool truncated, ref int cut)
    {
        var lines = new List<string>();
        long chars = 0;
        truncated = false;
        using var r = new StreamReader(st, new UTF8Encoding(false), false, 81920);
        var reader = new CappedLines(r);
        string? line;
        while ((line = reader.Next()) is not null)
        {
            chars += line.Length + 1;
            if (chars > capChars) { truncated = true; break; }
            lines.Add(line);
        }
        cut += reader.Cut;
        return lines;
    }

    /// <summary>Streams the zip once. Throws InvalidDataException on a damaged archive.</summary>
    internal static Read ReadZip(string zipPath, CancellationToken ct)
    {
        var res = new Read();
        using var zip = ZipFile.OpenRead(zipPath);
        res.Entries = zip.Entries.Count;
        var main = MainEntry(zip);
        res.MainName = main?.FullName;
        var tombs = new Dictionary<string, (ZipArchiveEntry? Text, bool Pb)>(StringComparer.Ordinal);
        var anrs = new Dictionary<string, (ZipArchiveEntry? Text, bool Pb)>(StringComparer.Ordinal);
        foreach (var e in zip.Entries)
        {
            ct.ThrowIfCancellationRequested();
            if (TombRx().Match(e.FullName) is { Success: true } t) Pair(tombs, t.Groups["n"].Value, e, t.Groups["pb"].Success);
            else if (AnrFileRx().Match(e.FullName) is { Success: true } a) Pair(anrs, a.Groups["n"].Value, e, a.Groups["pb"].Success);
        }
        foreach (var (name, (text, pb)) in tombs.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            if (text is null) { res.TombstonePbOnly++; continue; }
            if (pb) res.TombstoneTwins.Add(name);
            if (text.Length > TraceCapChars * 2L) { res.OverCap++; continue; }
            using var s = text.Open();
            res.Tombstones.Add((name, ReadLines(s, TraceCapChars, out _, ref res.CutLines)));
        }
        foreach (var (name, (text, pb)) in anrs.OrderBy(k => k.Key, StringComparer.Ordinal))
        {
            if (text is null) { res.AnrPbOnly++; continue; }
            if (pb) res.AnrTwins.Add(name);
            if (text.Length > TraceCapChars * 2L) { res.OverCap++; continue; }
            using var s = text.Open();
            res.AnrFiles.Add((name, ReadLines(s, TraceCapChars, out _, ref res.CutLines)));
        }
        foreach (var l in res.Tombstones.SelectMany(t => t.Lines.Take(40)).Concat(res.AnrFiles.SelectMany(t => t.Lines.Take(40))))
            if (l.StartsWith("Timestamp:", StringComparison.Ordinal) || l.StartsWith("-----", StringComparison.Ordinal))
                if (ParseStamp(l.StartsWith("Timestamp:", StringComparison.Ordinal) ? l[10..] : l.Contains(" at ") ? l[(l.IndexOf(" at ", StringComparison.Ordinal) + 4)..].Replace(" -----", "") : "") is { Offset: { } off })
                { res.SeenOffset = off; break; }
        if (main is not null)
        {
            using var s = main.Open();
            ScanDumpstate(s, res);
        }
        return res;
    }

    private static void Pair(Dictionary<string, (ZipArchiveEntry?, bool)> d, string name, ZipArchiveEntry e, bool pb)
    {
        var had = d.TryGetValue(name, out var cur);
        if (!pb) d[name] = (e, had && cur.Item2);
        else d[name] = had ? (cur.Item1, true) : (null, true);
    }

    /// <summary>main_entry.txt names the dumpstate text; else the biggest root-level dumpstate*/bugreport*.txt.</summary>
    internal static ZipArchiveEntry? MainEntry(ZipArchive zip)
    {
        if (zip.GetEntry("main_entry.txt") is { Length: < 4096 } me)
        {
            using var r = new StreamReader(me.Open(), Encoding.UTF8);
            var name = r.ReadLine()?.Trim();
            if (!string.IsNullOrEmpty(name) && !name.Contains('/') && !name.Contains('\\') && zip.GetEntry(name) is { } named)
                return named;
        }
        return zip.Entries.Where(e => !e.FullName.Contains('/') && e.FullName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)
                                       && (e.Name.StartsWith("dumpstate", StringComparison.OrdinalIgnoreCase) || e.Name.StartsWith("bugreport", StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(e => e.Length).FirstOrDefault();
    }

    private static void ScanDumpstate(Stream s, Read res)
    {
        using var r = new StreamReader(s, new UTF8Encoding(false), false, 1 << 20);
        var reader = new CappedLines(r);
        string? line;
        List<string>? cur = null;
        string? curName = null;
        long chars = 0, total = 0;
        void Add(string l)
        {
            if (cur is null) return;
            chars += l.Length + 1;
            if (chars > SectionCapChars) { res.CappedSections.Add(curName!); cur = null; return; }
            cur.Add(l);
        }
        void Start(string key)
        {
            curName = key;
            chars = 0;
            cur = WantedSections.Contains(key) && !res.Sections.ContainsKey(key) ? res.Sections[key] = new List<string>() : null;
        }
        while ((line = reader.Next()) is not null)
        {
            total += line.Length + 1;
            if (total > DumpstateCapChars) { res.Truncated = true; break; }
            if (line.Length == 0) { Add(line); continue; }
            var c0 = line[0];
            if (c0 == '[' && res.ZoneId is null && ZoneRx().Match(line) is { Success: true } z) { res.ZoneId = z.Groups["z"].Value; continue; }
            if (c0 == '=' && res.DumpLocal is null && DumpRx().Match(line) is { Success: true } d
                && DateTime.TryParseExact(d.Groups["t"].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dl))
            { res.DumpLocal = dl; continue; }
            if (c0 == '-')
            {
                if (FooterRx().IsMatch(line) || ServiceEndRx().IsMatch(line)) { cur = null; curName = null; continue; }
                if (line.StartsWith("------ ", StringComparison.Ordinal) && HeaderRx().Match(line) is { Success: true } h)
                {
                    Start(h.Groups["name"].Value);
                    continue;
                }
            }
            else if (c0 == 'D' && line.StartsWith("DUMP OF SERVICE ", StringComparison.Ordinal))
            {
                Start(ServiceRx().Match(line) is { Success: true } sm ? "service:" + sm.Groups["n"].Value : "");
                continue;
            }
            else if (c0 == ' ' && line.StartsWith("    PID #", StringComparison.Ordinal) // anywhere: the activity dump is split across several sub-dumps
                     
                     && PidRecordRx().Match(line) is { Success: true } pm && int.TryParse(pm.Groups["pid"].Value, out var pid))
                res.PidNames.TryAdd(pid, pm.Groups["name"].Value); // full names of the activity manager's app processes (ps prints only 15 characters)
            Add(line);
        }
        res.CutLines += reader.Cut;
    }

    public static async Task<List<Fact>> RunAsync(string moduleId, string zipPath, PhoneEvidenceManifest evidence, FootprintLog footprint, TimeSpan? phoneOffset, CancellationToken ct)
    {
        void D(string t) => footprint.Record(FootprintKind.Other, moduleId, "Syslogs: " + t);
        var facts = new List<Fact>();
        var watch = Stopwatch.StartNew();
        string sha;
        long size;
        try
        {
            using var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            size = fs.Length;
            sha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            D($"the bugreport could not be read ({ex.GetType().Name}: {ex.Message}); nothing was parsed.");
            return facts;
        }
        evidence.Add("bugreport zip (adb bugreport)", "the zip exactly as adb saved it", sha, size, evidence.StoredAs(zipPath),
            "crash history, permission use, trusted ADB keys, curated log events and running processes");
        D($"parsing '{Path.GetFileName(zipPath)}' ({size / 1048576.0:N1} MB, SHA-256 {sha}) in this process; nothing is extracted to disk.");

        Read zip;
        try { zip = await Task.Run(() => ReadZip(zipPath, ct), ct); }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        {
            D($"the zip is damaged or not a bugreport ({ex.GetType().Name}: {ex.Message}); nothing was parsed. The file is kept and hashed.");
            return facts;
        }
        if (zip.MainName is null)
            D("no dumpstate text (main_entry.txt, dumpstate*.txt or bugreport*.txt) was found in the zip, so permission use, trusted ADB keys, log events and running processes were not checked; tombstones and ANR files were still read.");
        else
            D($"main text '{zip.MainName}' read once ({zip.Entries:N0} zip entries, {zip.Sections.Count:N0} requested section{(zip.Sections.Count == 1 ? "" : "s")} found)" + (zip.Truncated ? "; it hit the size cap, so the tail was not read (incomplete, not empty)" : "") + ".");
        var missing = WantedSections.Where(w => !zip.Sections.ContainsKey(w)).OrderBy(w => w, StringComparer.Ordinal).ToList();
        if (zip.MainName is not null && missing.Count > 0)
            D($"section(s) not found in the main text, so what they feed was not checked: {string.Join(", ", missing)}.");
        if (zip.CappedSections.Count > 0)
            D($"section(s) over the {SectionCapChars / 1_000_000:N0} M-character cap were read only up to it (incomplete, not empty): {string.Join(", ", zip.CappedSections.OrderBy(x => x, StringComparer.Ordinal))}.");
        if (zip.CutLines > 0)
            D($"{zip.CutLines:N0} line{(zip.CutLines == 1 ? "" : "s")} longer than {MaxLineChars:N0} characters were cut at that length.");
        var clock = Clock.From(zip.ZoneId, phoneOffset, zip.SeenOffset);
        D($"the phone's clock: {clock.Describe}. Zone-less log times are converted with it.");
        if (zip.DumpLocal is null)
            D("the bugreport's capture time ('== dumpstate:' line) was not found, so this computer's clock year is used to date month-day log lines; a log line from another year could be dated wrongly.");
        var dump = zip.DumpLocal ?? DateTime.UtcNow;
        try
        {

        List<string> Sec(string n) => zip.Sections.GetValueOrDefault(n) ?? new List<string>();

        // Sequential: measured against the parallel fan-out on the real bugreport, the parse phase is dominated by reading the zip once, so threads add nothing.
        var kinds = PackageKinds(Sec("service:package"));
        var ops = Appops(moduleId, Sec("service:appops"), kinds, clock);
        var logs = Logcat(moduleId, Sec("SYSTEM LOG").Select(l => ("SYSTEM", l)).Concat(Sec("EVENT LOG").Select(l => ("EVENT", l))).Concat(Sec("RADIO LOG").Select(l => ("RADIO", l))), dump, clock);
        var fullNames = new Dictionary<int, string>(zip.PidNames);
        foreach (var (pid, nm) in logs.PidNames) fullNames.TryAdd(pid, nm);
        var ps = Processes(moduleId, Sec("PROCESSES AND THREADS"), fullNames);
        var keys = AdbKeys(moduleId, Sec("service:adb"));
        var drop = Dropbox(moduleId, Sec("service:dropbox"), clock);

        // 1. Crash history: tombstones + ANR files + the last-ANR section + dropbox + the log's am_crash/am_anr, merged so one crash is one row.
        var crashes = new List<Fact>();
        foreach (var (name, lines) in zip.Tombstones)
            if (Tombstone(moduleId, name, lines, clock) is { } t)
                crashes.Add(Set(t, ("raw_sources", zip.TombstoneTwins.Contains(name) ? $"{name} + {name}.pb (the same crash)" : name)));
        var anrKeys = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var (name, lines) in zip.AnrFiles)
            if (Anr(moduleId, name, lines, clock) is { } a && anrKeys.TryAdd(a.Key, crashes.Count))
                crashes.Add(Set(a.Row, ("raw_sources", zip.AnrTwins.Contains(name) ? $"{name} + {name}.pb (the same ANR)" : name)));
        var lastAnrMerged = 0;
        if (Sec("VM TRACES AT LAST ANR") is { Count: > 0 } vm && Anr(moduleId, "VM TRACES AT LAST ANR", vm, clock) is { } va)
        {
            if (anrKeys.TryGetValue(va.Key, out var at))
            {
                crashes[at] = Set(crashes[at], ("raw_sources", crashes[at].Fields.GetValueOrDefault("raw_sources") + " + the 'VM TRACES AT LAST ANR' section (the same ANR)"), ("record_count", "2"));
                lastAnrMerged = 1;
            }
            else crashes.Add(va.Row);
        }
        int dropMerged = 0;
        foreach (var d in drop.Rows)
        {
            var dt = When(d);
            if (d.Fields["crash_kind"].EndsWith("SYSTEM_TOMBSTONE", StringComparison.Ordinal) && dt is { } dtt
                && crashes.Any(c => c.Fields["crash_kind"] == "Native crash" && When(c) is { } ct2 && Math.Abs((ct2 - dtt).TotalSeconds) <= 5)) { dropMerged++; continue; }
            crashes.Add(d);
        }
        int logMerged = 0;
        var fileRows = crashes.Count; // a log line merges only into a tombstone or ANR file row of the same kind, never into another log row
        foreach (var (row, process, pid, at) in logs.Crashes)
        {
            var wantKind = row.Fields["crash_kind"].StartsWith("App not responding", StringComparison.Ordinal) ? "App not responding" : "Native crash";
            var match = pid is null || at is not { } t0 ? -1
                : crashes.Take(fileRows).Select((c, i) => (c, i)).Where(x => x.c.Fields.GetValueOrDefault("crash_kind") == wantKind && x.c.Fields.GetValueOrDefault("process_id") == pid
                                                                              && When(x.c) is { } t1 && Math.Abs((t1 - t0).TotalSeconds) <= 120).Select(x => x.i).DefaultIfEmpty(-1).First();
            if (match >= 0)
            {
                crashes[match] = Set(crashes[match], ("raw_sources", crashes[match].Fields.GetValueOrDefault("raw_sources") + " + the system log (the same event)"),
                    ("record_count", (int.Parse(crashes[match].Fields.GetValueOrDefault("record_count") ?? "1", CultureInfo.InvariantCulture) + 1).ToString(CultureInfo.InvariantCulture)),
                    ("raw_lines", row.Fields.GetValueOrDefault("raw_lines"))); // the original log line survives the merge
                logMerged++;
            }
            else crashes.Add(row);
        }
        crashes = crashes.OrderBy(c => c.Fields.GetValueOrDefault("timestamp_utc") ?? c.Fields.GetValueOrDefault("timestamp_local"), StringComparer.Ordinal).ToList();
        facts.AddRange(crashes);
        D($"{CrashHistory}: {crashes.Count:N0} row{(crashes.Count == 1 ? "" : "s")} — {zip.Tombstones.Count:N0} tombstone{(zip.Tombstones.Count == 1 ? "" : "s")} ({zip.TombstoneTwins.Count:N0} had a .pb twin, which is the same crash and is not counted again" +
          (zip.TombstonePbOnly > 0 ? $"; {zip.TombstonePbOnly:N0} .pb with no text twin were not read" : "") + $"), {zip.AnrFiles.Count:N0} ANR file{(zip.AnrFiles.Count == 1 ? "" : "s")} ({lastAnrMerged:N0} merged with the 'VM traces at last ANR' section, {zip.AnrPbOnly:N0} .pb-only skipped), " +
          $"dropbox {drop.Rows.Count:N0} crash-class entry{(drop.Rows.Count == 1 ? "y" : "ies")} kept of {drop.Entries:N0} ({dropMerged:N0} SYSTEM_TOMBSTONE entries merged into the tombstone with the same time; " +
          $"removed as OS diagnostics: {(drop.Removed.Count == 0 ? "none" : string.Join(", ", drop.Removed.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => $"{k.Value:N0} {k.Key}")))}), " +
          $"system-log crashes {logs.Crashes.Count:N0} ({logMerged:N0} merged into a tombstone or ANR row of the same kind with the same pid within 2 minutes). Every crash is kept: a crash is a compromise signal, never filtered by process.");
        if (zip.OverCap > 0) D($"{zip.OverCap:N0} tombstone or ANR file{(zip.OverCap == 1 ? "" : "s")} over the size cap were not read.");

        // 2. Permission use.
        facts.AddRange(ops.Rows);
        D($"{PermissionUse}: {ops.Stats.Rows:N0} row{(ops.Stats.Rows == 1 ? "" : "s")} from {ops.Stats.PackageOps:N0} package x privacy-op pair{(ops.Stats.PackageOps == 1 ? "" : "s")} of a user-profile app. Removed: {ops.Stats.PlatformDropped:N0} pair{(ops.Stats.PlatformDropped == 1 ? "" : "s")} of the platform's own processes " +
          $"(uids under 10000: system_server, the phone and bluetooth stacks — system activity); {ops.Stats.NeverUsed:N0} pair{(ops.Stats.NeverUsed == 1 ? "" : "s")} granted but never used (no allowed or rejected time: a setting, not use); " +
          $"{ops.Stats.RejectOnlySpecial:N0} pair{(ops.Stats.RejectOnlySpecial == 1 ? "" : "s")} of a special-access op (draw over other apps, all-files access, app-usage access, device identifiers, write SMS) with only a rejected time and no allowed time — the system or the app checking its own status, not an attempt to use it (a rejected camera, microphone, location or SMS read is kept: that app tried); " +
          $"{ops.Stats.NotPrivacy:N0} non-privacy op{(ops.Stats.NotPrivacy == 1 ? "" : "s")} (storage, wake lock, vibrate…) were never read. Preinstalled apps are kept and labelled (the stock camera or dialer is what a person uses); " +
          $"{kinds.Count:N0} package{(kinds.Count == 1 ? "" : "s")} were classified from 'dumpsys package' (system flag). " +
          (Sec("service:appops").Count > 0 && ops.Stats.UseLines == 0
              ? "warning: the appops section is present but no 'Access:' or 'Reject:' line matched, so this phone's appops layout (not Android 12's) was not understood and permission use is incomplete, not empty."
              : "Layout read: Android 12 'Access:' / 'Reject:' lines (" + ops.Stats.UseLines.ToString("N0", CultureInfo.InvariantCulture) + " matched)."));

        // 3. Trusted ADB keys.
        facts.AddRange(keys);
        D($"{TrustedAdbKeys}: {keys.Count:N0} computer{(keys.Count == 1 ? "" : "s")} this phone trusts for USB debugging" +
          (keys.Count > 0 ? $"; last-connected time present on {keys.Count(k => k.Fields.GetValueOrDefault("last_connected_utc") is not null):N0} (Android 12 keeps it in a binary key store the bugreport text cannot carry intact, so it is usually absent)" : "") + ". Key fingerprints are in the artifacts, never in this log.");

        // 4. Running processes (the Running Processes name makes a matching process CriticalIoc in the indicator matcher).
        facts.AddRange(ps.Rows);
        D($"{PhoneFacts.RunningProcesses}: {ps.Rows.Count:N0} process{(ps.Rows.Count == 1 ? "" : "es")} at capture; removed {ps.Kernel:N0} kernel thread{(ps.Kernel == 1 ? "" : "s")} (parent kthreadd or no memory image — system activity) and {ps.Threads:N0} non-main thread row{(ps.Threads == 1 ? "" : "s")} (the same process). " +
          "ps shows a name, not a path, so no stock-path judgement is made; every other process is kept and labelled App process / System process. " +
          $"ps prints only 15 characters of a name (Android keeps the tail): {ps.Recovered:N0} name{(ps.Recovered == 1 ? "" : "s")} were extended to the full name from the activity manager's pid list or an am_proc_start line (accepted only when it ends or begins with the printed name; Android keeps the tail of a long name); " +
          $"{ps.Truncated:N0} name{(ps.Truncated == 1 ? "" : "s")} of exactly 15 characters could not be extended and carry name_truncated=true (an indicator naming the full process would not match them).");

        // 5. Log events.
        // Older history than the log buffers hold: the usage-statistics event list (24 h) and the boot-reason history.
        var usage = UsageEvents(moduleId, Sec("service:usagestats"), clock, logs.FirstLocalByEvent);
        var boots = BootHistory(moduleId, Sec("SYSTEM PROPERTIES"));
        facts.AddRange(logs.Events);
        facts.AddRange(usage.Rows);
        facts.AddRange(boots);
        facts.AddRange(logs.Starts);
        D($"{LogEvents}: {logs.Events.Count:N0} act-level row{(logs.Events.Count == 1 ? "" : "s")} from {string.Join(", ", logs.LinesByBuffer.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => $"{k.Value:N0} {k.Key} line{(k.Value == 1 ? "" : "s")}"))} " +
          $"({logs.Unparsed:N0} line{(logs.Unparsed == 1 ? "" : "s")} not in logcat layout). Per rule (lines read → rows): {string.Join("; ", logs.Rules.Where(r => r.Key != "process start (app uids)").OrderBy(r => r.Key, StringComparer.Ordinal).Select(r => $"{r.Key} {r.Value.Lines:N0} → {r.Value.Rows:N0}"))}. " +
          "Everything else stays only in the raw bugreport kept in the case folder (nothing a person did: wake locks, network stats, notifications, job and sync traffic). The live 'logcat -d' capture is kept raw and is not parsed: " +
          "it is the same buffer as the bugreport's system log (read just before the bugreport started, which is the later and fuller copy, since taking a bugreport fills the buffer), so parsing both would count one act twice. The bugreport is the single source of rows because it also carries the events and radio buffers.");
        D($"{LogEvents} coverage window (phone time; a log buffer is a ring that holds only the most recent hours, so nothing older than its start can exist in it): " +
          string.Join("; ", logs.Spans.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Value.Describe(k.Key + " buffer"))) +
          (logs.Spans.Count == 0 ? "no dated log lines were found" : "") + ". The 'LAST LOGCAT' (previous boot) section is not parsed: it holds text only on phones with persistent log storage. " +
          $"Older acts come from two other places in the bugreport: the usage-statistics history ({usage.Rows.Count:N0} row{(usage.Rows.Count == 1 ? "" : "s")}" +
          (usage.Earliest is { } ue && usage.Latest is { } ul ? $", {ue:yyyy-MM-dd HH:mm:ss} to {ul:yyyy-MM-dd HH:mm:ss}" : "") + $"; {usage.Lines:N0} screen, unlock and shutdown event{(usage.Lines == 1 ? "" : "s")} read, {usage.CoveredByLog:N0} already in the live log and {usage.Duplicates:N0} listed a second time in the dump were not repeated, " +
          $"{usage.KeyguardShown:N0} lock-screen-shown event{(usage.KeyguardShown == 1 ? "" : "s")} not kept because each only follows a screen-off; app foreground events are in App Usage) and the boot-reason history ({boots.Count:N0} row{(boots.Count == 1 ? "" : "s")}; " +
          "Android records the last few restarts and shutdowns with a time; it holds no more than that). Installed Applications already carries each app's first-install and update times, and crash entries are in Crash History, so neither is repeated here.");
        D($"{ProcessStarts}: {logs.Starts.Count:N0} distinct app process{(logs.Starts.Count == 1 ? "" : "es")} started, from {logs.Rules.GetValueOrDefault("process start (app uids)")?.Lines ?? 0:N0} am_proc_start line(s); {logs.SystemStartsDropped:N0} start{(logs.SystemStartsDropped == 1 ? "" : "s")} of the platform's own uids (under 10000) removed as system activity. " +
          "These rows exist so a known-bad process name can match; they are an inventory, not an act (the phone starts app processes by itself).");
        D($"parse time {watch.Elapsed.TotalSeconds:N1} s.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            D($"parsing failed part-way ({ex.GetType().Name}: {ex.Message}); the sub-artifacts already added are kept, the rest are incomplete, not empty. The zip is kept and hashed.");
        }
        return facts;
    }

    private static Fact Set(Fact f, params (string Key, string? Value)[] kv)
    {
        var d = new Dictionary<string, string?>(f.Fields);
        foreach (var (k, v) in kv) d[k] = v;
        return f with { Fields = d };
    }

    private static DateTimeOffset? When(Fact f) =>
        f.Fields.GetValueOrDefault("timestamp_utc") is { } u && DateTimeOffset.TryParse(u, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t) ? t : null;
}
