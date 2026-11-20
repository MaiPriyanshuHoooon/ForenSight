using System.Globalization;
using System.Text.RegularExpressions;
using ForenSight.Core;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Mobile.Ios;

// Phase 5 (Gateway #27): the text and SQLite files of a sysdiagnose. Layouts follow what was measured on iOS 26.3.1; logic is
// informed by iLEAPP (MIT) and Kaspersky's iShutdown research. MVT and EC-DIGIT-CSIRC/sysdiagnose (copyleft) were used as a map only.
internal static partial class IosParsers
{
    public const string SysdiagSource = "sysdiagnose";

    // Where stock iOS keeps its own binaries (measured on iOS 26.3.1); a process outside these roots is "Unusual path".
    internal static readonly string[] StockRoots =
    {
        "/System/Library/", "/usr/libexec/", "/usr/sbin/", "/usr/bin/", "/sbin/", "/bin/", "/System/Cryptexes/", "/private/preboot/Cryptexes/", "/Applications/",
    };

    internal const string AppStoreRoot = "/private/var/containers/Bundle/";

    /// <summary>"/var/..." is the same place as "/private/var/..."; ps prints either.</summary>
    internal static string CanonicalPath(string path) => path.StartsWith("/var/", StringComparison.Ordinal) ? "/private" + path : path;

    internal enum PathClass { Stock, ThirdPartyApp, Unusual, Kernel, NoPath, Jailbreak }

    /// <summary>The report-facing name of a class (the <c>path_class</c> field).</summary>
    internal static string ClassName(PathClass c) => c switch
    {
        PathClass.ThirdPartyApp => "third-party app", PathClass.Unusual => "unusual", PathClass.NoPath => "no path", PathClass.Jailbreak => "jailbreak", _ => "stock",
    };

    internal static PathClass ClassifyPath(string? path, long? pid = null)
    {
        if (string.IsNullOrWhiteSpace(path))
            return PathClass.NoPath;
        if (pid == 0 && path.StartsWith("/kernel/", StringComparison.Ordinal))
            return PathClass.Kernel;
        // Checked before the stock roots: a rootful jailbreak writes into them.
        if (IosPosture.JailbreakPathReason(CanonicalPath(path)) is not null)
            return PathClass.Jailbreak;
        if (!path.StartsWith('/'))
            return PathClass.NoPath;
        var p = CanonicalPath(path);
        if (p.Contains("/../", StringComparison.Ordinal) || p.EndsWith("/..", StringComparison.Ordinal))
            return PathClass.Unusual;
        if (p.StartsWith(AppStoreRoot, StringComparison.Ordinal))
            return PathClass.ThirdPartyApp;
        return StockRoots.Any(r => p.StartsWith(r, StringComparison.Ordinal)) ? PathClass.Stock : PathClass.Unusual;
    }

    private static string BaseName(string path) => path[(path.LastIndexOf('/') + 1)..];

    private static Fact SysFact(string moduleId, string sub, Dictionary<string, string?> fields, string sourceFile)
    {
        fields["source"] = SysdiagSource;
        fields["source_file"] = sourceFile;
        return PhoneFacts.Make(moduleId, sub, fields);
    }

    // A zone-less log time becomes timestamp_local (never UTC) when no offset is known.
    private static void PutTime(Dictionary<string, string?> f, string name, DateTimeOffset t, bool local)
    {
        if (local) f[name + "_local"] = t.DateTime.ToString("yyyy-MM-dd'T'HH:mm:ss", CultureInfo.InvariantCulture);
        else f[name + "_utc"] = PhoneFacts.Utc(t);
    }

    private static string Num(long n) => n.ToString(CultureInfo.InvariantCulture);

    // ---- Shutdown Delays: shutdown*.log --------------------------------------------------------------

    private static readonly Regex ShutdownWait = new(@"^After (?<s>[\d.]+)s, these clients are still here:", RegexOptions.Compiled);
    private static readonly Regex ShutdownElapsed = new(@"^(?<s>[\d.]+)s elapsed, cancelling firehose server", RegexOptions.Compiled);
    private static readonly Regex ShutdownClient = new(@"^\s+remaining client pid: (?<pid>\d+) \((?<path>.*)\)\s*$", RegexOptions.Compiled);
    private static readonly Regex ShutdownEnd = new(@"^SIGTERM: \[(?<e>\d+)\] All buffers flushed", RegexOptions.Compiled);

    private sealed class Reboot
    {
        public long? Epoch;
        public double Longest;
        public int Lines;
        public string File = "";
        public readonly List<(long Pid, string Path)> Clients = new();
        public readonly List<string> Raw = new();
    }

    /// <summary>One row per reboot (§2c): the client blocks printed BEFORE a SIGTERM line belong to that SIGTERM (verified on a real file).
    /// A trailing block with no SIGTERM is a shutdown the file does not finish and gets a row with no time.</summary>
    public static List<Fact> ShutdownDelays(string moduleId, IEnumerable<(string File, IEnumerable<string> Lines)> files)
    {
        var reboots = new List<Reboot>();
        foreach (var (file, lines) in files)
        {
            var cur = new Reboot { File = file };
            foreach (var raw in lines)
            {
                var line = raw.TrimEnd('\r');
                if (line.Length == 0)
                    continue;
                if (ShutdownEnd.Match(line) is { Success: true } end)
                {
                    cur.Raw.Add(line);
                    cur.Lines++;
                    cur.Epoch = long.TryParse(end.Groups["e"].Value, out var e) ? e : null;
                    reboots.Add(cur);
                    cur = new Reboot { File = file };
                    continue;
                }
                if ((ShutdownWait.Match(line) is { Success: true } w ? w : ShutdownElapsed.Match(line)) is { Success: true } wait)
                    cur.Longest = Math.Max(cur.Longest, double.TryParse(wait.Groups["s"].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var s) ? s : 0);
                else if (ShutdownClient.Match(line) is { Success: true } c)
                    cur.Clients.Add((long.TryParse(c.Groups["pid"].Value, out var pid) ? pid : -1, c.Groups["path"].Value));
                else
                    continue;
                cur.Raw.Add(line);
                cur.Lines++;
            }
            if (cur.Lines > 0)
                reboots.Add(cur);
        }

        // How many reboots each lingering program delayed, keyed by full path.
        var delays = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var r in reboots)
            foreach (var path in r.Clients.Where(c => ClassifyPath(c.Path, c.Pid) != PathClass.Kernel).Select(c => c.Path).Distinct(StringComparer.Ordinal))
                delays[path] = delays.GetValueOrDefault(path) + 1;

        var facts = new List<Fact>();
        foreach (var r in reboots)
        {
            var named = r.Clients.Where(c => ClassifyPath(c.Path, c.Pid) != PathClass.Kernel).Select(c => c.Path).Distinct(StringComparer.Ordinal).ToList();
            var classes = named.Select(p => ClassifyPath(p)).ToHashSet();
            var unusual = named.Where(p => ClassifyPath(p) is PathClass.Unusual or PathClass.NoPath or PathClass.Jailbreak).ToList();
            var often = named.Where(p => delays[p] > 4 && ClassifyPath(p) != PathClass.Stock).ToList();
            var risks = new List<string>();
            if (classes.Overlaps(new[] { PathClass.Unusual, PathClass.NoPath })) risks.Add("Unusual path");
            if (classes.Contains(PathClass.Jailbreak)) risks.Add("Jailbreak component");
            if (classes.Contains(PathClass.ThirdPartyApp)) risks.Add("Third-party app path");
            facts.Add(SysFact(moduleId, PhoneFacts.ShutdownDelays, new()
            {
                ["timestamp_utc"] = PhoneFacts.FromUnixSeconds(r.Epoch),
                ["longest_wait_seconds"] = r.Longest > 0 ? r.Longest.ToString("0.##", CultureInfo.InvariantCulture) : null,
                ["lingering_process_count"] = Num(named.Count),
                ["lingering_processes"] = PhoneFacts.Join(named.Select(BaseName)),
                ["lingering_paths"] = PhoneFacts.Join(named.Select(CanonicalPath)),
                ["lingering_paths_raw"] = named.Any(x => CanonicalPath(x) != x) ? PhoneFacts.Join(named) : null,
                ["unusual_paths"] = PhoneFacts.Join(unusual.Select(CanonicalPath)),
                ["risk_indicator"] = risks.Count > 0 ? string.Join("; ", risks) : "Stock paths only",
                ["process_delay_counts"] = PhoneFacts.Join(named.OrderByDescending(p => delays[p]).ThenBy(p => p, StringComparer.Ordinal).Select(p => $"{BaseName(p)}: {delays[p]} reboot(s)")),
                ["frequently_delaying"] = PhoneFacts.Join(often.Select(p => $"{BaseName(p)} ({delays[p]} reboots)")),
                ["record_count"] = Num(r.Lines),
                ["raw_lines"] = string.Join('\n', r.Raw),
            }, r.File));
        }
        return facts;
    }

    // ---- Running Processes: ps.txt ---------------------------------------------------------------------

    /// <summary>Every ps row (stock ones carry path_class=stock and are dropped later by the noise classifier unless an indicator rescues them), the names seen at stock paths, and counts per class.</summary>
    public sealed record PsResult(List<Fact> Rows, HashSet<string> StockNames, HashSet<string> AllNames, int Lines, int Malformed, IReadOnlyDictionary<string, int> ByClass);

    // The program path ends at the first " -flag" argument; for an app the search starts after "<name>.app/", so a dash in the app's own folder name is kept.
    internal static string ProgramPath(string command)
    {
        var from = command.IndexOf(".app/", StringComparison.Ordinal) is var a and >= 0 ? a + 5 : 0;
        var m = Regex.Match(command[from..], @" -{1,2}[A-Za-z0-9]");
        return m.Success ? command[..(from + m.Index)] : command;
    }

    /// <summary>ps.txt is a snapshot at capture time. COMMAND starts at the header's column offset and may hold spaces and a trailing " (System)".</summary>
    public static PsResult RunningProcesses(string moduleId, IEnumerable<string> lines, string sourceFile)
    {
        var rows = new List<Fact>();
        var stock = new HashSet<string>(StringComparer.Ordinal);
        var nonStock = new HashSet<string>(StringComparer.Ordinal);
        var names = new HashSet<string>(StringComparer.Ordinal);
        var byClass = new Dictionary<string, int>(StringComparer.Ordinal);
        int count = 0, bad = 0;
        var all = lines.ToList();
        var head = all.FirstOrDefault(l => l.Contains("COMMAND", StringComparison.Ordinal) && l.Contains("PID", StringComparison.Ordinal));
        var cmdAt = head?.IndexOf("COMMAND", StringComparison.Ordinal) ?? -1;
        if (head is null || cmdAt <= 0)
            return new PsResult(rows, stock, names, 0, all.Count(l => l.Trim().Length > 0), byClass);
        var cols = head[..cmdAt].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        int Col(string n) => Array.IndexOf(cols, n);
        foreach (var raw in all.SkipWhile(l => l != head).Skip(1))
        {
            var line = raw.TrimEnd('\r');
            if (line.Trim().Length == 0)
                continue;
            count++;
            string[] cells;
            string command;
            if (line.Length > cmdAt && char.IsWhiteSpace(line[cmdAt - 1]) && (cells = line[..cmdAt].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Length == cols.Length)
                command = line[cmdAt..];
            else
            {
                // A wide column pushed COMMAND out of place: skip the fixed number of leading cells instead.
                var parts = Regex.Match(line, @"^\s*(\S+\s+){" + (cols.Length - 1) + @"}\S+\s+(?<c>.*)$");
                if (!parts.Success)
                {
                    bad++;
                    continue;
                }
                cells = line[..parts.Groups["c"].Index].Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                command = parts.Groups["c"].Value;
            }
            command = command.Trim();
            if (command.EndsWith(" (System)", StringComparison.Ordinal))
                command = command[..^" (System)".Length];
            var path = ProgramPath(command);
            var pid = Col("PID") >= 0 && long.TryParse(cells[Col("PID")], out var p) ? p : (long?)null;
            var cls = ClassifyPath(path, pid);
            var className = ClassName(cls);
            names.Add(BaseName(path));
            byClass[className] = byClass.GetValueOrDefault(className) + 1;
            if (cls is PathClass.Stock or PathClass.Kernel)
                stock.Add(BaseName(path));
            else
                nonStock.Add(BaseName(path));
            string? Cell(string n) => Col(n) >= 0 ? cells[Col(n)] : null;
            rows.Add(SysFact(moduleId, PhoneFacts.RunningProcesses, new()
            {
                ["process_name"] = BaseName(path),
                ["image_path"] = CanonicalPath(path),
                ["image_path_raw"] = CanonicalPath(path) != path ? path : null,
                ["command_line"] = command != path ? command : null,
                ["user_account"] = Cell("USER"),
                ["user_id"] = Cell("UID"),
                ["process_id"] = Cell("PID"),
                ["parent_process_id"] = Cell("PPID"),
                ["started"] = Cell("STARTED"),
                ["cpu_time"] = Cell("TIME"),
                ["path_class"] = className,
                ["risk_indicator"] = cls switch
                {
                    PathClass.ThirdPartyApp => "Third-party app",
                    PathClass.Unusual => "Unusual path",
                    PathClass.NoPath => "No path in ps output",
                    PathClass.Jailbreak => "Jailbreak component: " + IosPosture.JailbreakPathReason(CanonicalPath(path)),
                    _ => null,
                },
            }, sourceFile));
        }
        stock.ExceptWith(nonStock); // a name seen at BOTH a stock and a non-stock path is not a stock daemon: a third-party binary may reuse it
        return new PsResult(rows, stock, names, count, bad, byClass);
    }

    // ---- App Install History: mobile_installation.log.* ------------------------------------------------

    private static readonly Regex InstallLine = new(@"^(?<ts>[A-Z][a-z]{2} [A-Z][a-z]{2} +\d+ \d\d:\d\d:\d\d \d{4}) \[(?<pid>\d+)\] <(?<lvl>\w+)> \(0x[0-9a-fA-F]+\) (?<msg>.*)$", RegexOptions.Compiled);
    private static readonly Regex InstallBegin = new(@"(?:Installing|Staging) <MIInstallableBundle ID=(?<id>[^;>]+);.*?Version=(?<v>[^,]*), ShortVersion=(?<sv>[^>]*)>", RegexOptions.Compiled);
    private static readonly Regex InstallDone = new(@"Install successful for \((?<type>Customer|Placeholder):(?<id>[^)]+)\) \[Distributor: (?<d>[^\]]*)\]", RegexOptions.Compiled);
    private static readonly Regex StagedDone = new(@"Staging update successful for \(Customer:(?<id>[^)]+)\)", RegexOptions.Compiled);
    private static readonly Regex StagedLive = new(@"Made staged update live for \(Customer:(?<id>[^)]+)\) \[Distributor: (?<d>[^\]]*)\]", RegexOptions.Compiled);
    private static readonly Regex PatchUpdate = new(@"Attempting \w+ patch update of (?<id>\S+) from", RegexOptions.Compiled);
    private static readonly Regex Uninstalling = new(@"Uninstalling identifier (?<id>\S+)", RegexOptions.Compiled);
    private static readonly Regex UninstallAsked = new(@"Uninstall requested by (?<who>\S+) \(pid \d+[^)]*\)[^[]*for identity \[(?<id>[^/\]]+)/", RegexOptions.Compiled);
    private static readonly Regex UninstallBy = new(@"UninstallReasonString = ""Uninstalling \[(?<id>[^/\]]+)/.*\] for (?<app>[A-Za-z0-9._-]+) \(pid", RegexOptions.Compiled);
    private static readonly Regex Offloaded = new(@"Downgrading (?<id>\S+) to a placeholder", RegexOptions.Compiled);

    private enum Ev { Begin, DonePlaceholder, DoneCustomer, StagedDone, UpdateLive, Patch, UninstallAsked, Removed, Offloaded }

    private sealed class InstallEvent
    {
        public DateTimeOffset Time;
        public string File = "";
        public string Id = "";
        public Ev Kind;
        public string? Version, Distributor, RequestedBy;
        public readonly List<string> Raw = new();
    }

    /// <summary>Parses a "Sat Oct  3 14:42:47 2026" journal time as the phone's local time at <paramref name="offset"/> (zero when unknown, then only used as a local clock).</summary>
    internal static DateTimeOffset? ParseJournalTime(string ts, TimeSpan offset) =>
        DateTime.TryParseExact(Regex.Replace(ts, @"\s+", " "), "ddd MMM d HH:mm:ss yyyy", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local)
            ? new DateTimeOffset(local, offset) : null;

    /// <summary>One row per install, update or removal of a bundle (§2c): the journal lines of one act merge, events of one bundle within an hour belong together
    /// whichever installd process wrote them, and a removal always starts a new act. With no known offset the time is timestamp_local, never UTC.</summary>
    public static List<Fact> AppInstallHistory(string moduleId, IReadOnlyList<(string File, IEnumerable<string> Lines)> files, TimeSpan? offset)
    {
        var local = offset is null;
        var events = new List<InstallEvent>();
        foreach (var (file, lines) in files)
        {
            InstallEvent? last = null;
            foreach (var raw in lines)
            {
                var line = raw.TrimEnd('\r');
                var m = InstallLine.Match(line);
                if (!m.Success)
                {
                    // A continuation line (the uninstall options block) belongs to the entry above it.
                    if (last is not null && line.Length > 0)
                    {
                        last.Raw.Add(line);
                        if (UninstallBy.Match(line) is { Success: true } by && by.Groups["id"].Value == last.Id)
                            last.RequestedBy = last.RequestedBy is { } via ? $"{by.Groups["app"].Value} via {via}" : by.Groups["app"].Value;
                    }
                    else if (line.Length > 0)
                        last = null;
                    continue;
                }
                last = null;
                if (ParseJournalTime(m.Groups["ts"].Value, offset ?? TimeSpan.Zero) is not { } when)
                    continue;
                var ev = Classify(m.Groups["msg"].Value);
                if (ev is null)
                    continue;
                ev.Time = when;
                ev.File = file;
                ev.Raw.Add(line);
                events.Add(ev);
                last = ev;
            }
        }

        var facts = new List<Fact>();
        foreach (var byKey in events.GroupBy(e => e.Id, StringComparer.Ordinal))
        {
            var group = new List<InstallEvent>();
            foreach (var e in byKey.OrderBy(e => e.Time))
            {
                if (group.Count > 0 && (e.Time - group[^1].Time > TimeSpan.FromHours(1)
                    || (group.Any(g => g.Kind == Ev.Removed) && e.Kind is not (Ev.Removed or Ev.UninstallAsked))
                    || (e.Kind is Ev.UninstallAsked or Ev.Removed && group.Any(g => g.Kind is not (Ev.UninstallAsked or Ev.Removed)))))
                {
                    facts.Add(InstallRow(moduleId, group, local));
                    group = new List<InstallEvent>();
                }
                group.Add(e);
            }
            if (group.Count > 0)
                facts.Add(InstallRow(moduleId, group, local));
        }
        return facts.OrderBy(f => f.Fields.GetValueOrDefault("timestamp_utc") ?? f.Fields.GetValueOrDefault("timestamp_local"), StringComparer.Ordinal).ToList();

        static InstallEvent? Classify(string msg)
        {
            if (InstallBegin.Match(msg) is { Success: true } b)
                return new InstallEvent { Kind = Ev.Begin, Id = b.Groups["id"].Value, Version = NullIfNull(b.Groups["sv"].Value) ?? NullIfNull(b.Groups["v"].Value) };
            if (InstallDone.Match(msg) is { Success: true } d)
                return new InstallEvent { Kind = d.Groups["type"].Value == "Placeholder" ? Ev.DonePlaceholder : Ev.DoneCustomer, Id = d.Groups["id"].Value, Distributor = d.Groups["d"].Value };
            if (StagedDone.Match(msg) is { Success: true } sd)
                return new InstallEvent { Kind = Ev.StagedDone, Id = sd.Groups["id"].Value };
            if (StagedLive.Match(msg) is { Success: true } sl)
                return new InstallEvent { Kind = Ev.UpdateLive, Id = sl.Groups["id"].Value };
            if (PatchUpdate.Match(msg) is { Success: true } pu)
                return new InstallEvent { Kind = Ev.Patch, Id = pu.Groups["id"].Value };
            if (UninstallAsked.Match(msg) is { Success: true } ua)
                return new InstallEvent { Kind = Ev.UninstallAsked, Id = ua.Groups["id"].Value, RequestedBy = ua.Groups["who"].Value };
            if (Uninstalling.Match(msg) is { Success: true } un)
                return new InstallEvent { Kind = Ev.Removed, Id = un.Groups["id"].Value };
            if (Offloaded.Match(msg) is { Success: true } of)
                return new InstallEvent { Kind = Ev.Offloaded, Id = of.Groups["id"].Value };
            return null;
        }
    }

    private static string? NullIfNull(string s) => s is "(null)" or "" ? null : s;

    private static Fact InstallRow(string moduleId, List<InstallEvent> g, bool local)
    {
        InstallEvent? Find(params Ev[] kinds) => g.FirstOrDefault(e => kinds.Contains(e.Kind));
        string action;
        InstallEvent act;
        if (Find(Ev.Removed) is { } rm) { action = "removed"; act = rm; }
        else if (Find(Ev.UninstallAsked) is { } ua) { action = "removal requested"; act = ua; }
        else if (Find(Ev.Offloaded) is { } off) { action = "offloaded to placeholder"; act = off; }
        else if (Find(Ev.UpdateLive) is { } live) { action = "updated"; act = live; }
        else if (Find(Ev.DoneCustomer) is { } done)
        {
            act = done;
            action = Find(Ev.StagedDone, Ev.Patch) is not null ? "updated" : Find(Ev.DonePlaceholder) is not null ? "installed" : "installed or updated";
        }
        else { action = "placeholder only"; act = Find(Ev.DonePlaceholder) ?? g[0]; }
        var f = new Dictionary<string, string?>
        {
            ["action"] = action,
            ["package"] = g[0].Id,
            ["version"] = g.Select(e => e.Version).FirstOrDefault(v => v is not null),
            ["installer"] = g.Select(e => e.Distributor).FirstOrDefault(d => !string.IsNullOrEmpty(d)),
            ["requested_by"] = action is "removed" or "removal requested" ? PhoneFacts.Join(g.Select(e => e.RequestedBy)) : null,
            ["record_count"] = Num(g.Sum(e => e.Raw.Count)),
            ["raw_lines"] = string.Join('\n', g.SelectMany(e => e.Raw)),
        };
        PutTime(f, "timestamp", act.Time, local);
        PutTime(f, "started", g[0].Time, local);
        return SysFact(moduleId, PhoneFacts.AppInstallHistory, f, g[0].File);
    }

    // ---- Activation History: mobileactivationd.log.* -----------------------------------------------------

    private static readonly Regex ActivationState = new(@"dealwith_activation: Activation State: (?<s>.+)$", RegexOptions.Compiled);
    private static readonly Regex ActivationWords = new(@"\b(erase[ds]?|wipe[ds]?|reset|deactivat\w*|restor(e|ed|ing))\b", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    /// <summary>Only activation-state changes, the hactivate flag and erase/reset-type lines become rows; routine startup dumps, certificate reissues and
    /// carrier checks are not events. Repeats of one event within an hour are one row (§2c); a later one is its own row. Raw lines are kept.</summary>
    public static (List<Fact> Rows, int Lines) ActivationHistory(string moduleId, IEnumerable<(string File, IEnumerable<string> Lines)> files, TimeSpan? offset)
    {
        var hits = new List<(string Event, DateTimeOffset Time, string Raw, string File)>();
        var lines = 0;
        foreach (var (file, content) in files)
            foreach (var raw in content)
            {
                var line = raw.TrimEnd('\r');
                var m = InstallLine.Match(line);
                if (!m.Success)
                    continue;
                lines++;
                var msg = m.Groups["msg"].Value;
                string? ev = null;
                if (ActivationState.Match(msg) is { Success: true } st && st.Groups["s"].Value.Trim() != "Activated")
                    ev = "Activation state: " + st.Groups["s"].Value.Trim();
                else if (msg.Contains("should_hactivate: true", StringComparison.Ordinal))
                    ev = "Activation bypass flag set (should_hactivate: true)";
                else if (m.Groups["lvl"].Value is "notice" or "err" or "error" && ActivationWords.IsMatch(msg))
                    ev = Regex.Replace(msg, @"^.*?MA: ", "").Trim();
                if (ev is null || ParseJournalTime(m.Groups["ts"].Value, offset ?? TimeSpan.Zero) is not { } when)
                    continue;
                hits.Add((ev.Length > 300 ? ev[..300] : ev, when, line, file));
            }
        var rows = new List<Fact>();
        foreach (var byEvent in hits.GroupBy(h => h.Event, StringComparer.Ordinal))
        {
            var cluster = new List<(string Event, DateTimeOffset Time, string Raw, string File)>();
            foreach (var h in byEvent.OrderBy(h => h.Time))
            {
                if (cluster.Count > 0 && h.Time - cluster[^1].Time > TimeSpan.FromHours(1))
                {
                    rows.Add(ActivationRow(moduleId, cluster, offset is null));
                    cluster = new();
                }
                cluster.Add(h);
            }
            if (cluster.Count > 0)
                rows.Add(ActivationRow(moduleId, cluster, offset is null));
        }
        return (rows.OrderBy(f => f.Fields.GetValueOrDefault("timestamp_utc") ?? f.Fields.GetValueOrDefault("timestamp_local"), StringComparer.Ordinal).ToList(), lines);
    }

    private static Fact ActivationRow(string moduleId, List<(string Event, DateTimeOffset Time, string Raw, string File)> c, bool local)
    {
        var f = new Dictionary<string, string?> { ["event"] = c[0].Event, ["record_count"] = Num(c.Count), ["raw_lines"] = string.Join('\n', c.Select(x => x.Raw)) };
        PutTime(f, "timestamp", c[0].Time, local);
        if (c.Count > 1) PutTime(f, "last_seen", c[^1].Time, local);
        return SysFact(moduleId, PhoneFacts.ActivationHistory, f, c[0].File);
    }

    // ---- Process Activity: powerlog_*.PLSQL --------------------------------------------------------------

    // The ONE column list per table: the reader selects exactly these, in this order (a table name ending in '?' is optional).
    private static readonly Dictionary<string, string[]> PowerlogSchema = new(StringComparer.OrdinalIgnoreCase)
    {
        ["PLProcessMonitorAgent_EventForward_ProcessID?"] = new[] { "ProcessName", "timestamp", "BundleID" },
        ["PLProcessMonitorAgent_EventPoint_ProcessExit?"] = new[] { "ProcessName", "timestamp" },
        ["PLProcessNetworkAgent_EventInterval_UsageDiff?"] = new[] { "ProcessName", "timestamp", "timestampEnd", "BundleName", "WifiIn", "WifiOut", "CellIn", "CellOut" },
        ["PLStorageOperator_EventForward_TimeOffset?"] = new[] { "timestamp", "system" },
    };

    private sealed class Agg
    {
        public string? Bundle;
        public double First = double.MaxValue, Last = double.MinValue;
        public long Launches, Exits;
        public double WifiIn, WifiOut, CellIn, CellOut;
        public void Seen(double t) { if (t < First) First = t; if (t > Last) Last = t; }
    }

    /// <summary>One row per distinct process the power log saw (launch, exit or network use). The log's system clock offset (as iLEAPP applies it) is added to every time;
    /// when the table is absent that is disclosed. <c>runs_at_stock_path</c> is true when ps.txt shows the same name at a stock path; nothing is removed here. <paramref name="removed"/> counts the flagged rows.</summary>
    public static List<Fact> ProcessActivity(string moduleId, string powerlog, string sourceFile, IReadOnlySet<string> stockNames, ISet<string> runningNames,
        List<string> notes, CancellationToken ct, out int distinct, out int removed)
    {
        using var conn = IosBackup.OpenReadOnly(powerlog, ct);
        var gap = FindSchemaGap(conn, PowerlogSchema);
        var tables = Tables(conn);
        var map = new Dictionary<string, Agg>(StringComparer.Ordinal);
        Agg Of(string name) => map.TryGetValue(name, out var a) ? a : map[name] = new Agg();
        var perTable = new List<string>();

        int Read(string table, Action<SqliteDataReader> use)
        {
            if (!tables.Contains(table))
            {
                perTable.Add($"{table}: not in this power log");
                return -1;
            }
            var have = Columns(conn, table);
            using var cmd = conn.CreateCommand();
            cmd.CommandText = $"SELECT {string.Join(", ", PowerlogSchema[table + "?"].Select(c => have.Contains(c) ? Quote(c) : "NULL"))} FROM {Quote(table)}";
            using var r = cmd.ExecuteReader();
            var n = 0;
            while (r.Read())
            {
                use(r);
                n++;
            }
            perTable.Add($"{table}: {n:N0} row{(n == 1 ? "" : "s")}");
            return n;
        }

        // The system clock offset in force at each moment, applied to every event time.
        var offsets = new List<(double At, double Add)>();
        Read("PLStorageOperator_EventForward_TimeOffset", r =>
        {
            if (Double(r, 0) is { } at && Double(r, 1) is { } add) offsets.Add((at, add));
        });
        offsets.Sort((a, b) => a.At.CompareTo(b.At));
        double Adjust(double t)
        {
            if (offsets.Count == 0) return t;
            var lo = 0;
            var hi = offsets.Count - 1;
            var pick = 0;
            while (lo <= hi)
            {
                var mid = (lo + hi) / 2;
                if (offsets[mid].At <= t) { pick = mid; lo = mid + 1; } else hi = mid - 1;
            }
            return t + offsets[pick].Add;
        }

        Read("PLProcessMonitorAgent_EventForward_ProcessID", r =>
        {
            if (Str(r, 0) is not { Length: > 0 } name || Double(r, 1) is not { } t) return;
            var a = Of(name);
            a.Launches++;
            a.Seen(Adjust(t));
            if (Str(r, 2) is { Length: > 0 } bundle) a.Bundle ??= bundle;
        });
        Read("PLProcessMonitorAgent_EventPoint_ProcessExit", r =>
        {
            if (Str(r, 0) is not { Length: > 0 } name || Double(r, 1) is not { } t) return;
            var a = Of(name);
            a.Exits++;
            a.Seen(Adjust(t));
        });
        Read("PLProcessNetworkAgent_EventInterval_UsageDiff", r =>
        {
            if (Str(r, 0) is not { Length: > 0 } name || Double(r, 1) is not { } t) return;
            var a = Of(name);
            a.Seen(Adjust(t));
            if (Double(r, 2) is { } end) a.Seen(Adjust(end));
            if (Str(r, 3) is { Length: > 0 } bundle) a.Bundle ??= bundle;
            a.WifiIn += Double(r, 4) ?? 0; a.WifiOut += Double(r, 5) ?? 0; a.CellIn += Double(r, 6) ?? 0; a.CellOut += Double(r, 7) ?? 0;
        });
        perTable.Add(offsets.Count == 0
            ? "no PLStorageOperator_EventForward_TimeOffset rows, so times are the power log's own clock, unadjusted"
            : $"system clock offset applied from {offsets.Count:N0} row{(offsets.Count == 1 ? "" : "s")} ({offsets.Min(o => o.Add):0.#} to {offsets.Max(o => o.Add):0.#} s)");
        notes.Add($"{sourceFile}: " + string.Join("; ", perTable) + (gap.None ? "" : " — " + gap.Describe(true, Verified)));

        distinct = map.Count;
        // Every process is emitted; the flag (not the self-declared bundle id, which a binary can forge) lets the noise classifier drop a stock one unless an indicator rescues it.
        var kept = map.ToList();
        removed = kept.Count(kv => stockNames.Contains(kv.Key));
        string Bytes(double d) => Num((long)Math.Round(d));
        return kept.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => SysFact(moduleId, PhoneFacts.ProcessActivity, new()
        {
            ["process_name"] = kv.Key,
            ["bundle_id"] = kv.Value.Bundle,
            ["first_seen_utc"] = kv.Value.First < double.MaxValue ? PhoneFacts.FromUnixSeconds((long)kv.Value.First) : null,
            ["last_seen_utc"] = kv.Value.Last > double.MinValue ? PhoneFacts.FromUnixSeconds((long)kv.Value.Last) : null,
            ["launches"] = Num(kv.Value.Launches),
            ["exits"] = Num(kv.Value.Exits),
            ["wifi_in_bytes"] = Bytes(kv.Value.WifiIn),
            ["wifi_out_bytes"] = Bytes(kv.Value.WifiOut),
            ["cellular_in_bytes"] = Bytes(kv.Value.CellIn),
            ["cellular_out_bytes"] = Bytes(kv.Value.CellOut),
            // Label only, never a drop signal: the bundle id is declared by the binary itself.
            ["process_kind"] = string.IsNullOrEmpty(kv.Value.Bundle) ? "No bundle id" : kv.Value.Bundle.StartsWith("com.apple.", StringComparison.Ordinal) ? "Apple app or service" : "Third-party app",
            ["network_activity"] = kv.Value.WifiIn + kv.Value.WifiOut + kv.Value.CellIn + kv.Value.CellOut > 0 ? "Used network" : "No network use",
            ["running_at_capture"] = runningNames.Contains(kv.Key) ? "Running at capture" : "Not running",
            ["runs_at_stock_path"] = PhoneFacts.Bool(stockNames.Contains(kv.Key)),
        }, sourceFile)).ToList();
    }
}
