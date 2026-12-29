using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Unified Logs sub-collector — Gateway #25 (docs/decisions/macos-unified-logs.md, APPROVED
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

    // The cheap process/subsystem conjunct always comes first (§1: run time follows the process population walked).
    private const string CSudo = "(process == 'sudo' AND eventMessage CONTAINS 'COMMAND=')";
    private const string CSsh = "((process == 'sshd' OR process == 'sshd-session') AND (eventMessage BEGINSWITH 'Accepted ' OR eventMessage BEGINSWITH 'Failed ' OR eventMessage BEGINSWITH 'Invalid user '))";
    private const string CScreenShare = "(process == 'screensharingd' AND eventMessage BEGINSWITH 'Authentication')";
    private const string CLogin = "(process == 'loginwindow' AND (eventMessage CONTAINS 'com.apple.sessionagent.screenIsLocked, to value:0' OR eventMessage CONTAINS '[Login1 doLogin] | shortUsername' OR eventMessage CONTAINS 'APEventTouchID'))";
    private const string COd = "(process == 'opendirectoryd' AND category == 'auth' AND (eventMessage BEGINSWITH 'Authentication failed for' OR eventMessage BEGINSWITH 'Password changed for' OR eventMessage BEGINSWITH 'Failed to change password'))";
    private const string CGk = "(process == 'CoreServicesUIAgent' AND (eventMessage CONTAINS 'malwareCheckEnded' OR eventMessage CONTAINS 'rejection record'))";
    private const string CXp = "(subsystem == 'com.apple.XProtectFramework.PluginAPI' AND category == 'XPEvent.structured' AND NOT eventMessage CONTAINS 'NoThreatDetected' AND NOT eventMessage CONTAINS '\"Success\"')";
    private const string CMdm = "(subsystem == 'com.apple.ManagedClient' AND eventMessage CONTAINS 'Source: Manual')";

    private const string LabSub = "Unified Logs (Lab)";
    private static readonly TimeSpan LabTimeout = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan UsbTimeout = TimeSpan.FromMinutes(3);
    private const int MaxBtRaw = 20;
    private static readonly TimeSpan TouchIdWindow = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan LockBeforeSleep = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan CrashLoopGap = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan UnlockFollowWindow = TimeSpan.FromSeconds(120);

    // Gateway #25 §9: ONLY the Lab-only clauses — the Live clauses already run via macos.artifacts.
    private const string CAirDrop = "(process == 'sharingd' AND ((category == 'Metrics' AND eventMessage CONTAINS 'AirDrop.TransferResult') OR eventMessage BEGINSWITH 'Successfully issued sandbox extension for'))";
    private const string CBt = "(process == 'bluetoothd' AND category == 'Server.TimeLine.Device' AND (eventMessage BEGINSWITH 'Device ready' OR eventMessage BEGINSWITH 'Device connected' OR eventMessage BEGINSWITH 'Device disconnected'))";
    private const string CPower = "(process == 'powerd' AND category == 'sleepWake' AND (eventMessage BEGINSWITH 'Entering Sleep state due to' OR eventMessage BEGINSWITH 'Wake from') AND NOT eventMessage CONTAINS 'Maintenance' AND NOT eventMessage CONTAINS 'Sleep Service' AND NOT eventMessage CONTAINS 'Notification Wake')";
    private const string CLabLogin = "(process == 'loginwindow' AND (eventMessage CONTAINS 'com.apple.sessionagent.screenIsLocked, to value:1' OR eventMessage CONTAINS 'logout state: LogoutComplete'))";
    private const string CCrash = "(process == 'ReportCrash' AND eventMessage BEGINSWITH 'recordCrashEvent')";
    private const string CSysExt = "(process == 'sysextd' AND eventMessage CONTAINS ' now in state ')";
    private const string CNetAuth = "(process == 'NetAuthSysAgent' AND eventMessage BEGINSWITH 'URL = ')";
    private const string CKernelUsb = "(process == 'kernel' AND eventMessage CONTAINS 'USBMSC')";
    private const string CKeychain = "(process == 'securityd' AND eventMessage CONTAINS[c] 'Safe Storage' AND (eventMessage BEGINSWITH 'displaying keychain prompt' OR eventMessage BEGINSWITH 'ObjectAcl REJECTS'))";
    private const string CFirewall = "(process == 'socketfilterfw' AND eventMessage CONTAINS 'Deny')";

    /// <summary>One concurrent <c>log show</c> child (§13 P1): disjoint process populations, so the union of pass rows equals the old single-pass rows.</summary>
    internal sealed record Pass(string Name, string[] Clauses, TimeSpan Timeout)
    {
        public string Predicate => string.Join(" OR ", Clauses);
    }

    // Clauses are disjoint by process; XProtect/ManagedClient have no process condition, so overlap there could only inflate a count. loginwindow stays whole inside one pass so Touch ID folding and the 2 s merge see all of its rows.
    internal static readonly Pass[] LivePasses =
    {
        new("login window", new[] { CLogin }, Timeout),
        new("accounts, downloads, sudo, ssh, screen sharing", new[] { COd, CGk, CSudo, CSsh, CScreenShare }, Timeout),
        new("XProtect and configuration profiles", new[] { CXp, CMdm }, Timeout),
        new("AirDrop and Bluetooth", new[] { CAirDrop, CBt }, Timeout),
    };

    internal static readonly Pass[] LabPasses =
    {
        new("kernel USB storage (unverified)", new[] { CKernelUsb }, UsbTimeout),
        new("login window lock and logout", new[] { CLabLogin }, LabTimeout),
        new("crashes, extensions, shares, firewall", new[] { CCrash, CSysExt, CNetAuth, CFirewall }, LabTimeout),
        new("power, keychain", new[] { CPower, CKeychain }, LabTimeout),
    };

    internal static string Predicate => string.Join(" OR ", LivePasses.SelectMany(p => p.Clauses));
    internal static string LabPredicate => string.Join(" OR ", LabPasses.SelectMany(p => p.Clauses));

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
    private static readonly Regex SshKey = new(@"\bssh2: \S+ (?<fp>SHA256:[A-Za-z0-9+/]{43})(?![A-Za-z0-9+/=])", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SshFailed = new(@"^Failed (?<m>\S+) for (?:invalid user )?(?<u>\S+) from (?<ip>\S+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex SshInvalid = new(@"^Invalid user (?<u>\S*) from (?<ip>\S+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex ShortUser = new(@"shortUsername\W+(?<u>[^\s,;|]+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex OdGuid = new(@"for (?:<private>|\S+)\s*\((?<g>[0-9A-Fa-f-]{36})\)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex OdName = new(@"^(?:Password changed for|Failed to change password for)\s+(?<u>[^\s(]+)", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkUrl = new(@"LSDownloadDestinationURLKey = ""(?<v>[^""]*)""", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkType = new(@"LSDownloadContentTypeKey = ""(?<v>[^""]*)""", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkOp = new(@"operation = ""operation:(?<v>[^""]*)""", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkName = new(@"LSDownloadSuggestedFilenameKey = ""(?<v>[^""]*)""", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkEscape = new(@"\\U(?<h>[0-9A-Fa-f]{4})", RegexOptions.Compiled, RxTimeout);
    private static readonly Regex GkRisk = new(@"LSDownloadRiskCategoryKey = (?<v>[^;\s]+)", RegexOptions.Compiled, RxTimeout);

    /// <summary>S1: SIP-protected install locations only (/usr/local is NOT trusted); with SIP disabled a root attacker can still write here.</summary>
    internal static bool IsTrustedImage(string path) =>
        path == "/kernel" || (path.Length > 0 && !path.Contains("/../", StringComparison.Ordinal) && !path.EndsWith("/..", StringComparison.Ordinal)
            && TrustedPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)));

    internal sealed record ParseStats(
        Dictionary<string, int> PerEvent, int Rows, int Malformed, int Merged, DateTimeOffset? First, DateTimeOffset? Last,
        int RawDropped = 0, int TouchIdFolded = 0, int BtCollapsed = 0, int SysextDeduped = 0, int Untrusted = 0,
        int Unrecognised = 0, int Exceptions = 0, int Skipped = 0, int AwayMerged = 0, int CrashMerged = 0,
        Dictionary<string, Dictionary<string, int>>? OmittedTemplates = null);

    public static Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct) =>
        RunAsync(moduleId, context, ct, Sub, LivePasses);

    /// <summary>Gateway #25 §9 Lab tier: the Lab-only clauses, own sub-artifact name.</summary>
    public static Task<IReadOnlyList<Fact>> CollectLabAsync(string moduleId, CollectionContext context, CancellationToken ct) =>
        RunAsync(moduleId, context, ct, LabSub, LabPasses);

    private sealed record PassResult(Pass Pass, Accumulator Acc, bool TimedOut)
    {
        // log show runs oldest to newest, so a killed pass keeps only the OLDEST rows: its own last row time is where coverage ends.
        public string Coverage => Acc.LastTime is { } t ? $"coverage ends at {t.ToUniversalTime():O}" : "no rows read";
    }

    private static async Task<IReadOnlyList<Fact>> RunAsync(
        string moduleId, CollectionContext context, CancellationToken ct, string sub, Pass[] passes)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();
        if (!File.Exists(LogBinary))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: the log tool '{LogBinary}' is not present; skipped.");
            return Array.Empty<Fact>();
        }

        var users = LoadUsers(UsersDir, context, moduleId, sub);
        // --parallel-modules bounds modules, not children, and other modules run alongside this one (§13.4).
        var cap = context.CapWorkers(PassCap(passes.Length, Environment.ProcessorCount));
        using var gate = new SemaphoreSlim(cap);
        var results = await Task.WhenAll(passes.Select(p => RunPassAsync(moduleId, context, ct, sub, p, users, gate)));

        var acc = Accumulator.Combine(results.Select(r => r.Acc), users.ByGuid, users.ByUid);
        var facts = acc.Finish(moduleId, sub, out var stats);
        Disclose(moduleId, context, sub, facts.Count, stats, users.Readable, results, cap);
        return facts;
    }

    private static async Task<PassResult> RunPassAsync(
        string moduleId, CollectionContext context, CancellationToken ct, string sub, Pass pass, Users users, SemaphoreSlim gate)
    {
        var acc = new Accumulator(users.ByGuid, users.ByUid);
        var timedOut = false;
        try { await gate.WaitAsync(ct); }
        catch (OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: the '{pass.Name}' pass never started. The scan was cancelled.");
            throw;
        }
        var clock = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            // S2: stdout streams line by line through the parser, so no output-size cap can discard the evidence.
            var r = await ProcessRunner.RunAsync(LogBinary, new[] { "show", "--style", "ndjson", "--predicate", pass.Predicate },
                moduleId, sub, context.Footprint, ct, pass.Timeout, stdoutLineSink: acc.AddLine);
            if (r.ExitCode != 0)
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: the '{pass.Name}' pass ended with an error. 'log show' exited with code {r.ExitCode}; whatever it printed was read. {Truncate(EncryptionScan.Sanitize(r.StdErr))}");
        }
        catch (TimeoutException) { timedOut = true; }
        catch (OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: the '{pass.Name}' pass was cancelled after {acc.RowCount:N0} {(acc.RowCount == 1 ? "record" : "records")}. {(acc.LastTime is { } lt ? $"Coverage ended at {lt.ToUniversalTime():O}" : "No records were read")}.");
            throw;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: the '{pass.Name}' pass failed. 'log show' failed ({ex.GetType().Name}); the rows read before the failure are kept.");
        }
        finally { gate.Release(); }
        clock.Stop();
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: the '{pass.Name}' pass matched {acc.RowCount:N0} {(acc.RowCount == 1 ? "record" : "records")} in {clock.Elapsed.TotalSeconds:0.0} s" +
(timedOut ? $"; stopped by the {pass.Timeout.TotalSeconds:0} s timeout, so only the oldest rows were read ({(acc.LastTime is { } t ? $"coverage ends at {t.ToUniversalTime():O}" : "no rows read")}) and later matching activity is not reported" : "") + ".");
        return new PassResult(pass, acc, timedOut);
    }

    /// <summary>Concurrent child cap: min(passes, cores / 2), at least 1.</summary>
    internal static int PassCap(int passes, int cores) => Math.Max(1, Math.Min(passes, cores / 2));

    private static string Truncate(string s) => s.Length > 200 ? s[..200] : s;

    private static void Disclose(string moduleId, CollectionContext context, string sub, int factCount, ParseStats s, bool usersReadable, IReadOnlyList<PassResult> passes, int cap) =>
        context.Footprint.Record(FootprintKind.Other, moduleId,
            DescribeRun(sub, factCount, s, usersReadable, passes.Count, cap, passes.Where(p => p.TimedOut).Select(p => $"'{p.Pass.Name}' ({p.Coverage})").ToList(), Environment.OSVersion.VersionString));

    internal static string DescribeRun(string sub, int factCount, ParseStats s, bool usersReadable, int passCount, int cap, IReadOnlyList<string> timedOut, string osVersion = "this host")
    {
        var perEvent = s.PerEvent.Count == 0 ? "none" : string.Join(", ", s.PerEvent.OrderBy(k => k.Key).Select(k => $"{k.Key} {k.Value:N0}"));
        var window = s.First is null ? "no rows" : $"{s.First.Value.ToUniversalTime():O} to {s.Last!.Value.ToUniversalTime():O}";
        var templates = s.OmittedTemplates is { Count: > 0 }
            ? " Message text omitted from rows where it is byte-identical on every row of that event (printed once; any event whose text varies keeps it on every row): " + string.Join("; ", s.OmittedTemplates.OrderBy(e => e.Key).SelectMany(e => e.Value.Select(t => $"{e.Key} x{t.Value:N0}: \"{t.Key}\""))) + "."
            : "";
        return
            $"{sub}: {factCount:N0} {(factCount == 1 ? "artifact was" : "artifacts were")} produced from the unified log. {passCount} concurrent curated 'log show --style ndjson' pass(es) ran, at most {cap} at a time (no log collect, no --info or --debug), and matched {s.Rows:N0} row(s): " +
            $"{s.Rows:N0} = {factCount:N0} recorded + {s.Merged:N0} merged within {MergeWindow.TotalSeconds:0} s per event, user, outcome and target + {s.TouchIdFolded:N0} Touch ID match(es) folded into unlocks + " +
            $"{s.BtCollapsed:N0} Bluetooth row(s) summarised per device + {s.SysextDeduped:N0} system-extension row(s) deduplicated + {s.AwayMerged:N0} lock, sleep and wake row(s) merged into away sessions + {s.CrashMerged:N0} crash row(s) merged into crash loops. " +
            $"Also: {s.Untrusted:N0} row(s) from non-system binaries reported as 'Log Entry From Non-System Binary'; {s.Unrecognised:N0} matched but unrecognised row(s) dropped; {s.Skipped:N0} skipped (crash record with no report path); " +
            $"{s.Malformed:N0} malformed line(s); {s.Exceptions:N0} per-row exception(s) isolated. Per event: {perEvent}. " +
            $"Retained window of the matched rows: {window}. The unified log holds only what its ring buffer still retains, so earlier activity is not reported. " +
            (timedOut.Count > 0 ? $"Stopped by timeout: pass(es) {string.Join("; ", timedOut)} were ended at their limit and kept only their oldest rows, so the window above is not full coverage for them. " : "") +
            (cap < passCount ? $"Only {cap} of {passCount} passes could run at once on this host's core count (1 means the passes ran one after another, so the tier is slower). " : "") +
            $"Ending ForenSight abruptly mid-scan can leave up to {cap} 'log show' children running until they finish; they only read. " +
            (s.RawDropped > 0 ? $"Identical raw messages print once as \"text xN\"; at most {MaxRaw} distinct texts are kept per artifact and {s.RawDropped:N0} raw message(s) beyond that were dropped (counts stay exact in record_count and the *_count fields). " : "") +
            (sub == LabSub ? "" :
            $"Sudo limit: a successful 'sudo' command was not observed in the unified log on {osVersion} (only failures appeared), so missing Sudo Command rows do not show that sudo was not used; " +
            "see the shell-history artifact. A failed 'sudo -n /usr/bin/true' row is a non-interactive privilege check and is not filtered. ") +
            "Clauses not yet observed against real log data (written from documentation, so a zero count is unverified): " +
            (sub == LabSub
                ? "USB mass storage, network share, browser Safe Storage keychain prompts, firewall denials. "
                : "SSH accepted/failed/invalid user, Screen Sharing, console login, Touch ID rejected, password changed/failed, Gatekeeper blocked, XProtect detections, manual configuration profiles. ") +
            "Trust rule: a row is attributed to a system component only when its process image path starts with /System/, /usr/bin/, /usr/sbin/, /usr/libexec/ or /Library/Apple/ (or is the kernel); /usr/local/ is not trusted. " +
            "With SIP disabled, root can still write to those locations, so the rule filters ordinary user-compiled lookalikes; it does not prove provenance. " +
            "Apple redacts dynamic arguments as <private> at write time and root does not unredact them; opendirectoryd failed-password rows therefore carry only a GeneratedUID" +
            (usersReadable ? ", resolved to account names from the local directory plists where possible." : ", and the local directory plists were not readable at this privilege, so GUIDs and uids are shown unresolved.") +
            " The account comes from the log message ('Named in the log message') or, only for a logging process uid of 500 or more, from that uid ('Owner of the logging process'); a uid below 500 is the writing daemon and is not reported as the user." +
            " Lock, unlock, logout and sleep rows carry no account: loginwindow and powerd write as root and no log field names the console user at that instant." +
            templates +
            $" Reading the diagnostics store may update the access time of tracev3 files, /var/db/uuidtext and the dyld shared-cache string files; the {passCount} 'log' children are themselves recorded in the unified log." +
            (sub == LabSub
                ? " AirDrop and Bluetooth rows are in Unified Logs. Categories not queried: Wi-Fi association (every SSID is redacted), volume mounts (volume name is <private>), app launches (knowledgeC App Usage covers them), TCC prompts (TCC.db is collected)."
                : " Bluetooth devices are summarised across the whole retained window ('Device ready' and 'Device connected' both count as a connect; the audited macOS logs only 'ready'). USB attach events are not collected by this Live tier.");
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
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{sub}: could not read '{dir}'. The error was {ex.GetType().Name}; account GUIDs and user ids are left unresolved.");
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
        public bool NoMerge, OmitMessage;
        public int Count = 1;
        public List<string> Messages = new();
        public List<(string Text, int N)>? Packed;
    }

    internal static IReadOnlyList<Fact> Parse(
        string moduleId, string ndjson, IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid, out ParseStats stats, string sub = Sub)
    {
        var acc = new Accumulator(byGuid, byUid);
        foreach (var line in ndjson.Split('\n'))
            acc.AddLine(line);
        return acc.Finish(moduleId, sub, out stats);
    }

    /// <summary>Replay of a split run: one ndjson text per pass, each through its own accumulator, then combined.</summary>
    internal static IReadOnlyList<Fact> ParsePasses(
        string moduleId, IReadOnlyList<string> ndjsonPerPass, IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid, out ParseStats stats, string sub = Sub)
    {
        var parts = ndjsonPerPass.Select(text =>
        {
            var a = new Accumulator(byGuid, byUid);
            foreach (var line in text.Split('\n')) a.AddLine(line);
            return a;
        }).ToList();
        return Accumulator.Combine(parts, byGuid, byUid).Finish(moduleId, sub, out stats);
    }

    private sealed class Accumulator
    {
        private readonly List<Row> _rows = new();
        private readonly IReadOnlyDictionary<string, string> _byGuid;
        private readonly IReadOnlyDictionary<int, string> _byUid;
        private int _malformed, _exceptions, _unrecognised, _skipped, _untrusted;

        public Accumulator(IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid) { _byGuid = byGuid; _byUid = byUid; }

        public int RowCount => _rows.Count;
        public DateTimeOffset? LastTime => _rows.Count == 0 ? null : _rows.Max(x => x.Time);

        /// <summary>Concatenates per-pass accumulators (rows and counters) so §2c merging still sees every row.</summary>
        public static Accumulator Combine(IEnumerable<Accumulator> parts, IReadOnlyDictionary<string, string> byGuid, IReadOnlyDictionary<int, string> byUid)
        {
            var all = new Accumulator(byGuid, byUid);
            foreach (var a in parts)
            {
                all._rows.AddRange(a._rows);
                all._malformed += a._malformed; all._exceptions += a._exceptions; all._unrecognised += a._unrecognised;
                all._skipped += a._skipped; all._untrusted += a._untrusted;
            }
            return all;
        }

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
                    prev.Messages.AddRange(row.Messages);
                    continue;
                }
                open[key] = row;
                merged.Add(row);
            }

            // P7: a wrong password followed by an unlock within 120 s is a lock-screen typo, not a separate prompt.
            var unlocks = merged.Where(x => x.Event == "Screen Unlocked").OrderBy(x => x.Time).ToList();
            foreach (var pr in merged.Where(x => x.Event == "Password Rejected"))
                if (unlocks.FirstOrDefault(u => u.Time >= pr.Last && u.Time - pr.Last <= UnlockFollowWindow) is { } next)
                    pr.Extra["followed_by_unlock_s"] = ((int)(next.Time - pr.Last).TotalSeconds).ToString(CultureInfo.InvariantCulture);

            var awayMerged = PairAway(merged, ref rawDropped);
            var crashMerged = MergeCrashLoops(merged, ref rawDropped);

            var bt = Collapse(all, "Bluetooth Device Activity", x => x.Extra["device_id"], (row, g) =>
            {
                row.Extra.Remove("kind");
                row.Extra["first_seen"] = row.Time.ToUniversalTime().ToString("O");
                row.Extra["last_seen"] = row.Last.ToUniversalTime().ToString("O");
                var names = g.Select(x => x.Extra.GetValueOrDefault("device_name")).Where(n => !string.IsNullOrEmpty(n)).ToList();
                if (names.Count > 0) row.Extra["device_name"] = names[^1]!; // most recent non-empty name
                if (names.Distinct().Count() > 1) row.Extra["device_names"] = string.Join(", ", names.Distinct());
                row.Extra["days_active"] = g.Select(x => x.Time.UtcDateTime.Date).Distinct().Count().ToString(CultureInfo.InvariantCulture);
                row.Extra["connect_count"] = g.Count(x => x.Extra["kind"] == "connect").ToString(CultureInfo.InvariantCulture);
                row.Extra["disconnect_count"] = g.Count(x => x.Extra["kind"] == "disconnect").ToString(CultureInfo.InvariantCulture);
            }, ref rawDropped);
            var sx = Collapse(all, "System Extension State", x => $"{x.Extra["extension"]}\u0001{x.Extra["version"]}\u0001{x.Extra["state"]}", (row, g) =>
            {
                row.Extra["first_seen"] = row.Time.ToUniversalTime().ToString("O");
                row.Extra["last_seen"] = row.Last.ToUniversalTime().ToString("O");
            }, ref rawDropped);
            merged.AddRange(bt); merged.AddRange(sx);
            var omitted = OmitConstantMessages(merged);

            foreach (var pr2 in merged) Pack(pr2, ref rawDropped);
            var btRows = all.Count(x => x.Event == "Bluetooth Device Activity");
            var sxRows = all.Count(x => x.Event == "System Extension State");
            stats = new ParseStats(perEvent, _rows.Count, _malformed, mergedAway,
                _rows.Count == 0 ? null : _rows.Min(x => x.Time), _rows.Count == 0 ? null : _rows.Max(x => x.Time),
                rawDropped, folded, btRows - bt.Count, sxRows - sx.Count, _untrusted, _unrecognised, _exceptions, _skipped,
                awayMerged, crashMerged, omitted);
            return merged.OrderBy(x => x.Time).Select(row => ToFact(moduleId, row, sub)).ToList();
        }
    }

    // P3: sleep + the next wake (before the next sleep) + a lock up to 60 s before the sleep are ONE absence; unpaired rows stay.
    private static int PairAway(List<Row> merged, ref int rawDropped)
    {
        var sleeps = merged.Where(x => x.Event == "System Sleep").OrderBy(x => x.Time).ToList();
        if (sleeps.Count == 0) return 0;
        var wakes = merged.Where(x => x.Event == "System Wake").OrderBy(x => x.Time).ToList();
        var locks = merged.Where(x => x.Event == "Screen Locked").OrderBy(x => x.Time).ToList();
        var usedWake = new HashSet<Row>();
        var usedLock = new HashSet<Row>();
        var absorbed = 0;
        var removed = new HashSet<Row>();
        for (var i = 0; i < sleeps.Count; i++)
        {
            var sl = sleeps[i];
            var nextSleep = i + 1 < sleeps.Count ? sleeps[i + 1].Time : DateTimeOffset.MaxValue;
            var wk = wakes.FirstOrDefault(x => !usedWake.Contains(x) && x.Time >= sl.Time && x.Time < nextSleep);
            var lk = locks.LastOrDefault(x => !usedLock.Contains(x) && x.Time <= sl.Time && sl.Time - x.Time <= LockBeforeSleep);
            if (wk is null && lk is null) continue; // nothing to join: the sleep stays its own row
            var members = new List<Row>();
            if (lk is not null) { members.Add(lk); usedLock.Add(lk); }
            members.Add(sl);
            if (wk is not null) { members.Add(wk); usedWake.Add(wk); }
            var away = new Row
            {
                Event = "Away Session", Time = lk?.Time ?? sl.Time, Last = wk?.Time ?? sl.Time, Process = sl.Process, ProcessPath = sl.ProcessPath,
                Count = members.Sum(m => m.Count), NoMerge = true,
            };
            foreach (var m in members) away.Messages.AddRange(m.Messages);
            away.Extra["lid_closed_at"] = sl.Time.ToUniversalTime().ToString("O");
            if (sl.Extra.GetValueOrDefault("sleep_reason") is { } sr) away.Extra["sleep_reason"] = sr;
            if (wk is not null)
            {
                away.Extra["woke_at"] = wk.Time.ToUniversalTime().ToString("O");
                away.Extra["away_duration"] = Human(wk.Time - sl.Time);
                if (wk.Extra.GetValueOrDefault("wake_cause") is { } wc) away.Extra["wake_cause"] = wc;
                if (wk.Extra.GetValueOrDefault("wake_cause_raw") is { } wr) away.Extra["wake_cause_raw"] = wr;
            }
            away.Extra["screen_locked"] = lk is null ? "No" : "Yes";
            merged.Add(away);
            foreach (var m in members) removed.Add(m);
            absorbed += members.Count - 1;
        }
        merged.RemoveAll(removed.Contains);
        return absorbed;
    }

    // P5: crashes of one application within 5 min of the previous one are a crash loop (group by application + gap, not by report path).
    private static int MergeCrashLoops(List<Row> merged, ref int rawDropped)
    {
        var absorbed = 0;
        foreach (var g in merged.Where(x => x.Event == "Application Crash").GroupBy(x => x.Extra.GetValueOrDefault("application") ?? "").ToList())
        {
            var chain = new List<Row>();
            foreach (var c in g.OrderBy(x => x.Time).Cast<Row?>().Append(null))
            {
                if (c is not null && (chain.Count == 0 || c.Time - chain[^1].Last <= CrashLoopGap)) { chain.Add(c); continue; }
                if (chain.Count > 1) absorbed += FoldCrashes(merged, chain, ref rawDropped);
                chain = c is null ? new List<Row>() : new List<Row> { c };
            }
        }
        return absorbed;
    }

    private static int FoldCrashes(List<Row> merged, List<Row> chain, ref int rawDropped)
    {
        var loop = new Row
        {
            Event = "Application Crash", Time = chain[0].Time, Last = chain[^1].Last, Process = chain[0].Process, ProcessPath = chain[0].ProcessPath,
            FilePath = chain[0].FilePath, Target = chain[0].Target, Count = chain.Sum(m => m.Count), NoMerge = true,
        };
        foreach (var m in chain) loop.Messages.AddRange(m.Messages);
        foreach (var (k, v) in chain[0].Extra) loop.Extra[k] = v;
        var paths = chain.Select(m => m.FilePath).Where(x => !string.IsNullOrEmpty(x)).Distinct().ToList();
        loop.Extra["crash_count"] = loop.Count.ToString(CultureInfo.InvariantCulture);
        loop.Extra["first_crash"] = loop.Time.ToUniversalTime().ToString("O");
        loop.Extra["last_crash"] = loop.Last.ToUniversalTime().ToString("O");
        loop.Extra["report_paths"] = string.Join("\n", paths.Take(MaxRaw));
        if (paths.Count > MaxRaw) loop.Extra["report_paths_omitted"] = (paths.Count - MaxRaw).ToString(CultureInfo.InvariantCulture);
        merged.Add(loop);
        var folded = chain.ToHashSet();
        merged.RemoveAll(folded.Contains);
        return chain.Count - 1;
    }

    // L2: identical texts collapse to "text xN" BEFORE the 20-distinct cap, so repeats never crowd out distinct evidence.
    private static void Pack(Row r, ref int rawDropped)
    {
        var groups = r.Messages.GroupBy(m => m, StringComparer.Ordinal).Select(g => (Text: g.Key, N: g.Count())).ToList();
        rawDropped += groups.Skip(MaxRaw).Sum(g => g.N);
        r.Packed = groups.Take(MaxRaw).ToList();
    }

    // Message text is omitted only when every raw message of the event is byte-identical; any variation (e.g. powerd Charge:76%) keeps it on every row.
    private static readonly HashSet<string> ConstantMessageEvents = new() { "Screen Locked", "Screen Unlocked", "User Logout", "System Sleep" };

    private static Dictionary<string, Dictionary<string, int>> OmitConstantMessages(List<Row> rows)
    {
        var result = new Dictionary<string, Dictionary<string, int>>();
        foreach (var g in rows.Where(x => ConstantMessageEvents.Contains(x.Event) && x.Messages.Count > 0).GroupBy(x => x.Event))
        {
            var texts = g.SelectMany(r => r.Messages).GroupBy(m => m, StringComparer.Ordinal).ToList();
            if (texts.Count != 1) continue;
            result[g.Key] = new Dictionary<string, int> { [texts[0].Key] = texts[0].Count() };
            foreach (var r in g) r.OmitMessage = true;
        }
        return result;
    }

    private static string Human(TimeSpan t) =>
        t.TotalMinutes < 1 ? $"{(int)t.TotalSeconds} s" : t.TotalHours < 1 ? $"{(int)t.TotalMinutes} min" : $"{(int)t.TotalHours} h {t.Minutes} min";

    // One row per group: first/last, count and every raw message (deduplicated and capped later, in Pack).
    private static List<Row> Collapse(List<Row> all, string ev, Func<Row, string> key, Action<Row, List<Row>> fill, ref int rawDropped)
    {
        var outRows = new List<Row>();
        foreach (var g in all.Where(x => x.Event == ev).GroupBy(key))
        {
            var ordered = g.OrderBy(x => x.Time).ToList();
            var first = ordered[0];
            var row = new Row { Event = ev, Time = first.Time, Last = ordered[^1].Time, Process = first.Process, ProcessPath = first.ProcessPath, Count = ordered.Count };
            row.Messages = ordered.SelectMany(x => x.Messages).ToList();
            foreach (var (k, v) in first.Extra) row.Extra[k] = v;
            fill(row, ordered);
            outRows.Add(row);
        }
        return outRows;
    }

    // Stamps the report front-end's table split (it splits on record_type when every row carries it).
    private static string RecordType(string ev) => ev switch
    {
        "Screen Unlocked" or "Touch ID Rejected" or "Console Login" => "Unlocks and Logins",
        "Password Rejected" or "Account Password Changed" or "Account Password Change Failed" => "Passwords",
        "Sudo Command" or "Sudo Authentication Failure" or "Sudo Denied" or "SSH Login" or "SSH Login Failed" or "SSH Invalid User" or "Screen Sharing Authentication" => "Sudo and Remote Logins",
        "Downloaded File Opened (Gatekeeper/XProtect check)" or "Gatekeeper Blocked File" or "XProtect Remediator Detection" or "Configuration Profile Change (manual)" => "Downloads and Malware Checks",
        "Away Session" or "System Sleep" or "System Wake" or "Screen Locked" or "User Logout" => "Away Sessions and Sleep",
        "Bluetooth Device Activity" => "Bluetooth",
        "AirDrop Transfer" => "AirDrop",
        "Application Crash" or "System Extension State" => "Crashes and Extensions",
        "USB Mass Storage Attached" or "Network Share Connection" or "Browser Safe Storage Access" or "Firewall Blocked Connection" => "Devices, Shares and Keychain",
        _ => "Non-System Binary Entries",
    };

    private const string NonSystemEvent = "Log Entry From Non-System Binary";
    // The event name already states the outcome, so the column would be constant (§4C).
    private static readonly HashSet<string> OutcomeImpliedByEvent = new() { "Screen Unlocked", "Password Rejected", "Touch ID Rejected" };

    private static Fact ToFact(string moduleId, Row r, string sub)
    {
        // Event Time is the FIRST record's; Last only drives the merge chain.
        var f = new Dictionary<string, string?> { ["event"] = r.Event, ["event_time"] = r.Time.ToUniversalTime().ToString("O") };
        void Put(string k, string? v) { if (!string.IsNullOrEmpty(v)) f[k] = v; }
        Put("summary", Summarise(r));
        Put("user_account", r.Account); if (!string.IsNullOrEmpty(r.Account)) Put("account_source", r.AccountSource);
        if (!OutcomeImpliedByEvent.Contains(r.Event)) Put("outcome", r.Outcome);
        Put("command", r.Command); Put("run_as", r.RunAs);
        Put("working_directory", r.Cwd); Put("remote_address", r.Remote); Put("auth_method", r.Method);
        Put("file_path", r.FilePath); Put("risk_indicator", r.Risk); Put("logging_process", r.Process);
        if (r.Event == NonSystemEvent) Put("process_path", r.ProcessPath); // elsewhere the trust rule makes it constant per event
        foreach (var (k, v) in r.Extra) Put(k, v);
        if (r.Count > 1)
        {
            f["record_count"] = r.Count.ToString(CultureInfo.InvariantCulture);
            if (!f.ContainsKey("last_seen")) f["last_seen"] = r.Last.ToUniversalTime().ToString("O");
        }
        f["record_type"] = RecordType(r.Event);
        if (!r.OmitMessage) f["message"] = JoinMessages(r.Packed ?? r.Messages.Select(m => (m, 1)).ToList());
        return new Fact(moduleId, sub, FactClassification.SystemContextMetric, f);
    }

    // Identical copies (a 2 s merge of the same text) print once as "text ×N"; distinct texts keep their order.
    private static string JoinMessages(List<(string Text, int N)> packed) =>
        string.Join("\n---\n", packed.Select(m => m.N > 1 ? $"{m.Text} \u00d7{m.N}" : m.Text));

    // §4B: one plain sentence per row; a decoded restatement of the fields, never a score.
    private static string Par(string v) => v.Length == 0 ? "" : $" ({v})";

    private static string Summarise(Row r)
    {
        string X(string k) => r.Extra.GetValueOrDefault(k) ?? "";
        var who = string.IsNullOrEmpty(r.Account) ? "An unidentified account" : r.Account;
        var times = r.Count > 1 ? $" (x{r.Count})" : "";
        var cwd = string.IsNullOrEmpty(r.Cwd) ? "" : $" (in {r.Cwd})";
        var runAs = string.IsNullOrEmpty(r.RunAs) ? "" : $" as {r.RunAs}";
        var fileName = string.IsNullOrEmpty(r.FilePath) ? "a file" : r.FilePath[(r.FilePath.LastIndexOf('/') + 1)..];
        var outcome = (r.Outcome ?? "").ToLowerInvariant();
        return r.Event switch
        {
            "Sudo Command" => $"{who} ran sudo {r.Command}{runAs}{cwd}.",
            "Sudo Authentication Failure" or "Sudo Denied" => $"{who} tried sudo {r.Command}{runAs} and was refused{(string.IsNullOrEmpty(X("failure_reason")) ? "" : ": " + X("failure_reason"))}{cwd}.",
            "SSH Login" => $"{who} logged in over SSH from {r.Remote} using {r.Method}.",
            "SSH Login Failed" => $"Failed SSH login for {who} from {r.Remote} using {r.Method}{times}.",
            "SSH Invalid User" => $"SSH login attempt for unknown user {who} from {r.Remote}{times}.",
            "Screen Sharing Authentication" => $"Screen Sharing authentication {outcome} for {who}{(string.IsNullOrEmpty(r.Remote) ? "" : $" from {r.Remote}")}.",
            "Console Login" => string.IsNullOrEmpty(r.Account) ? "Login at the console." : $"{r.Account} logged in at the console.",
            "Touch ID Rejected" => "Fingerprint not recognised at the lock screen.",
            "Screen Unlocked" => X("unlock_method") == "Touch ID" ? "Unlocked with Touch ID." : "Unlocked with a password or other method.",
            "Screen Locked" => "Screen locked.",
            "User Logout" => "User logged out.",
            "Password Rejected" => (string.IsNullOrEmpty(r.Account) ? "Wrong password entered" : $"Wrong password for {r.Account}") + times +
                (X("followed_by_unlock_s") is { Length: > 0 } n ? $"; the screen was unlocked {n} s later." : "."),
            "Account Password Changed" => $"Password changed for {who}.",
            "Account Password Change Failed" => $"Attempt to change the password for {who} failed.",
            "Gatekeeper Blocked File" => $"Gatekeeper blocked {fileName}.",
            "Downloaded File Opened (Gatekeeper/XProtect check)" => $"Opened downloaded file {fileName} (security check ran){times}.",
            "XProtect Remediator Detection" => $"XProtect {r.Process} reported {(string.IsNullOrEmpty(r.Risk) ? "a detection" : r.Risk)}.",
            "Configuration Profile Change (manual)" => "A configuration profile was installed or changed manually.",
            "System Sleep" => $"Mac went to sleep{Par(X("sleep_reason"))}.",
            "System Wake" => $"Mac woke{Par(X("wake_cause"))}.",
            "Away Session" => (string.IsNullOrEmpty(X("woke_at"))
                    ? $"Mac went to sleep{Par(X("sleep_reason"))}; no wake was recorded before the next sleep"
                    : $"Mac was away for {X("away_duration")}{Par(string.Join(", ", new[] { X("sleep_reason"), X("wake_cause") is { Length: > 0 } wc0 ? "woke: " + wc0 : "" }.Where(x => x.Length > 0)))}") +
                (X("screen_locked") == "Yes" ? ", screen locked first." : "."),
            "AirDrop Transfer" => string.IsNullOrEmpty(X("direction")) ? $"Prepared {fileName} for AirDrop." :
                $"{X("direction")} an AirDrop{(string.IsNullOrEmpty(X("approx_size")) ? "" : $" of {X("approx_size")}")}{(outcome == "failure" ? ", which failed" : "")}{(string.IsNullOrEmpty(X("source_app")) ? "" : $" via {X("source_app")}")}.",
            "Bluetooth Device Activity" => $"{(string.IsNullOrEmpty(X("device_name")) ? X("device_id") : X("device_name"))} connected {X("connect_count")} time(s) and disconnected {X("disconnect_count")} time(s) over {X("days_active")} day(s).",
            "Application Crash" => X("crash_count") is { Length: > 0 } cc ? $"{X("application")} crashed {cc} times within {Human(r.Last - r.Time)}." : $"{X("application")} crashed.",
            "System Extension State" => $"System extension {X("extension")} (version {X("version")}) is {X("state")}.",
            "Network Share Connection" => $"Connected to network share {r.Remote}.",
            "USB Mass Storage Attached" => $"USB storage device with serial {X("serial")} attached.",
            "Browser Safe Storage Access" => r.Outcome == "Denied" ? "Access to a browser Safe Storage key was denied." : "A keychain prompt was shown for a browser Safe Storage key.",
            "Firewall Blocked Connection" => "The firewall blocked a connection.",
            NonSystemEvent => $"Log entry from non-system binary {r.ProcessPath} (matched as: {X("impersonated_event")}).",
            _ => r.Event,
        };
    }

    private static Row MakeRow(JsonElement r, DateTimeOffset time, string path, string msgRaw, IReadOnlyDictionary<int, string> byUid)
    {
        var proc = path.Length == 0 ? "" : path[(path.LastIndexOf('/') + 1)..];
        // M1: userID names the WRITING process; only a human-range uid (>= 500) is ever offered as the account.
        string? uidName = r.TryGetProperty("userID", out var u) && u.ValueKind == JsonValueKind.Number && u.TryGetInt32(out var uid) && uid >= 500
            ? byUid.TryGetValue(uid, out var n) ? n : $"uid {uid}" : null;
        return new Row
        {
            Time = time, Last = time, Process = proc, ProcessPath = path,
            Messages = { EncryptionScan.Sanitize(msgRaw, keepLineBreaks: true) },
            Account = uidName, AccountSource = uidName is null ? null : "Owner of the logging process", Outcome = "Success",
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
        void Acct(string v) { row.Account = v; row.AccountSource = "Named in the log message"; }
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
                    if ((s = SshAccepted.Match(msg)).Success)
                    {
                        row.Event = "SSH Login"; row.Method = s.Groups["m"].Value;
                        if (row.Method == "publickey" && SshKey.Match(msg) is { Success: true } kf) row.Extra["fingerprint_sha256"] = kf.Groups["fp"].Value;
                    }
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
                        if (j.TryGetProperty("totalBytesBucket", out var bb)) row.Extra["approx_size"] = ApproxSize(bb.ToString());
                        if (j.TryGetProperty("success", out var sc) && sc.ValueKind is JsonValueKind.True or JsonValueKind.False) row.Outcome = sc.GetBoolean() ? "Success" : "Failure";
                        if (j.TryGetProperty("bundleID", out var bi) && bi.ValueKind == JsonValueKind.String) row.Extra["source_app"] = bi.GetString() ?? "";
                    }
                    return row;
                case "bluetoothd":
                    var connected = msg.StartsWith("Device ready", StringComparison.Ordinal) || msg.StartsWith("Device connected", StringComparison.Ordinal); // either wording counts as a connect; macOS 27 logs "ready"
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
                        row.Extra["sleep_reason"] = SleepQuoted.Match(msg) is { Success: true } q ? q.Groups["v"].Value : msg[(due + 7)..].Trim();
                        row.Target = row.Extra["sleep_reason"];
                    }
                    else if (msg.StartsWith("Wake from", StringComparison.Ordinal))
                    {
                        row.Event = "System Wake";
                        var rawCause = (due >= 0 ? msg[(due + 7)..] : msg["Wake from".Length..]).Trim();
                        row.Extra["wake_cause"] = DecodeWake(rawCause);
                        if (row.Extra["wake_cause"] != rawCause) row.Extra["wake_cause_raw"] = rawCause;
                        row.Target = rawCause;
                    }
                    else return null;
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
                    if (GkRisk.Match(msg) is { Success: true } rm) { row.Extra["risk_raw"] = rm.Groups["v"].Value; row.Risk = DecodeRisk(rm.Groups["v"].Value); }
                    if (GkType.Match(msg) is { Success: true } ct) row.Extra["content_type"] = ct.Groups["v"].Value;
                    if (GkOp.Match(msg) is { Success: true } op) row.Extra["opened_via"] = op.Groups["v"].Value == "lsopen" ? "Launch Services (double-click or open command)" : op.Groups["v"].Value;
                    if (GkName.Match(msg) is { Success: true } gn && row.FilePath is not null && NormName(gn.Groups["v"].Value) != NormName(row.FilePath[(row.FilePath.LastIndexOf('/') + 1)..]))
                        row.Extra["name_changed_since_download"] = $"Yes, downloaded as {gn.Groups["v"].Value}";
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

    // log escapes non-ASCII as \Uxxxx and the URL carries a real (often narrow-no-break) space: compare on decoded, space-folded text.
    private static string NormName(string n)
    {
        try { n = GkEscape.Replace(n, m => ((char)Convert.ToInt32(m.Groups["h"].Value, 16)).ToString()); }
        catch (RegexMatchTimeoutException) { }
        return string.Concat(n.Select(c => char.IsWhiteSpace(c) ? ' ' : c));
    }

    private static string DecodeRisk(string raw) => raw switch
    {
        "LSRiskCategorySafe" => "Low-risk content type",
        "LSRiskCategoryUnknown" => "Unknown risk (no low-risk type match)",
        _ => raw.StartsWith("LSRiskCategory", StringComparison.Ordinal) ? "Risk category: " + raw["LSRiskCategory".Length..] : raw,
    };

    // Observed powerd wake strings; anything else stays verbatim so no cause is invented.
    private static string DecodeWake(string raw) =>
        raw.Contains("HID Activity", StringComparison.Ordinal) ? "Keyboard or trackpad activity" :
        raw.Contains("USB-C_plug", StringComparison.Ordinal) ? "USB-C cable plugged in" :
        raw.Contains("lid", StringComparison.Ordinal) && raw.Contains("UserActivity", StringComparison.Ordinal) ? "Lid opened (user activity)" : raw;

    private static string ApproxSize(string bucket) =>
        bucket.Length >= 2 && bucket[..^1].All(char.IsDigit) && bucket[^1] is 'K' or 'M' or 'G' or 'T' ? $"about {bucket[..^1]} {bucket[^1]}B" : bucket;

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
