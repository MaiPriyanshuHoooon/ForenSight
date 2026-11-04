using System.Diagnostics;
using System.Globalization;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using Xunit.Abstractions;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// P3 benchmark: 1,000,000 synthetic Windows-shaped facts (real-run sub-artifact mix, file-system rows heavy, hubs everywhere) with seeded planted
/// chains for every Windows playbook. Runs the engine as AnalysisPostPass does (Observe each fact, then Finish). Never real host data.
/// FORENSIGHT_BENCH_FACTS=&lt;n&gt; shrinks the fact count for quick bisects (the 5 s / 200 MB targets are defined for 1,000,000).
/// </summary>
[Trait("Category", "Benchmark")]
[Collection(nameof(CorrelationBenchmarkTests))]   // alone: allocation and CPU are read process-wide
public sealed class CorrelationBenchmarkTests
{
    private static readonly int Total = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_FACTS"), out var n) && n >= 1000 ? n : 1_000_000;   // env override for quick bisects only
    private const int Seed = 20261021;
    private const double MaxSeconds = 5.0;
    private const long MaxAllocBytes = 200L * 1024 * 1024;

    private readonly ITestOutputHelper _out;
    public CorrelationBenchmarkTests(ITestOutputHelper output) => _out = output;

    private sealed record Chain(int Id, string Rule, string Label, List<Fact> Required, List<Fact> Optional, Func<Fact, bool>? Check = null);

    private sealed class Run1
    {
        public int FactCount;
        public double Seconds, ObserveSeconds, FinishSeconds, CpuSeconds;
        public long ObserveAlloc;
        public long AllocBytes;
        public CorrelationEngine.Result Result = null!;
        public List<Chain> Chains = new();
        public int[] ChainOf = Array.Empty<int>();   // fact index -> planted chain id, -1 = background
        public Dictionary<Chain, (List<int> Required, List<int> Optional)> Index = new();
    }

    private static readonly Lazy<Run1> Shared = new(Execute, LazyThreadSafetyMode.ExecutionAndPublication);

    // ---- the two tests ---------------------------------------------------------------------------------

    [Fact]
    public void Every_planted_chain_is_found_and_none_links_to_another_chain_or_to_background()
    {
        var r = Shared.Value;
        Report(r);
        var byId = r.Result.Findings.Where(f => f.Fields.ContainsKey("finding_id")).ToDictionary(f => f.Fields["finding_id"]!, f => f);
        var cited = new Dictionary<string, SortedSet<int>>(StringComparer.Ordinal);
        foreach (var (idx, ids) in r.Result.Refs)
            foreach (var id in ids.Split(','))
            {
                if (!cited.TryGetValue(id, out var set)) cited[id] = set = new();
                set.Add(idx);
            }

        var problems = new List<string>();
        foreach (var c in r.Chains)
        {
            var (req, opt) = r.Index[c];
            var hit = cited.Where(kv => byId.TryGetValue(kv.Key, out var f) && f.Fields["rule_id"] == c.Rule && req.All(kv.Value.Contains) && (c.Check?.Invoke(f) ?? true)).ToList();
            if (hit.Count == 0) problems.Add($"NOT FOUND: chain {c.Id} {c.Rule} ({c.Label}); required fact indices [{string.Join(",", req)}]");
        }

        foreach (var (id, set) in cited)
        {
            var owners = set.Select(i => r.ChainOf[i]).Distinct().OrderBy(x => x).ToList();
            var planted = owners.Where(o => o >= 0).ToList();
            if (planted.Count == 0) continue;
            var rule = byId.TryGetValue(id, out var f) ? f.Fields["rule_id"] : "?";
            if (rule == "COR-POSTURE-01" || id.StartsWith("TRIAGE-VERDICT-01#", StringComparison.Ordinal)) continue;   // machine-level rollup (§4c): cites signals across chains by design
            if (planted.Count > 1) problems.Add($"BRIDGE: finding {id} ({rule}) cites planted chains {string.Join(",", planted)}");
            if (owners.Contains(-1)) problems.Add($"BACKGROUND LINK: finding {id} ({rule}) cites planted chain {planted[0]} plus background fact(s) [{string.Join(",", set.Where(i => r.ChainOf[i] < 0).Take(5))}]");
        }
        Assert.True(problems.Count == 0, "planted-chain problems:\n" + string.Join("\n", problems));
    }

    [Fact]
    public void Correlation_of_one_million_facts_stays_under_five_seconds_and_two_hundred_megabytes()
    {
        var r = Shared.Value;
        Report(r);
        Assert.True(r.Seconds < MaxSeconds, $"correlation took {r.Seconds:F2} s for {r.FactCount:N0} facts (target < {MaxSeconds} s; observe {r.ObserveSeconds:F2} s, finish {r.FinishSeconds:F2} s)");
        Assert.True(r.AllocBytes < MaxAllocBytes, $"correlation allocated {r.AllocBytes / 1048576.0:F0} MB (target < {MaxAllocBytes / 1048576} MB)");
    }

    private bool _reported;
    private void Report(Run1 r)
    {
        if (_reported) return;
        _reported = true;
        _out.WriteLine($"facts={r.FactCount:N0} engine wall={r.Seconds:F2}s (observe {r.ObserveSeconds:F2}s + finish {r.FinishSeconds:F2}s) alloc={r.AllocBytes / 1048576.0:F0} MB " +
            $"per-fact={r.Seconds * 1e6 / r.FactCount:F2} us cpu={r.CpuSeconds:F2}s observe-alloc={r.ObserveAlloc / 1048576.0:F0} MB findings={r.Result.Findings.Count} planted chains={r.Chains.Count}");
        foreach (var g in r.Result.Findings.GroupBy(f => f.Fields.GetValueOrDefault("rule_id")).OrderBy(g => g.Key)) _out.WriteLine($"  {g.Key}: {g.Count()}");
    }

    // ---- the run -----------------------------------------------------------------------------------------

    private static Run1 Execute()
    {
        var run = new Run1 { FactCount = Total };
        var list = Build(run);
        GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
        var a0 = GC.GetTotalAllocatedBytes(true);
        var cpu0 = Process.GetCurrentProcess().TotalProcessorTime;
        var sw = Stopwatch.StartNew();
        var engine = new CorrelationEngine(null, null, null);   // AnalysisPostPass loads sidecar dictionaries first; none exist here
        for (var i = 0; i < list.Count; i++) engine.Observe(list[i], i);
        run.ObserveSeconds = sw.Elapsed.TotalSeconds;
        run.ObserveAlloc = GC.GetTotalAllocatedBytes(true) - a0;
        var res = engine.Finish(list);
        sw.Stop();
        run.AllocBytes = GC.GetTotalAllocatedBytes(true) - a0;
        run.CpuSeconds = (Process.GetCurrentProcess().TotalProcessorTime - cpu0).TotalSeconds;
        run.Seconds = sw.Elapsed.TotalSeconds;
        run.FinishSeconds = run.Seconds - run.ObserveSeconds;
        run.Result = res;
        return run;
    }

    private static IReadOnlyList<Fact> Build(Run1 run)
    {
        var rnd = new Random(Seed);
        var chains = new List<Chain>();
        BuildChains(chains);
        var context = new List<Fact> { UserAccount(Dom + "-1001", "raj"), UserAccount(Dom + "-301", "mira1"), TimeZone("UTC+05:30") };   // SAM account directory and time zone, as on a real host
        var planted = chains.SelectMany(c => c.Required.Concat(c.Optional)).Count() + context.Count;

        // seeded distinct random slots for every planted fact
        var slots = new HashSet<int>();
        while (slots.Count < planted) slots.Add(rnd.Next(Total));
        var slotList = slots.ToList();
        for (var i = slotList.Count - 1; i > 0; i--) { var j = rnd.Next(i + 1); (slotList[i], slotList[j]) = (slotList[j], slotList[i]); }

        var facts = new Fact?[Total];
        var chainOf = new int[Total];
        Array.Fill(chainOf, -1);
        run.Chains = chains; run.ChainOf = chainOf;
        var next = 0;
        foreach (var c in chains)
        {
            var req = new List<int>(); var opt = new List<int>();
            foreach (var f in c.Required) { var s = slotList[next++]; facts[s] = f; chainOf[s] = c.Id; req.Add(s); }
            foreach (var f in c.Optional) { var s = slotList[next++]; facts[s] = f; chainOf[s] = c.Id; opt.Add(s); }
            run.Index[c] = (req, opt);
        }
        foreach (var f in context) facts[slotList[next++]] = f;
        var bg = new Background(rnd);
        for (var i = 0; i < Total; i++) facts[i] ??= bg.Next(i);
        return facts!;
    }

    // ---- planted chains ------------------------------------------------------------------------------------

    private static string Z(int day, int min) => new DateTime(2026, 8, 1, 9, 0, 0, DateTimeKind.Utc).AddDays(day).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    private static string Sha(int n) => n.ToString("x8").PadLeft(40, 'a');

    private static void BuildChains(List<Chain> all)
    {
        var id = 0;
        // instance 0 belongs to the hub account (raj), instance 1 to its own account; every name, path, pid and serial is unique per chain
        for (var inst = 0; inst < 2; inst++)
        {
            var user = inst == 0 ? "raj" : "mira" + inst;
            var sid = inst == 0 ? Dom + "-1001" : Dom + "-30" + inst;
            var n = 0;
            void Add(string rule, string label, List<Fact> req, List<Fact>? opt = null, Func<Fact, bool>? check = null) { all.Add(new Chain(id++, rule, label, req, opt ?? new(), check)); n++; }
            int Day() => 3 + (id * 5) % 70;
            string U(string rest) => $@"C:\Users\{user}\{rest}";
            string Tag() => $"c{id}";

            { // account abuse
                var d = Day(); var t = new DateTime(2026, 8, 1, 9, 0, 0, DateTimeKind.Utc).AddDays(d);
                var name = "svcacct" + Tag();
                Add("COR-ACCTABUSE-01", "account abuse", AcctChain(name, 5000 + id, t));
            }
            { // dropper
                var d = Day(); var g = Tag(); var orig = U($@"Downloads\setup_{g}.exe"); var copy = U($@"AppData\Roaming\svc{g}\updater_{g}.exe"); var sha = Sha(id);
                Add("COR-DROPPER-01", "dropper", new()
                {
                    Mod("crossplatform.browser", "Downloads", ("target_path", orig), ("start_utc", Z(d, 0)), ("source_url", "https://example.test/f")),
                    Bam(sid, Z(d, 5), orig),
                    Art("Amcache", ("path", orig.ToLowerInvariant()), ("sha1", sha), ("key_last_write_utc", Z(d, 6)), ("signature_status", "Unsigned")),
                    Art("Amcache", ("path", copy.ToLowerInvariant()), ("sha1", sha), ("key_last_write_utc", Z(d, 7)), ("signature_status", "Unsigned")),
                    Art("Run Keys", ("name", "Updater"), ("hive", "HKCU"), ("executable", copy), ("command", copy)),
                }, new() { Mod("windows.artifacts.lab", "File Activity Timeline", ("file_name", $"updater_{g}.exe"), ("path", $@"Users\{user}\AppData\Roaming\svc{g}\updater_{g}.exe"), ("file_size_bytes", "40960"), ("si_created_utc", Z(d, 7)), ("record_number", (900000 + id).ToString()), ("mft_sequence_number", "1")) });
            }
            { // remote-control tool
                var d = Day(); var g = Tag(); var exe = U($@"Downloads\{g}\AnyDesk.exe");
                Add("COR-RAT-01", "remote-control tool", new()
                {
                    Bam(sid, Z(d, 0), exe), Art("UserAssist", ("user", user), ("last_executed_utc", Z(d, 1)), ("name_rot13_decoded", exe)),
                    Evt("Service Installs", "7045", Z(d, 2), ("data_ImagePath", exe), ("data_ServiceName", "AnyDesk" + g)),
                });
            }
            { // script download and run
                var d = Day(); var g = Tag(); var dest = U($@"AppData\Local\Temp\a_{g}.ps1");
                Add("COR-DLRUN-01", "script download", new()
                {
                    Evt("Process Execution", "4104", Z(d, 0), ("script_text", "Invoke-WebRequest http://example.test/a.ps1 -OutFile " + dest)),
                    Bam(sid, Z(d, 3), dest),
                });
            }
            { // service from a user folder
                var d = Day(); var g = Tag(); var exe = $@"C:\Users\Public\{g}\svc.exe";
                Add("COR-SVCUSER-01", "service from a user folder", new()
                {
                    Evt("Service Installs", "7045", Z(d, 0), ("data_ImagePath", exe), ("data_ServiceName", "Helper" + g)), Bam(sid, Z(d, 2), exe),
                });
            }
            { // scheduled task program
                var d = Day(); var g = Tag(); var exe = U($@"AppData\Roaming\x{g}\upd.exe");
                Add("COR-TASKUSER-01", "task runs a user-folder program", new()
                {
                    Art("Scheduled Tasks", ("task_name", "Upd" + g), ("executable", exe), ("exec_command", exe), ("signature_status", "Unsigned"), ("registration_date", Z(d, 0))),
                    Bam(sid, Z(d, 4), exe),
                });
            }
            { // covering tracks (a different cleaner per instance, so the name link cannot cross instances)
                var d = Day(); var g = Tag(); var tool = inst == 0 ? "BleachBit" : "CCleaner"; var exe = U($@"Downloads\{g}\{tool}.exe");
                Add("COR-COVER-01", "covering tracks", new()
                {
                    Evt("Log Tampering", "1102", Z(d, 0), ("data_SubjectUserSid", sid), ("data_Channel", "Security")),
                    Bam(sid, Z(d, 30), exe),
                    Mod("crossplatform.filecategory", "Encryption & Anti-Forensics", ("record_type", "anti-forensic tool config"), ("tool", tool), ("config_last_written_utc", Z(d, 0)), ("free_space_overwrite_enabled", "True")),
                });
            }
            { // hidden encrypted data
                var d = Day(); var g = Tag(); var tool = inst == 0 ? "VeraCrypt" : "Cryptomator"; var vault = $@"D:\vault_{g}.hc"; var serial = (0x1A2B0000 + id).ToString("X8");
                Add("COR-ENCHIDE-01", "hidden encrypted data", new()
                {
                    Bam(sid, Z(d, 0), $@"C:\Program Files\{tool}\{tool}.exe"),
                    Mod("crossplatform.filecategory", "Encryption & Anti-Forensics", ("record_type", "container history"), ("tool", tool), ("volume_path", vault), ("config_last_written_utc", Z(d, 1))),
                    Finding("analyzers.encryption", "Encrypted Container (corroborated by the container tool's own history)", Severity.Medium, ("path", vault)),
                    Art("LNK Files", ("target_path", vault), ("accessed_utc", Z(d, 2)), ("drive_type", "Removable"), ("volume_serial_number", serial), ("source_file", $@"C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Recent\v{g}.lnk")),
                    Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", serial.Insert(4, "-")), ("connect_times", Z(d, -5)), ("device_name", "Stick" + g)),
                });
            }
            { // downloaded then deleted
                var d = Day(); var g = Tag(); var dest = U($@"Downloads\tool_{g}.exe");
                Add("COR-DLDEL-01", "downloaded then deleted", new()
                {
                    Mod("crossplatform.browser", "Downloads", ("target_path", dest), ("start_utc", Z(d, 0)), ("source_url", "https://example.test/f")),
                    Bam(sid, Z(d, 5), dest),
                    Mod("crossplatform.deletedfiles", "Recycle Bin", ("original_path", dest), ("deleted_name", "$R1.exe"), ("deletion_time_utc", Z(d, 20)), ("user_sid", sid)),
                }, new() { Mod("windows.artifacts.lab", "NTFS $UsnJrnl", ("file_name", $"tool_{g}.exe"), ("path", $@"Users\{user}\Downloads\tool_{g}.exe"), ("mft_entry_number", (800000 + id).ToString()), ("mft_sequence_number", "1"), ("change_types", "FileDelete,Close"), ("first_change_utc", Z(d, 21)), ("last_change_utc", Z(d, 21)), ("record_count", "1")) });
            }
            { // repeated failed sign-ins then success
                var d = Day(); var g = Tag(); var who = "target" + g; var ip = $"203.0.113.{10 + id}";
                var fails = new List<Fact>();
                for (var i = 0; i < 5; i++) fails.Add(Evt("Logon Events", "4625", Z(d, i), ("data_TargetUserName", who), ("data_IpAddress", ip)));
                Add("COR-PWGUESS-01", "failed sign-ins then success", new() { Evt("Logon Events", "4624", Z(d, 6), ("data_TargetUserName", who), ("data_IpAddress", ip), ("data_LogonType", "3")) }, fails,   // the burst step cites one representative row and counts the rest
                    f => Steps(f).Any(s => s.GetProperty("record_count").GetInt32() == 5));
            }
            { // remote session ran a new program
                var d = Day(); var g = Tag(); var exe = U($@"Downloads\run_{g}.exe");
                Add("COR-REMOTERUN-01", "remote session ran a program", new()
                {
                    Mod("windows.eventlogs.lab", "RDP Sessions", ("user_account", user), ("data_Address", $"198.51.100.{20 + id}"), ("first_event_utc", Z(d, 0)), ("last_event_utc", Z(d, 60))),
                    Bam(sid, Z(d, 20), exe),
                });
            }
            { // anonymous browsing
                var d = Day(); var g = Tag(); var tor = U($@"Desktop\Tor Browser {g}\Tor Browser\Browser\TorBrowser\Tor\tor.exe");
                Add("COR-ANON-01", "anonymous browsing", new()
                {
                    Art("UserAssist", ("user", user), ("last_executed_utc", Z(d, 30)), ("name_rot13_decoded", tor)),
                    Mod("crossplatform.browser", "Downloads", ("target_path", U($@"Downloads\torbrowser-install-win64-13.{id}.exe")), ("start_utc", Z(d, 0)), ("source_url", "https://example.test/t")),
                });
            }
            { // flagged file opened
                var d = Day(); var g = Tag(); var doc = U($@"Documents\plans_{g}.docx");
                Add("COR-FLAGOPEN-01", "flagged file opened", new()
                {
                    Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", doc), ("matchedValue", "alpha")),
                    Art("LNK Files", ("target_path", doc), ("accessed_utc", Z(d, 5)), ("drive_type", "Fixed"), ("volume_serial_number", (0x6A000000 + id).ToString("X8")), ("source_file", $@"C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Recent\x{g}.lnk")),
                });
            }
            { // flagged file arrived
                var d = Day(); var g = Tag(); var bad = U($@"Downloads\payload_{g}.bin");
                Add("COR-FLAGIN-01", "flagged file arrived", new()
                {
                    Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", bad), ("matchedValue", "alpha")),
                    Mod("crossplatform.browser", "Downloads", ("target_path", bad), ("start_utc", Z(d, 0)), ("source_url", "https://example.test/f")),
                });
            }
            { // live connection to a flagged address
                var d = Day(); var g = Tag(); var img = U($@"Downloads\upd_{g}.exe"); var pid = (40000 + id).ToString();
                Add("COR-C2ORIGIN-01", "live C2 with origin", new()
                {
                    Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.CriticalIoc, ("remote_address", $"203.0.113.{100 + id}:443"), ("pid", pid), ("established", "true"), ("state", "ESTABLISHED"), ("owner_command", img)),
                    Mod("crossplatform.liveioc", "Process Snapshot", ("pid", pid), ("image", img), ("cmdline", "")),
                    Mod("crossplatform.browser", "Downloads", ("target_path", img), ("start_utc", Z(d, 0)), ("source_url", "https://example.test/f")),
                });
            }
            { // same file on removable media and in a user folder (the user-folder side is a lazily read file-system row)
                var d = Day(); var g = Tag(); var serial = (0x3C000000 + id).ToString("X8"); var file = $"plans_{g}.docx";
                Add("COR-USBOUT-01", "removable copy", new()
                {
                    Art("LNK Files", ("target_path", $@"E:\{file}"), ("accessed_utc", Z(d, 5)), ("drive_type", "Removable"), ("volume_serial_number", serial), ("file_size_bytes", "20480"), ("source_file", $@"C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Recent\y{g}.lnk")),
                    Mod("windows.artifacts.lab", "File Activity Timeline", ("file_name", file), ("path", $@"Users\{user}\Documents\{file}"), ("file_size_bytes", "20480"), ("si_created_utc", Z(d, -60)), ("record_number", (700000 + id).ToString())),
                });
            }
            { // program run from a removable volume
                var d = Day(); var g = Tag(); var serial = (0x5D000000 + id).ToString("X8");
                Add("COR-USBRUN-01", "run from removable", new()
                {
                    Art("Prefetch", ("executable", $"APP{g}.EXE"), ("executable_path", $@"E:\tools\app{g}.exe"), ("volume_serial", serial), ("last_run_times_utc", Z(d, 10))),
                    Art("LNK Files", ("target_path", $@"E:\notes_{g}.txt"), ("accessed_utc", Z(d, 5)), ("drive_type", "Removable"), ("volume_serial_number", serial), ("source_file", $@"C:\Users\{user}\AppData\Roaming\Microsoft\Windows\Recent\z{g}.lnk")),
                });
            }
            { // hub trap: two generic chains whose process rows share the explorer.exe parent
                var d = Day(); var g = Tag(); var f = U($@"Downloads\hubtrap_{g}.exe");
                Add("COR-CHAIN-01", "hub trap (explorer.exe parent)", new()
                {
                    Mod("crossplatform.browser", "Downloads", ("target_path", f), ("start_utc", Z(d, 0)), ("source_url", "https://example.test/h")),
                    Art("Run Keys", ("name", "Hub" + g), ("hive", "HKCU"), ("executable", f), ("command", f)),
                    Evt("Process Execution", "4688", Z(d, 3), ("data_NewProcessName", f), ("data_ParentProcessName", @"C:\Windows\explorer.exe"), ("data_SubjectUserSid", sid), ("data_CommandLine", f)),
                });
            }
        }
    }

    // ---- background: the sub-artifact mix of a real Windows lab run ---------------------------------------------

    private sealed class Background
    {
        private readonly Random _r;
        private static readonly string[] Users = { "raj", "raj", "raj", "raj", "mira", "svc_backup", "admin", "guest01" };
        private static readonly string[] Sids = { Dom + "-1001", Dom + "-1001", Dom + "-1001", Dom + "-1001", Dom + "-1002", Dom + "-1003", Dom + "-500", Dom + "-1005" };
        private static readonly string[] Common = { "desktop.ini", "thumbs.db", "index.dat", "chrome.exe", "msedge.exe", "explorer.exe", "svchost.exe", "setup.exe", "update.exe", "cache_0", "data_1", "settings.json" };
        private static readonly string[] Exts = { "dll", "exe", "tmp", "log", "dat", "json", "docx", "pdf", "jpg", "png", "txt", "xml", "ini", "db" };
        private static readonly string[] SysDirs = { @"Windows\System32", @"Windows\SysWOW64", @"Windows\WinSxS\amd64_x", @"Program Files\Common Files", @"Program Files (x86)\Microsoft", @"ProgramData\Microsoft\Windows" };
        // cumulative weights, permille of one million
        private static readonly (int Upto, int Kind)[] Mix =
        {
            (380, 0), (680, 1), (730, 2), (755, 3), (758, 4), (763, 5), (783, 6), (813, 7), (838, 8), (848, 9), (856, 10), (881, 11), (889, 12),
            (894, 13), (924, 14), (926, 15), (929, 16), (930, 17), (932, 18), (934, 19), (936, 20), (937, 21), (947, 22), (950, 23), (953, 24), (1000, 25),
        };

        public Background(Random r) => _r = r;

        private int U() => _r.Next(Users.Length);
        private string Ext() => Exts[_r.Next(Exts.Length)];
        private string Time() => Z(_r.Next(-30, 80), _r.Next(24 * 60));
        private string Sys(int i) => $@"C:\{SysDirs[_r.Next(SysDirs.Length)]}\f{_r.Next(60000)}.{Ext()}";
        private string UserFile(int i, string area, int u) => $@"C:\Users\{Users[u]}\{area}\f{i}.{Ext()}";
        private string FsName(int i) => _r.Next(10) == 0 ? Common[_r.Next(Common.Length)] : $"n{i}.{Ext()}";
        private string FsPath(string name, int u) => _r.Next(3) == 0 ? $@"Windows\System32\{name}" : $@"Users\{Users[u]}\AppData\Local\App{_r.Next(400)}\{name}";
        private static Fact M(string m, string sub, params (string K, string V)[] f) => Mod(m, sub, f);

        public Fact Next(int i)
        {
            var p = _r.Next(1000);
            var kind = 25;
            foreach (var (upto, k) in Mix) if (p < upto) { kind = k; break; }
            var u = U();
            switch (kind)
            {
                case 0: { var n = FsName(i); return M("windows.artifacts.lab", "File Activity Timeline", ("file_name", n), ("path", FsPath(n, u)), ("file_size_bytes", _r.Next(1, 5_000_000).ToString()), ("si_created_utc", Time()), ("record_number", i.ToString()), ("mft_sequence_number", "1")); }
                case 1:
                {
                    var n = FsName(i); var types = _r.Next(10) == 0 ? "FileDelete,Close" : _r.Next(2) == 0 ? "FileCreate,Close" : "DataExtend,Close";
                    var f = new List<(string, string)> { ("file_name", n), ("mft_entry_number", (i % 400000).ToString()), ("mft_sequence_number", "1"), ("change_types", types), ("first_change_utc", Time()), ("last_change_utc", Time()), ("record_count", "1") };
                    if (_r.Next(3) == 0) f.Add(("path", FsPath(n, u)));
                    return M("windows.artifacts.lab", "NTFS $UsnJrnl", f.ToArray());
                }
                case 2: { var n = FsName(i); return M("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", ("file_name", n), ("path", FsPath(n, u)), ("record_number", (i % 400000).ToString()), ("mft_sequence_number", "2"), ("user_account", Users[u]), ("si_mft_changed_utc", Time())); }
                case 3: return Evt("Logon Events", "4624", Time(), ("data_TargetUserSid", Sids[u]), ("data_TargetUserName", Users[u]), ("data_LogonType", _r.Next(3) == 0 ? "3" : "2"), ("data_IpAddress", _r.Next(3) == 0 ? $"10.0.{_r.Next(4)}.{_r.Next(250)}" : "-"));
                case 4: return Evt("Logon Events", "4625", Time(), ("data_TargetUserName", "user" + _r.Next(5000)), ("data_IpAddress", $"10.1.{_r.Next(250)}.{_r.Next(250)}"));
                case 5: return Evt("Account Changes", "4738", Time(), ("data_TargetUserName", Users[u]), ("data_SubjectUserSid", Sids[u]));
                case 6: return Evt("Process Execution", "4688", Time(), ("data_NewProcessName", _r.Next(3) == 0 ? UserFile(i, "AppData\\Local\\Temp", u) : Sys(i)), ("data_ParentProcessName", @"C:\Windows\explorer.exe"), ("data_SubjectUserSid", Sids[u]), ("data_CommandLine", "run " + i));
                case 7: { var exe = Common[_r.Next(Common.Length)]; var bg = _r.Next(4) != 0; return M("windows.artifacts", "Prefetch", ("executable", exe.ToUpperInvariant()), ("executable_path", bg ? @"C:\Windows\System32\" + exe : $@"C:\Users\{Users[u]}\Downloads\p{i}\{exe}"), ("last_run_times_utc", Time() + "; " + Time()), ("run_count", _r.Next(1, 300).ToString()), ("volume_serial", "AAAA0001")); }
                case 8: { var path = _r.Next(3) == 0 ? UserFile(i, "AppData\\Local\\Programs", u) : Sys(i); return M("windows.artifacts", "Amcache", ("path", path.ToLowerInvariant()), ("sha1", i.ToString("x8").PadLeft(40, 'b')), ("key_last_write_utc", Time()), ("signature_status", _r.Next(5) == 0 ? "Unsigned" : "Trusted"), ("publisher", "Vendor" + _r.Next(80))); }
                case 9: return M("windows.artifacts", "Shimcache", ("path", _r.Next(3) == 0 ? UserFile(i, "Downloads", u) : Sys(i)), ("last_modified_utc", Time()));
                case 10: return M("windows.artifacts", "BAM/DAM", ("user_sid", Sids[u]), ("last_execution_utc", Time()), ("image_path", _r.Next(8) == 0 ? @"C:\Windows\explorer.exe" : _r.Next(4) == 0 ? UserFile(i, "Downloads", u) : Sys(i)));
                case 11: return M("windows.artifacts", "LNK Files", ("target_path", UserFile(i, "Documents", u)), ("accessed_utc", Time()), ("modified_utc", Time()), ("drive_type", "Fixed"), ("volume_serial_number", "6A7DF28B"), ("file_size_bytes", _r.Next(1, 900000).ToString()), ("source_file", $@"C:\Users\{Users[u]}\AppData\Roaming\Microsoft\Windows\Recent\l{i}.lnk"));
                case 12: return M("windows.artifacts", "UserAssist", ("user", Users[u]), ("last_executed_utc", Time()), ("name_rot13_decoded", _r.Next(6) == 0 ? @"C:\Windows\explorer.exe" : Sys(i)), ("run_count", _r.Next(1, 50).ToString()));
                case 13: return M("windows.artifacts", "ShellBags", ("user", Users[u]), ("key_last_write_utc", Time()), ("resolved_path", $@"C:\Users\{Users[u]}\Documents\Folder{_r.Next(5000)}"), ("bag_path", "x"));
                case 14: return M("crossplatform.browser", "Browsing History", ("url", $"https://site{_r.Next(3000)}.example/p/{i}"), ("visit_time_utc", Time()), ("title", "t" + i));
                case 15: return M("crossplatform.browser", "Downloads", ("target_path", UserFile(i, "Downloads", u)), ("start_utc", Time()), ("source_url", "https://example.test/d" + i));
                case 16: return M("crossplatform.browser", "Search Terms", ("term", "term " + i), ("searched_at_utc", Time()));
                case 17: return M("windows.artifacts", "Run Keys", ("name", "Run" + i), ("hive", "HKLM"), ("executable", @"C:\Program Files\Vendor\agent" + (i % 90) + ".exe"), ("command", @"C:\Program Files\Vendor\agent" + (i % 90) + ".exe -k"), ("key_last_write_utc", Time()));
                case 18: return Evt("Service Installs", "7045", Time(), ("data_ImagePath", @"C:\Windows\System32\svc" + (i % 300) + ".exe"), ("data_ServiceName", "Svc" + i));
                case 19: return M("windows.artifacts", "Scheduled Tasks", ("task_name", "Task" + i), ("executable", @"C:\Program Files\Vendor\task" + (i % 60) + ".exe"), ("exec_command", @"C:\Program Files\Vendor\task" + (i % 60) + ".exe"), ("signature_status", "Trusted"), ("registration_date", Time()));
                case 20: return M("windows.artifacts", "JumpList (AutomaticDestinations)", ("target_path", UserFile(i, "Documents", u)), ("accessed_utc", Time()), ("drive_type", "Fixed"), ("volume_serial_number", "6A7DF28B"), ("source_file", $@"C:\Users\{Users[u]}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\j{i}"));
                case 21: return M("crossplatform.deletedfiles", "Recycle Bin", ("original_path", UserFile(i, "Documents", u)), ("deleted_name", "$R" + i), ("deletion_time_utc", Time()), ("user_sid", Sids[u]));
                case 22: return Evt("Task Events", "200", Time(), ("data_ActionName", @"C:\Program Files\Vendor\task" + (i % 60) + ".exe"));
                case 23: return M("crossplatform.osmetrics", "Installed Applications", ("name", "App" + i), ("install_location", @"C:\Program Files\App" + (i % 500)), ("key_last_write_utc", Time()));
                case 24: return Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", UserFile(i, "Documents", u)), ("matchedValue", "beta" + (i % 7)));
                default: return M("windows.eventlogs.lab", "Event Record", ("event_id", _r.Next(1000, 9000).ToString()), ("time_created_utc", Time()), ("channel", "System"), ("message", "m" + i));
            }
        }
    }
}

[CollectionDefinition(nameof(CorrelationBenchmarkTests), DisableParallelization = true)]
public sealed class CorrelationBenchmarkCollection { }
