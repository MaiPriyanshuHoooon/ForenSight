using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>6c review/audit round: unreadable files are not "scanned", a hung open() cannot stall the batch, tier-ordered Prepare, list-file and rules-read failures degrade, zero-candidate disclosure.</summary>
[Collection("CarvingSeams")]
public sealed class YaraReviewFixesTests
{
    private static readonly UnixFileMode Exec = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private static string Stub(TempDirectory dir, string body)
    {
        var stub = Path.Combine(dir.Path, "yr");
        File.WriteAllText(stub, "#!/bin/sh\n" + body);
        File.SetUnixFileMode(stub, Exec);
        return stub;
    }

    private static string Rules(TempDirectory dir)
    {
        var rules = Path.Combine(dir.Path, "r.yar");
        File.WriteAllText(rules, "rule x { condition: false }");
        return rules;
    }

    // Stub that mimics yara-x: a line per readable path; for an unreadable or missing path only "error: ..." on stderr, exit 0. Batch and per-file alike.
    private const string MimicBody =
        "if [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nbatch=0; for a; do [ \"$a\" = --scan-list ] && batch=1; last=$a; done\n" +
        "one() { case \"$1\" in *noperm*) printf 'error: scanning \"%s\": can not open `%s`: Permission denied (os error 13)\\n' \"$1\" \"$1\" >&2;; " +
        "*missing*) printf 'error: can'\\''t open `%s`: No such file or directory (os error 2)\\n' \"$1\" >&2;; " +
        "*) printf '{\"path\":\"%s\",\"rules\":[]}\\n' \"$1\";; esac; }\n" +
        "if [ $batch = 1 ]; then while IFS= read -r p; do one \"$p\"; done < \"$last\"; else one \"$last\"; fi\nexit 0\n";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_unreadable_or_missing_file_is_not_reported_as_scanned(bool batch)
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var stub = Stub(dir, MimicBody);
        var rules = Rules(dir);
        var candidates = new[] { "/ev/ok1", "/ev/noperm.bin", "/ev/ok2", "/ev/missing.bin" };
        var fp = new FootprintLog();
        var compile = await YaraRunner.CompileAsync(stub, rules, "t", fp, CancellationToken.None, dir.Path);
        var result = await YaraRunner.ScanCompiledAsync(stub, rules, compile, candidates, "t", fp, CancellationToken.None, dir.Path, useScanList: batch);

        Assert.Equal(new[] { "/ev/ok1", "/ev/ok2" }, result.ScannedPaths.Order());
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("'/ev/noperm.bin' was NOT scanned"));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("'/ev/missing.bin' was NOT scanned"));
        if (batch) // the batch's stderr names them, so they are not re-run one process each
            Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("0 re-run one yara-x child each"));
    }

    [Fact]
    public async Task A_single_file_run_that_echoes_a_different_path_form_still_credits_the_hit_to_the_candidate()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        // Echoes a normalised form (prefix added), as a resolved/canonical path would differ from the candidate string.
        var stub = Stub(dir, "if [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nfor a; do last=$a; done\nprintf '{\"path\":\"/private%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$last\"\n");
        var rules = Rules(dir);
        var fp = new FootprintLog();
        var compile = await YaraRunner.CompileAsync(stub, rules, "t", fp, CancellationToken.None, dir.Path);
        var result = await YaraRunner.ScanCompiledAsync(stub, rules, compile, new[] { "/ev/a" }, "t", fp, CancellationToken.None, dir.Path);

        Assert.Equal(new[] { "/ev/a" }, result.ScannedPaths);
        var hit = Assert.Single(result.Hits);
        Assert.Equal("/ev/a", hit.FilePath);
        Assert.DoesNotContain(fp.Snapshot(), e => e.Detail.Contains("NOT scanned"));
    }

    [Fact]
    public async Task A_real_chmod_000_file_and_a_missing_file_are_not_scanned_by_the_real_yr_in_either_mode()
    {
        if (OperatingSystem.IsWindows() || TestElevation.IsRoot) return; // root reads a chmod 000 file
        var sidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        var binary = Directory.Exists(sidecar) ? KeywordHashAnalyzerModule.ResolveYaraBinary(new AnalysisContext
            { Facts = Array.Empty<Fact>(), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar }) : null;
        if (binary is null) return;
        using var dir = new TempDirectory();
        var rules = Path.Combine(dir.Path, "p.yar");
        File.WriteAllText(rules, "rule P { strings: $a = \"NEEDLE_X\" condition: $a }");
        var ok = Path.Combine(dir.Path, "ok.txt"); File.WriteAllText(ok, "NEEDLE_X");
        var noperm = Path.Combine(dir.Path, "noperm.txt"); File.WriteAllText(noperm, "NEEDLE_X");
        File.SetUnixFileMode(noperm, UnixFileMode.None);
        var missing = Path.Combine(dir.Path, "missing.txt");
        try
        {
            var compile = await YaraRunner.CompileAsync(binary, rules, "t", new FootprintLog(), CancellationToken.None, Path.Combine(dir.Path, "s"));
            foreach (var batch in new[] { false, true })
            {
                var fp = new FootprintLog();
                var r = await YaraRunner.ScanCompiledAsync(binary, rules, compile, new[] { ok, noperm, missing }, "t", fp, CancellationToken.None, Path.Combine(dir.Path, "s"), useScanList: batch);
                Assert.Equal(new[] { ok }, r.ScannedPaths.Order());
                Assert.Single(r.Hits);
                if (batch) // ParseListErrors recognised the real yr's stderr for both, so neither was re-run
                    Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("0 re-run one yara-x child each"));
            }
        }
        finally { File.SetUnixFileMode(noperm, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
    }

    [Fact]
    public async Task A_fifo_that_hangs_open_cannot_stall_the_batch_and_is_left_unscanned()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        // Opening a FIFO with no writer blocks forever, in batch and per-file alike; -a cannot bound open().
        var stub = Stub(dir,
            "if [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nbatch=0; for a; do [ \"$a\" = --scan-list ] && batch=1; last=$a; done\n" +
            "one() { if [ -p \"$1\" ]; then cat \"$1\" > /dev/null; else printf '{\"path\":\"%s\",\"rules\":[]}\\n' \"$1\"; fi; }\n" +
            "if [ $batch = 1 ]; then while IFS= read -r p; do one \"$p\"; done < \"$last\"; else one \"$last\"; fi\nexit 0\n");
        var rules = Rules(dir);
        var fifo = Path.Combine(dir.Path, "pipe");
        using (var mk = Process.Start(new ProcessStartInfo("mkfifo", fifo) { UseShellExecute = false })!) mk.WaitForExit();
        // The stub reads the list serially, so the FIFO goes last: everything before it reports, then the batch goes silent.
        var candidates = new[] { "/ev/a", "/ev/b", "/ev/c", fifo };
        var saved = YaraRunner.PerFileTimeout;
        YaraRunner.PerFileTimeout = TimeSpan.FromSeconds(1);
        try
        {
            var fp = new FootprintLog();
            var compile = await YaraRunner.CompileAsync(stub, rules, "t", fp, CancellationToken.None, dir.Path);
            var clock = Stopwatch.StartNew();
            var result = await YaraRunner.ScanCompiledAsync(stub, rules, compile, candidates, "t", fp, CancellationToken.None, dir.Path, useScanList: true);
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(60), $"took {clock.Elapsed}");
            Assert.Equal(new[] { "/ev/a", "/ev/b", "/ev/c" }, result.ScannedPaths.Order());
            Assert.DoesNotContain(fifo, result.ScannedPaths);
            Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("produced no result for") && e.Detail.Contains("was stopped"));
            Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("forcibly killed") && e.Detail.Contains("inactivity watchdog fired")); // not blamed on an operator cancel
            Assert.Contains(fp.Snapshot(), e => e.Detail.Contains($"'{fifo}' was NOT scanned"));
        }
        finally { YaraRunner.PerFileTimeout = saved; }
    }

    [Fact]
    public async Task A_scan_list_file_that_cannot_be_written_falls_back_to_per_file_instead_of_failing()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var stub = Stub(dir, MimicBody);
        var rules = Rules(dir);
        var fp = new FootprintLog();
        var compile = await YaraRunner.CompileAsync(stub, rules, "t", fp, CancellationToken.None, dir.Path);
        var readOnly = Path.Combine(dir.Path, "ro");
        Directory.CreateDirectory(readOnly);
        File.SetUnixFileMode(readOnly, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            if (!TryWrite(readOnly)) // running as root can write anyway; nothing to prove
            {
                var result = await YaraRunner.ScanCompiledAsync(stub, rules, compile, new[] { "/ev/a", "/ev/b" }, "t", fp, CancellationToken.None, readOnly, useScanList: true);
                Assert.Equal(new[] { "/ev/a", "/ev/b" }, result.ScannedPaths.Order());
                Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("--scan-list file could not be written"));
            }
        }
        finally { File.SetUnixFileMode(readOnly, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }

        static bool TryWrite(string d) { try { File.WriteAllText(Path.Combine(d, "x"), "x"); File.Delete(Path.Combine(d, "x")); return true; } catch (UnauthorizedAccessException) { return false; } }
    }

    // ---- analyzer-level: rules read failure, zero-candidate compile outcome ----
    private static (TempDirectory Dir, string Sidecar, string Log) StubSidecar(string compileBody)
    {
        var dir = new TempDirectory();
        var sidecar = Path.Combine(dir.Path, "sidecar");
        Directory.CreateDirectory(Path.Combine(sidecar, "yara"));
        Directory.CreateDirectory(Path.Combine(sidecar, "yara-rules"));
        Directory.CreateDirectory(Path.Combine(sidecar, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar, "hashsets", "known-bad", "other.txt"), new string('a', 64) + "\n");
        File.WriteAllText(Path.Combine(sidecar, "yara-rules", "rules.yar"), "rule A { condition: false }\n");
        var log = Path.Combine(dir.Path, "calls.txt");
        var stub = Path.Combine(sidecar, "yara", "yr");
        File.WriteAllText(stub, "#!/bin/sh\necho \"$1\" >> '" + log + "'\nif [ \"$1\" = compile ]; then " + compileBody + " fi\nfor a; do last=$a; done\nprintf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$last\"\n");
        File.SetUnixFileMode(stub, Exec);
        return (dir, sidecar, log);
    }

    private static AnalysisContext Ctx(string sidecar, string scratch, IReadOnlyList<Fact> facts, FootprintLog fp) => new()
    {
        Facts = facts, LabMode = true, Progress = new ProgressBroadcaster(), Footprint = fp, SidecarBaseDirectory = sidecar,
        SidecarDigests = SidecarDigests.StartFor(sidecar), ScratchDirectory = scratch,
        ScanMemo = new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>>(),
    };

    private static async Task DrainAsync(AnalysisContext c)
    {
        foreach (var v in c.ScanMemo!.Values.ToList())
            if (v.IsValueCreated && v.Value is Task t) await t;
    }

    [Fact]
    public async Task An_unreadable_rules_file_degrades_to_zero_rules_and_never_orphans_the_compile()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar, log) = StubSidecar(": > \"$3\"; exit 0;");
        using var _ = dir;
        var rulesFile = Path.Combine(sidecar, "yara-rules", "rules.yar");
        File.SetUnixFileMode(rulesFile, UnixFileMode.None);
        try
        {
            var fp = new FootprintLog();
            var facts = new[] { new Fact("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = "/evidence/a.exe", ["size_bytes"] = "10", ["sha256"] = new string('b', 64) }) };
            var ctx = Ctx(sidecar, Path.Combine(dir.Path, "scratch"), facts, fp);
            var analyzer = new KeywordHashAnalyzerModule();
            analyzer.Prepare(ctx);
            var findings = await analyzer.AnalyzeAsync(ctx, CancellationToken.None); // would throw out of the prep task before the fix
            await DrainAsync(ctx);
            Assert.NotEmpty(findings);
        }
        finally { File.SetUnixFileMode(rulesFile, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
    }

    [Fact]
    public async Task Zero_candidates_with_a_failed_prepared_compile_discloses_the_failure_and_the_binary_digest_without_blocking()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar, log) = StubSidecar("echo 'error: bad rule' >&2; exit 2;");
        using var _ = dir;
        var fp = new FootprintLog();
        var ctx = Ctx(sidecar, Path.Combine(dir.Path, "scratch"), Array.Empty<Fact>(), fp);
        var analyzer = new KeywordHashAnalyzerModule();
        analyzer.Prepare(ctx);
        await analyzer.AnalyzeAsync(ctx, CancellationToken.None);
        await DrainAsync(ctx);

        var details = fp.Snapshot().Select(e => e.Detail).ToList();
        Assert.Contains(details, d => d.Contains("loaded YARA binary") && d.Contains("sha256="));
        Assert.Contains(details, d => d.Contains("failed to compile (exit 2)"));
        Assert.DoesNotContain(details, d => d.Contains("were compiled at scan start") && d.Contains("no candidate needed them"));
    }

    // ---- ScanRunner: Prepare waits for the volatile tier ----
    private static Task<ScanRunResult> Run(ICollectorModule[] collectors, List<string> order, FootprintLog fp, string target, string output, int? cap = null, CancellationToken ct = default) =>
        ScanRunner.RunAsync(collectors, new IAnalyzerModule[] { new PrepRecorder(order) }, target, output, labMode: false, new ProgressBroadcaster(), fp, ct,
            licenseGate: UnenforcedLicenseGate.Instance, maxParallelModules: cap);

    [Fact]
    public async Task ScanRunner_starts_analyzer_prep_after_the_volatile_tier_drains_and_before_the_other_tiers()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var order = new List<string>();
        var footprint = new FootprintLog();
        await Run(new ICollectorModule[] { new TierCollector("test.volatile", ModuleLoad.VolatileFirst, order), new TierCollector("test.bulk", ModuleLoad.VolumeScan, order) },
            order, footprint, target.Path, output.Path);

        Assert.Equal(new[] { "start test.volatile", "end test.volatile", "prepare", "start test.bulk", "end test.bulk" }, order.Take(5));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("was started at") && e.Detail.Contains("AFTER the VolatileFirst tier (1 module(s)") && e.Detail.Contains("never runs beside a RAM capture"));
    }

    [Fact]
    public async Task ScanRunner_with_no_volatile_module_starts_prep_before_any_collector_and_says_so()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var order = new List<string>();
        var footprint = new FootprintLog();
        await Run(new ICollectorModule[] { new TierCollector("test.bulk", ModuleLoad.VolumeScan, order) }, order, footprint, target.Path, output.Path);

        Assert.Equal(new[] { "prepare", "start test.bulk", "end test.bulk" }, order.Take(3));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("was started at") && e.Detail.Contains("with no VolatileFirst module"));
    }

    [Fact]
    public async Task ScanRunner_at_parallel_modules_1_never_overlaps_prep_with_collection()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var order = new List<string>();
        var footprint = new FootprintLog();
        await Run(new ICollectorModule[] { new TierCollector("test.bulk", ModuleLoad.VolumeScan, order) }, order, footprint, target.Path, output.Path, cap: 1);

        Assert.DoesNotContain("prepare", order);
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("Analyzer scan-start work"));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("with no analyzer work beside them"));
    }

    [Fact]
    public async Task ScanRunner_cancelled_during_the_volatile_tier_never_starts_prep()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var order = new List<string>();
        using var cts = new CancellationTokenSource();
        var collectors = new ICollectorModule[] { new TierCollector("test.volatile", ModuleLoad.VolatileFirst, order, cts), new TierCollector("test.bulk", ModuleLoad.VolumeScan, order) };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Run(collectors, order, new FootprintLog(), target.Path, output.Path, ct: cts.Token));
        Assert.DoesNotContain("prepare", order);
    }

    private sealed class TierCollector(string id, ModuleLoad load, List<string> order, CancellationTokenSource? cancelInside = null) : ICollectorModule
    {
        public string Id => id;
        public string DisplayName => id;
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public ModuleLoad LoadFor(CollectionContext context) => load;
        public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            lock (order) order.Add("start " + id);
            cancelInside?.Cancel();
            await Task.Delay(150, cancellationToken);
            lock (order) order.Add("end " + id);
            return new List<Fact> { new(id, "F", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["a"] = "b" }) };
        }
    }

    // Parks a Task in the scan memo, as the YARA prep does.
    private sealed class PrepRecorder(List<string> order) : IAnalyzerModule
    {
        public string Id => "test.prep";
        public string DisplayName => "Prep recorder";
        public void Prepare(AnalysisContext context, CancellationToken cancellationToken = default)
        {
            lock (order) order.Add("prepare");
            context.ScanMemo!.GetOrAdd("test.prep", _ => new Lazy<object>(() => Task.CompletedTask));
            _ = context.ScanMemo["test.prep"].Value;
        }
        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
