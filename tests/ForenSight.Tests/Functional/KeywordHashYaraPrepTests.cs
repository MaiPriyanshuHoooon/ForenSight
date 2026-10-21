using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Y1: the YARA rules compile starts at scan start (IAnalyzerModule.Prepare), is reused by analysis, and changes no finding.</summary>
public sealed class KeywordHashYaraPrepTests
{
    // Sidecar with a stub yr (logs each invocation), one rules file, and a known-bad set so unresolved files become candidates.
    private static (TempDirectory Dir, string Sidecar, string Log) StubSidecar()
    {
        var dir = new TempDirectory();
        var sidecar = Path.Combine(dir.Path, "sidecar");
        Directory.CreateDirectory(Path.Combine(sidecar, "yara"));
        Directory.CreateDirectory(Path.Combine(sidecar, "yara-rules"));
        Directory.CreateDirectory(Path.Combine(sidecar, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar, "hashsets", "known-bad", "other.txt"), new string('a', 64) + "\n");
        File.WriteAllText(Path.Combine(sidecar, "yara-rules", "rules.yar"), "rule A { condition: false }\nrule B { condition: false }\n");
        var log = Path.Combine(dir.Path, "calls.txt");
        var stub = Path.Combine(sidecar, "yara", "yr");
        File.WriteAllText(stub,
            "#!/bin/sh\necho \"$1\" >> '" + log + "'\nif [ \"$1\" = compile ]; then sleep 0.3; : > \"$3\"; exit 0; fi\nfor a; do last=$a; done\n" +
            "printf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$last\"\n");
        File.SetUnixFileMode(stub, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        return (dir, sidecar, log);
    }

    private static List<Fact> Facts(int candidates) => Enumerable.Range(0, candidates).Select(i =>
        new Fact("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = $"/evidence/f{i}.exe", ["size_bytes"] = "10", ["sha256"] = new string((char)('b' + i), 64) })).ToList();

    private static AnalysisContext Context(string sidecar, string scratch, List<Fact> facts, FootprintLog footprint, bool withMemo) => new()
    {
        Facts = facts, LabMode = true, Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = sidecar,
        SidecarDigests = SidecarDigests.StartFor(sidecar), ScratchDirectory = scratch,
        ScanMemo = withMemo ? new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>>() : null,
    };

    private static string Fingerprint(IEnumerable<Fact> findings) =>
        string.Join("\n", findings.Select(f => f.SubArtifact + "|" + f.Severity + "|" + string.Join(";", f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value))));

    private static async Task DrainAsync(AnalysisContext c)
    {
        foreach (var v in c.ScanMemo!.Values)
            if (v.IsValueCreated && v.Value is Task t) await t;
    }

    [Fact]
    public async Task Prepare_starts_the_compile_before_analysis_and_analysis_reuses_it_with_identical_findings()
    {
        if (OperatingSystem.IsWindows()) return; // POSIX stub
        var (dir, sidecar, log) = StubSidecar();
        using var _ = dir;
        var analyzer = new KeywordHashAnalyzerModule();

        var scratchA = Path.Combine(dir.Path, "scratchA");
        var fpA = new FootprintLog();
        var prepared = Context(sidecar, scratchA, Facts(3), fpA, withMemo: true);
        analyzer.Prepare(new AnalysisContext
        {
            Facts = Array.Empty<Fact>(), LabMode = true, Progress = prepared.Progress, Footprint = fpA, SidecarBaseDirectory = sidecar,
            SidecarDigests = prepared.SidecarDigests, ScratchDirectory = scratchA, ScanMemo = prepared.ScanMemo,
        });
        // The compile begins without AnalyzeAsync having been called.
        var clock = Stopwatch.StartNew();
        while (!(File.Exists(log) && File.ReadAllText(log).Contains("compile")) && clock.Elapsed < TimeSpan.FromSeconds(10))
            await Task.Delay(20);
        Assert.Contains("compile", File.ReadAllText(log));

        var findingsPrepared = await analyzer.AnalyzeAsync(prepared, CancellationToken.None);
        await DrainAsync(prepared);
        Assert.Single(File.ReadAllLines(log), l => l == "compile"); // one compile for the whole scan
        Assert.DoesNotContain(Directory.EnumerateFiles(scratchA), f => f.EndsWith(".yarc", StringComparison.Ordinal));
        Assert.Contains(fpA.Snapshot(), e => e.Detail.Contains("compiled at scan start, overlapping collection"));

        File.Delete(log);
        var inline = Context(sidecar, Path.Combine(dir.Path, "scratchB"), Facts(3), new FootprintLog(), withMemo: false);
        var findingsInline = await analyzer.AnalyzeAsync(inline, CancellationToken.None);
        Assert.Equal(Fingerprint(findingsInline), Fingerprint(findingsPrepared));
        Assert.Equal(3, findingsPrepared.Count(f => f.SubArtifact == "YARA Hit"));
    }

    [Fact]
    public async Task A_prepared_compile_with_zero_candidates_is_disclosed_and_cleaned_up()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar, log) = StubSidecar();
        using var _ = dir;
        var analyzer = new KeywordHashAnalyzerModule();
        var scratch = Path.Combine(dir.Path, "scratch");
        var fp = new FootprintLog();
        var ctx = Context(sidecar, scratch, Facts(0), fp, withMemo: true);
        analyzer.Prepare(ctx);
        await analyzer.AnalyzeAsync(ctx, CancellationToken.None);
        await DrainAsync(ctx);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("compiled at scan start") && e.Detail.Contains("no candidate needed them"));
        Assert.DoesNotContain(Directory.EnumerateFiles(scratch), f => f.EndsWith(".yarc", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Prepare_does_nothing_outside_Lab_mode_or_without_a_scratch_root()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar, log) = StubSidecar();
        using var _ = dir;
        var analyzer = new KeywordHashAnalyzerModule();
        var live = Context(sidecar, Path.Combine(dir.Path, "s"), Facts(1), new FootprintLog(), withMemo: true);
        analyzer.Prepare(new AnalysisContext
        {
            Facts = Array.Empty<Fact>(), LabMode = false, Progress = live.Progress, Footprint = live.Footprint, SidecarBaseDirectory = sidecar,
            ScratchDirectory = live.ScratchDirectory, ScanMemo = live.ScanMemo,
        });
        await Task.Delay(300);
        Assert.False(File.Exists(log));
        Assert.Empty(live.ScanMemo!);
    }


    // Y3: against the real shipped yr, the one-process --scan-list path returns exactly what the per-file loop returns.
    [Fact]
    public async Task Scan_list_batch_gives_the_same_hits_and_scanned_set_as_the_per_file_loop_on_the_real_yr()
    {
        if (OperatingSystem.IsWindows()) return;
        var sidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        var binary = Directory.Exists(sidecar) ? KeywordHashAnalyzerModule.ResolveYaraBinary(new AnalysisContext
            { Facts = Array.Empty<Fact>(), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar }) : null;
        if (binary is null) return; // no provisioned yr on this host (CI, fresh clone)

        using var dir = new TempDirectory();
        var rules = Path.Combine(dir.Path, "probe.yar");
        File.WriteAllText(rules, "rule Probe { meta: family = \"p, [x]\" strings: $a = \"NEEDLE_X\" condition: $a }");
        var files = new List<string>();
        string Make(string name, string body) { var f = Path.Combine(dir.Path, name); File.WriteAllText(f, body); files.Add(f); return f; }
        Make("hit.txt", "a NEEDLE_X b"); Make("clean.txt", "nothing"); Make("empty.txt", ""); Make("sp ace [b].txt", "NEEDLE_X");
        Make("qu\"ote.txt", "NEEDLE_X"); Make("ünï.txt", "NEEDLE_X"); Make(" lead.txt", "NEEDLE_X"); Make("tab\tx.txt", "NEEDLE_X");
        Make("nl\nname.txt", "NEEDLE_X");
        for (var i = 0; i < 25; i++) Make($"bulk{i:00}.txt", i % 3 == 0 ? "NEEDLE_X" : "x");
        var unreadable = Make("noperm.txt", "NEEDLE_X");
        File.SetUnixFileMode(unreadable, UnixFileMode.None);
        files.Add(Path.Combine(dir.Path, "missing.txt"));
        var directory = Path.Combine(dir.Path, "adir"); // a directory candidate: yr lists its files in thread order, so it is compared as a set below
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "in.txt"), "NEEDLE_X");

        var scratch = Path.Combine(dir.Path, ".scratch");
        var compile = await YaraRunner.CompileAsync(binary, rules, "t", new FootprintLog(), CancellationToken.None, scratch);
        Assert.Equal(0, compile.ExitCode);

        var loopFp = new FootprintLog();
        var loop = await YaraRunner.ScanCompiledAsync(binary, rules, compile, files, "t", loopFp, CancellationToken.None, scratch, useScanList: false);
        var batchFp = new FootprintLog();
        var batch = await YaraRunner.ScanCompiledAsync(binary, rules, compile, files, "t", batchFp, CancellationToken.None, scratch, useScanList: true);

        // same hits, same candidate order
        Assert.Equal(string.Join("\n", loop.Hits.Select(h => h.RuleName + " " + Path.GetFileName(h.FilePath))), string.Join("\n", batch.Hits.Select(h => h.RuleName + " " + Path.GetFileName(h.FilePath))));
        Assert.Equal(loop.ScannedPaths.OrderBy(x => x, StringComparer.Ordinal), batch.ScannedPaths.OrderBy(x => x, StringComparer.Ordinal));
        var dirLoop = await YaraRunner.ScanCompiledAsync(binary, rules, compile, new[] { directory }, "t", new FootprintLog(), CancellationToken.None, scratch, useScanList: false);
        var dirBatch = await YaraRunner.ScanCompiledAsync(binary, rules, compile, new[] { directory }, "t", new FootprintLog(), CancellationToken.None, scratch, useScanList: true);
        Assert.Equal(dirLoop.Hits.Select(h => h.FilePath).Order(), dirBatch.Hits.Select(h => h.FilePath).Order());
        Assert.Equal(dirLoop.ScannedPaths.Order(), dirBatch.ScannedPaths.Order());
        Assert.Contains(batch.Hits, h => h.FilePath.EndsWith("nl\nname.txt")); // the newline path went through the fallback and was still scanned
        Assert.Contains(batchFp.Snapshot(), e => e.Detail.Contains("through one yara-x process"));
        Assert.Empty(Directory.EnumerateFiles(scratch, "forensight-yara-list-*")); // the list file is gone
        File.SetUnixFileMode(unreadable, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }


    // End to end through ScanRunner with the real analyzer: the compile starts before collection finishes, the scan reuses it, and the scratch root is gone at the end.
    [Fact]
    public async Task ScanRunner_lab_scan_compiles_yara_rules_at_scan_start_and_leaves_no_scratch()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar, log) = StubSidecar();
        using var _ = dir;
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            new CandidateCollector(Facts(2)), new IAnalyzerModule[] { new KeywordHashAnalyzerModule() },
            target.Path, output.Path, labMode: true, new ProgressBroadcaster(), footprint, CancellationToken.None, sidecar,
            licenseGate: UnenforcedLicenseGate.Instance);

        Assert.Single(File.ReadAllLines(log), l => l == "compile");
        var entries = footprint.Snapshot();
        Assert.Contains(entries, e => e.Detail.Contains("compiled at scan start, overlapping collection"));
        Assert.Contains(entries, e => e.Detail.Contains("through one yara-x process"));
        Assert.Contains(result.Facts, f => f.SubArtifact == "YARA Hit");
        Assert.DoesNotContain(entries, e => e.Detail.Contains("FAILED to delete this run's scratch root"));
        Assert.Empty(Directory.EnumerateDirectories(output.Path, ".forensight-scratch*", SearchOption.AllDirectories));
    }

    private sealed class CandidateCollector(List<Fact> facts) : ICollectorModule
    {
        public string Id => "crossplatform.filehash";
        public string DisplayName => "Candidate collector";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) => Task.FromResult<IReadOnlyList<Fact>>(facts);
    }

    // ScanRunner: Prepare runs before collection, and a Task parked in the memo is awaited before the scratch root is purged.
    [Fact]
    public async Task ScanRunner_prepares_analyzers_before_collection_and_awaits_parked_tasks_before_purging_scratch()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var order = new List<string>();
        var analyzer = new PreparingAnalyzer(order);
        var collector = new OrderCollector(order);

        var result = await ScanRunner.RunAsync(
            collector, new IAnalyzerModule[] { analyzer },
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        Assert.Equal(new[] { "prepare", "collect", "analyze" }, order.Take(3));
        Assert.True(analyzer.ParkedTaskFinishedBeforeScratchPurge);
        Assert.NotNull(result);
    }

    private sealed class OrderCollector(List<string> order) : ICollectorModule
    {
        public string Id => "test.order";
        public string DisplayName => "Order collector";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            lock (order) order.Add("collect");
            return Task.FromResult<IReadOnlyList<Fact>>(new List<Fact> { new(Id, "F", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["a"] = "b" }) });
        }
    }

    private sealed class PreparingAnalyzer(List<string> order) : IAnalyzerModule
    {
        private string? _scratch;
        public string Id => "test.preparing";
        public string DisplayName => "Preparing analyzer";
        public bool ParkedTaskFinishedBeforeScratchPurge { get; private set; }

        public void Prepare(AnalysisContext context, CancellationToken cancellationToken = default)
        {
            lock (order) order.Add("prepare");
            _scratch = context.ScratchDirectory;
            // Slow enough to outlive collection and analysis; it writes into scratch, so a purge that did not wait would race it.
            context.ScanMemo!["parked"] = new Lazy<object>(Task.Run(async () =>
            {
                await Task.Delay(500);
                Directory.CreateDirectory(_scratch!);
                File.WriteAllText(Path.Combine(_scratch!, "parked.bin"), "x");
                ParkedTaskFinishedBeforeScratchPurge = true;
            }));
        }

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
        {
            lock (order) order.Add("analyze");
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }
}
