using System.Diagnostics;
using System.Reflection;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Real-yr benchmark of the YARA tier alone (compile + scan of N real files from FORENSIGHT_BENCH_YARA_DIR, default /usr/bin) with the repo sidecar's
/// binary and 5,069-rule set. Needs the provisioned sidecar; returns when absent. FORENSIGHT_BENCH_YARA_COLLECT_SECONDS simulates the collection
/// phase that scan-start preparation overlaps. Prints elapsed, timing lines and a findings fingerprint (same on any tree that has the same behaviour).
/// </summary>
[Trait("Category", "Benchmark")]
public sealed class KeywordHashYaraBenchmarkTests
{
    private readonly ITestOutputHelper _out;
    public KeywordHashYaraBenchmarkTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public async Task Yara_tier_compile_and_scan_over_real_files()
    {
        var repoSidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        if (!Directory.Exists(Path.Combine(repoSidecar, "yara")) || !Directory.Exists(Path.Combine(repoSidecar, "yara-rules")) || OperatingSystem.IsWindows())
            return;
        var count = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_YARA_FILES"), out var n) ? n : 110;
        var collectSeconds = double.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_YARA_COLLECT_SECONDS"), out var c) ? c : 0;
        var source = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_YARA_DIR") ?? "/usr/bin";

        using var dir = new TempDirectory();
        var sidecar = Path.Combine(dir.Path, "sidecar");
        Directory.CreateDirectory(Path.Combine(sidecar, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar, "hashsets", "known-bad", "x.txt"), new string('a', 64) + "\n");
        Directory.CreateSymbolicLink(Path.Combine(sidecar, "yara"), Path.Combine(repoSidecar, "yara"));
        Directory.CreateSymbolicLink(Path.Combine(sidecar, "yara-rules"), Path.Combine(repoSidecar, "yara-rules"));

        var files = Directory.EnumerateFiles(source).OrderBy(f => f, StringComparer.Ordinal).Where(f => new FileInfo(f).Length is > 0 and < 60_000_000).Take(count).ToList();
        var facts = files.Select((f, i) => new Fact("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = f, ["size_bytes"] = new FileInfo(f).Length.ToString(), ["sha256"] = (i + 1).ToString("x64"), ["content_type"] = "Mach-O executable" })).ToList();

        var footprint = new FootprintLog();
        var memo = new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>>();
        var scratch = Path.Combine(dir.Path, "scratch");
        var digests = SidecarDigests.StartFor(sidecar);
        AnalysisContext Ctx(IReadOnlyList<Fact> f) => new()
        {
            Facts = f, LabMode = true, Progress = new ProgressBroadcaster(), Footprint = footprint, SidecarBaseDirectory = sidecar,
            SidecarDigests = digests, ScratchDirectory = scratch, ScanMemo = memo,
        };
        var analyzer = new KeywordHashAnalyzerModule();
        var prepare = typeof(IAnalyzerModule).GetMethod("Prepare"); // absent on trees without scan-start preparation

        var cpu0 = Process.GetCurrentProcess().TotalProcessorTime;
        var wall = Stopwatch.StartNew();
        prepare?.Invoke(analyzer, new object[] { Ctx(Array.Empty<Fact>()), CancellationToken.None });
        if (collectSeconds > 0)
            await Task.Delay(TimeSpan.FromSeconds(collectSeconds));
        var afterCollect = wall.Elapsed.TotalSeconds;
        var findings = await analyzer.AnalyzeAsync(Ctx(facts), CancellationToken.None);
        foreach (var v in memo.Values)
            if (v.IsValueCreated && v.Value is Task t) await t;
        var total = wall.Elapsed.TotalSeconds;

        foreach (var e in footprint.Snapshot().Where(e => e.Detail.StartsWith("YARA timing") || e.Detail.StartsWith("YARA scanned") || e.Detail.Contains("Keyword/Hash timing:") || e.Detail.StartsWith("Keyword/Hash timing:")))
            _out.WriteLine("TIMING " + e.Detail);
        _out.WriteLine($"YARABENCH files={files.Count} prepared={(prepare is not null)} simulatedCollect={collectSeconds:F1}s afterCollect={afterCollect:F2}s " +
            $"analysisAfterCollect={total - afterCollect:F2}s total={total:F2}s cpu={(Process.GetCurrentProcess().TotalProcessorTime - cpu0).TotalSeconds:F1}s " +
            $"yaraHits={findings.Count(f => f.SubArtifact == "YARA Hit")} fp={KeywordHashThroughputBenchmarkTests.Fingerprint(findings)}");
    }
}
