using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Synthetic benchmark for the two post-collection costs docs/gateways/correlation-engine.md §5 names: the store read-back
/// (<see cref="EphemeralFactStore.All"/>) and Machine Posture. Small by default (Category=Benchmark so CI excludes it);
/// FORENSIGHT_BENCH_FACTS=830000 reproduces the macOS Lab volume. Run under Server GC (DOTNET_gcServer=1) to match the CLI.
/// </summary>
[Trait("Category", "Benchmark")]
public sealed class SnapshotAndPostureBenchmarkTests
{
    private readonly ITestOutputHelper _out;
    public SnapshotAndPostureBenchmarkTests(ITestOutputHelper output) => _out = output;

    [Fact]
    public async Task Store_read_back_and_machine_posture_timings()
    {
        var count = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_FACTS"), out var n) ? n : 2_000;
        using var store = new EphemeralFactStore();
        var sw = Stopwatch.StartNew();
        Fill(store, count);
        _out.WriteLine($"insert {count:N0} facts: {sw.Elapsed.TotalSeconds:F1} s");

        var allocBefore = GC.GetTotalAllocatedBytes(precise: true);
        var gc0 = (GC.CollectionCount(0), GC.CollectionCount(1), GC.CollectionCount(2), GC.GetTotalPauseDuration());
        // Peak footprint while All() runs: max working set and max GC-committed bytes, sampled every 20 ms.
        long peakWs = 0, peakCommitted = 0;
        using var stop = new CancellationTokenSource();
        var sampler = Task.Run(async () =>
        {
            using var self = Process.GetCurrentProcess();
            while (!stop.IsCancellationRequested)
            {
                self.Refresh();
                peakWs = Math.Max(peakWs, self.WorkingSet64);
                peakCommitted = Math.Max(peakCommitted, GC.GetGCMemoryInfo().TotalCommittedBytes);
                try { await Task.Delay(20, stop.Token); } catch (OperationCanceledException) { }
            }
        });
        sw.Restart();
        var all = store.All();
        var allSeconds = sw.Elapsed.TotalSeconds;
        stop.Cancel();
        await sampler;
        _out.WriteLine($"All(): {all.Count:N0} facts in {allSeconds:F2} s; GC gen0/1/2 +{GC.CollectionCount(0) - gc0.Item1}/" +
            $"{GC.CollectionCount(1) - gc0.Item2}/{GC.CollectionCount(2) - gc0.Item3}, pause {(GC.GetTotalPauseDuration() - gc0.Item4).TotalSeconds:F1} s, " +
            $"server GC={System.Runtime.GCSettings.IsServerGC}");
        Assert.Equal(count, all.Count);
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - allocBefore;
        _out.WriteLine($"All() allocated {allocated / 1048576.0:F0} MB; peak working set {peakWs / 1048576.0:F0} MB, peak GC committed {peakCommitted / 1048576.0:F0} MB; " +
            $"GC config: {string.Join(", ", GC.GetConfigurationVariables().Where(kv => kv.Key is "GCDynamicAdaptationMode" or "HeapCount" or "ServerGC").Select(kv => $"{kv.Key}={kv.Value}"))}");

        // Same writer ScanRunner uses for facts.json, so a before/after hash proves the read-back is byte-identical.
        var dir = Directory.CreateTempSubdirectory("fs-bench-");
        try
        {
            var written = await ScanRunner.WriteFactsJsonAsync(Path.Combine(dir.FullName, "facts.json"), all, CancellationToken.None);
            _out.WriteLine($"facts.json SHA-256 {written.Sha256} ({written.Bytes:N0} bytes)");
        }
        finally { dir.Delete(recursive: true); }

        var context = new AnalysisContext { Facts = all, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog() };
        sw.Restart();
        var findings = await new MachinePostureAnalyzer().AnalyzeAsync(context, CancellationToken.None);
        _out.WriteLine($"Machine Posture: {sw.Elapsed.TotalSeconds:F2} s, {findings.Count} finding(s)");

        var held = ResultBytes(store);
        _out.WriteLine($"All() result live heap {held / 1048576.0:F0} MB ({held / (double)count:F0} B/fact)");
    }

    // A second All() in its own sync frame: async Tier0 frames keep dead locals reachable, which hid the real size.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static long ResultBytes(EphemeralFactStore store)
    {
        var before = LiveBytes();
        var all = store.All();
        var held = LiveBytes() - before;
        GC.KeepAlive(all);
        return held;
    }

    // Own frame, so the input list is unreachable before the baseline heap is measured.
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void Fill(EphemeralFactStore store, int count) => store.AddRange(KeywordHashThroughputBenchmarkTests.BuildFacts(count));

    // Bytes surviving a compacting full collection, i.e. what is actually reachable.
    private static long LiveBytes()
    {
        GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
        var info = GC.GetGCMemoryInfo(GCKind.FullBlocking);
        return info.HeapSizeBytes - info.FragmentedBytes;
    }
}
