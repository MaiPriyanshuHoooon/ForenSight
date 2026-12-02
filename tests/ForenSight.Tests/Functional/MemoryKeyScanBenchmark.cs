using ForenSight.Modules.MemKeys;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Throughput probe for the memory key scan. Skips unless FORENSIGHT_MEMSCAN_BENCH_MB is set (megabytes of synthetic image, written under FORENSIGHT_MEMSCAN_BENCH_DIR).</summary>
public sealed class MemoryKeyScanBenchmark
{
    [Fact]
    public async Task Scan_seconds_per_gb_on_a_synthetic_image()
    {
        if (!int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_MEMSCAN_BENCH_MB"), out var mb)) return;
        var dir = Environment.GetEnvironmentVariable("FORENSIGHT_MEMSCAN_BENCH_DIR") ?? Path.GetTempPath();
        var path = Path.Combine(dir, "bench-memory.raw");
        try
        {
            var rnd = new Random(5);
            var chunk = new byte[1 << 20];
            await using (var fs = File.Create(path))
                for (var i = 0; i < mb; i++)
                {
                    if (i % 4 != 3) rnd.NextBytes(chunk); else Array.Clear(chunk);   // a quarter of the pages are zero, as in a live dump
                    fs.Write(chunk);
                }
            var engine = new MemoryScanEngine { Patterns = new PatternScanner(Array.Empty<(string, bool, IReadOnlyList<string>)>(), true) };
            var stats = await engine.RunAsync(path, Math.Min(Environment.ProcessorCount, 8), CancellationToken.None);
            Console.WriteLine($"BENCH mb={mb} workers={stats.Workers} seconds={stats.Seconds:F2} s/GB={stats.Seconds / (stats.BytesScanned / 1073741824.0):F2} MB/s={stats.BytesScanned / 1048576.0 / stats.Seconds:F0} aes={engine.Aes.Count}");
            Assert.Empty(engine.Aes);
        }
        finally { File.Delete(path); }
    }

    // Replays a real capture through the pattern scan; skips unless FORENSIGHT_MEMSCAN_REPLAY names an image.
    [Fact]
    public async Task Replay_pattern_scan_over_a_real_image()
    {
        var path = Environment.GetEnvironmentVariable("FORENSIGHT_MEMSCAN_REPLAY");
        if (string.IsNullOrEmpty(path)) return;
        var p = new PatternScanner(Array.Empty<(string, bool, IReadOnlyList<string>)>(), false);
        await new MemoryScanEngine { Patterns = p }.RunAsync(path, Math.Min(Environment.ProcessorCount, 8), CancellationToken.None);
        foreach (var g in p.Hits.Values.GroupBy(h => h.Kind)) Console.WriteLine($"REPLAY {g.Key}: {g.Count()} at {string.Join(",", g.Take(10).Select(h => h.Offsets[0].ToString("X")))}");
        Console.WriteLine($"REPLAY drops: hash-list {p.HashListDrops}, header-only {p.HeaderOnlyKeyDrops}, wordlist {p.WordlistEchoDrops}");
    }
}
