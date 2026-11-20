using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>facts.json output path: one store materialisation, in-stream SHA-256, relaxed escaping.</summary>
public sealed class ScanRunnerFactsOutputTests
{
    private static readonly HashSet<HostOs> AllOs = new() { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    private static Fact F(string module, string sub, string value, Severity? sev = null) => new(
        module, sub, sev is null ? FactClassification.SystemContextMetric : FactClassification.ThreatAnomaly,
        new Dictionary<string, string?> { ["value"] = value, ["when"] = "2026-10-02T10:00:00+00:00", ["empty"] = null }, sev);

    // Finishes after a delay, so store (completion) order differs from registry order.
    private sealed class DelayedCollector(string id, int delayMs, int count) : ICollectorModule
    {
        public string Id => id;
        public string DisplayName => id;
        public IReadOnlySet<HostOs> SupportedOs => AllOs;

        public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            await Task.Delay(delayMs, cancellationToken);
            return Enumerable.Range(0, count).Select(i => F(id, $"Sub {i % 3}", $"{id} रिपोर्ट <&'+> {i}")).ToList();
        }
    }

    private sealed class StubAnalyzer(string id, string echoesModule) : IAnalyzerModule
    {
        public string Id => id;
        public string DisplayName => id;

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new[]
            {
                F(id, "Hits", $"{id} saw {context.Facts.Count}", Severity.High),
                // A finding filed under a collector's id must still sort after that collector's own rows.
                F(echoesModule, "Sub 0", $"{id} echo", Severity.Medium),
            });
    }

    [Fact]
    public async Task Facts_json_is_byte_identical_to_a_fresh_store_readback_and_its_hash_is_taken_in_stream()
    {
        using var scratch = new TempDirectory();
        var target = Directory.CreateDirectory(Path.Combine(scratch.Path, "target")).FullName;
        var output = Path.Combine(scratch.Path, "out");
        ICollectorModule[] collectors = { new DelayedCollector("test.slow", 150, 40), new DelayedCollector("test.fast", 0, 25) };
        IAnalyzerModule[] analyzers = { new StubAnalyzer("test.analyzer.a", "test.slow"), new StubAnalyzer("test.analyzer.b", "test.fast") };

        using var store = new EphemeralFactStore();
        var result = await ScanRunner.RunAsync(collectors, analyzers, target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, store: store, maxParallelModules: 2);

        // The OLD path: a second full store.All() after analysis, ordered by registry, written by the same writer.
        var order = collectors.Select(c => c.Id).Concat(analyzers.Select(a => a.Id)).ToList();
        var oldPath = Path.Combine(scratch.Path, "old-facts.json");
        var old = await ScanRunner.WriteFactsJsonAsync(oldPath, ScanRunner.OrderByModule(store.All(), order), CancellationToken.None);

        var newBytes = await File.ReadAllBytesAsync(result.FactsPath);
        Assert.Equal(await File.ReadAllBytesAsync(oldPath), newBytes);
        Assert.Equal(69, result.Metadata.FactsFileFactCount);

        var onDisk = Convert.ToHexString(SHA256.HashData(newBytes)).ToLowerInvariant();
        Assert.Equal(onDisk, result.Metadata.FactsFileSha256);
        Assert.Equal(onDisk, old.Sha256);
        Assert.Equal(newBytes.LongLength, old.Bytes);
        Assert.Equal(newBytes.LongLength, old.BytesByGroup.Values.Sum());
        Assert.Contains(result.FootprintEntries, e => e.Detail.Contains("was computed while the file was written", StringComparison.Ordinal));
        Assert.Contains(result.FootprintEntries, e => e.Detail.StartsWith("facts.json write (", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Facts_json_keeps_non_ascii_and_plus_literal_and_parses_to_the_same_values()
    {
        using var scratch = new TempDirectory();
        var path = Path.Combine(scratch.Path, "facts.json");
        var fact = F("test.ocr", "OCR Text", "नमस्ते दुनिया <script>&'\"\\\n\u2028");
        await ScanRunner.WriteFactsJsonAsync(path, new[] { fact }, CancellationToken.None);

        var text = await File.ReadAllTextAsync(path, Encoding.UTF8);
        Assert.Contains("नमस्ते दुनिया", text);
        Assert.Contains("+00:00", text);
        Assert.DoesNotContain("\\u002B", text);

        var line = text.TrimEnd('\n');
        Assert.DoesNotContain('\n', line);
        var parsed = JsonSerializer.Deserialize(line, ForenSightJsonContext.Default.Fact)!;
        Assert.Equal(fact.Fields.OrderBy(k => k.Key), parsed.Fields.OrderBy(k => k.Key));
    }
}
