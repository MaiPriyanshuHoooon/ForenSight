using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The printed exhibit defaults to a SUMMARY — a full-record print of a real scan runs to roughly
/// 1,700 pages (57,989 facts, measured on a Linux sweep). Omitting rows from an evidence document is
/// only defensible if the omission is stated AND verifiable, so the summary cites the complete record
/// by fact count and SHA-256 instead of reproducing it.
///
/// That makes <see cref="ScanMetadata.FactsFileSha256"/> a provenance claim rather than a convenience
/// field: if it does not match the bytes actually on disk, the exhibit attests to a file that never
/// existed. These tests hold that down by hashing facts.json independently, exactly as a reviewer
/// checking the exhibit would.
/// </summary>
public sealed class FactsFileProvenanceTests
{
    private sealed class TwoFactCollector : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Provenance";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
            => Task.FromResult<IReadOnlyList<Fact>>(new[]
            {
                new Fact(Id, "Sub A", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "1" }),
                new Fact(Id, "Sub A", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "2" }),
                new Fact(Id, "Sub B", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "3" }),
            });
    }

    private static async Task<(ScanMetadata Metadata, string Output)> RunAsync(string scratch)
    {
        var output = Path.Combine(scratch, "output");
        var target = Path.Combine(scratch, "target");
        Directory.CreateDirectory(target);

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new TwoFactCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        return (result.Metadata, output);
    }

    [Fact]
    public async Task The_reported_facts_file_hash_matches_the_bytes_actually_on_disk()
    {
        using var scratch = new TempDirectory();
        var (metadata, output) = await RunAsync(scratch.Path);

        var factsPath = Path.Combine(output, "facts.json");
        Assert.True(File.Exists(factsPath));

        // Hashed independently of the production code path — a reviewer's check, not a re-run of
        // the same helper, which would pass even if that helper hashed the wrong thing.
        var expected = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(factsPath))).ToLowerInvariant();

        Assert.Equal(expected, metadata.FactsFileSha256);
        Assert.Matches("^[0-9a-f]{64}$", metadata.FactsFileSha256!);
    }

    [Fact]
    public async Task The_reported_fact_count_is_the_complete_untrimmed_count_in_facts_json()
    {
        using var scratch = new TempDirectory();
        var (metadata, output) = await RunAsync(scratch.Path);

        var onDisk = JsonSerializer.Deserialize(
            await File.ReadAllTextAsync(Path.Combine(output, "facts.json")),
            ForenSightJsonContext.Default.ListFact)!;

        Assert.Equal(onDisk.Count, metadata.FactsFileFactCount);
        Assert.Equal(3, metadata.FactsFileFactCount);
    }

    /// <summary>The hash must be of the PERSISTED file, so mutating that file afterwards must make
    /// the exhibit's claim fail verification — that is the entire point of carrying a digest.</summary>
    [Fact]
    public async Task A_tampered_facts_file_no_longer_matches_the_hash_the_report_carries()
    {
        using var scratch = new TempDirectory();
        var (metadata, output) = await RunAsync(scratch.Path);

        var factsPath = Path.Combine(output, "facts.json");
        await File.WriteAllTextAsync(factsPath, (await File.ReadAllTextAsync(factsPath)).Replace("\"3\"", "\"999\""));

        var afterTamper = Convert.ToHexString(SHA256.HashData(await File.ReadAllBytesAsync(factsPath))).ToLowerInvariant();
        Assert.NotEqual(metadata.FactsFileSha256, afterTamper);
    }
}
