using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// facts.json is THE RECORD and its SHA-256 goes into the report, so the streamed writer that
/// replaced <c>JsonSerializer.SerializeAsync(stream, List&lt;Fact&gt;, ListFact)</c> has to emit the
/// exact bytes that converter did — indentation included. This is the check that fails if it drifts.
/// </summary>
public sealed class FactsJsonStreamingTests
{
    /// <summary>Awkward values on purpose: unicode, quotes, newlines, a null field value and a scored
    /// fact — everything that could make a hand-rolled writer and the list converter disagree.</summary>
    private sealed class AwkwardCollector : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Awkward";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            var facts = new List<Fact>();
            for (var i = 0; i < 2_500; i++) // spans several FactsFlushInterval boundaries
                facts.Add(new Fact(Id, "Awkward Fact", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["index"] = i.ToString(),
                        ["quote"] = "he said \"hi\"\tand\nleft",
                        ["unicode"] = "Ünïcødé — 日本語 — \u00a0",
                        ["slash"] = "C:\\Users\\x/y",
                        ["empty"] = "",
                        ["missing"] = null,
                    }));
            return Task.FromResult<IReadOnlyList<Fact>>(facts);
        }
    }

    [Fact]
    public async Task Streamed_facts_json_is_byte_identical_to_the_list_converter()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new AwkwardCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        var expected = JsonSerializer.Serialize(
            result.Facts.ToList(), ForenSightJsonContext.Default.ListFact);

        Assert.Equal(expected, await File.ReadAllTextAsync(result.FactsPath));
    }
}
