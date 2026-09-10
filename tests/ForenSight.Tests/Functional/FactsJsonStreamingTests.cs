using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// facts.json is THE RECORD and its SHA-256 goes into the report, so the streamed writer that
/// replaced <c>JsonSerializer.SerializeAsync(stream, List&lt;Fact&gt;, ListFact)</c> has to emit every
/// fact the converter did, losing nothing to the format. It is now JSON Lines — one compact Fact per
/// line, no enclosing array (PLAN-REPORT-SCALE.md Phase 4) — so the check is that every line stands
/// alone as one valid Fact and that there are exactly as many lines as facts. That is the whole
/// contract `wc -l`, `grep` and `jq -c` rely on; these are the tests that fail if it drifts.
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

    private static async Task<(ScanRunResult Result, string Text)> RunAsync(TempDirectory scratch)
    {
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new AwkwardCollector() }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        return (result, await File.ReadAllTextAsync(result.FactsPath));
    }

    /// <summary>`wc -l` on facts.json is the fact count — the property every line-based tool assumes.
    /// Every line must therefore be terminated, and none of them blank.</summary>
    [Fact]
    public async Task Every_fact_is_exactly_one_line_and_the_line_count_is_the_fact_count()
    {
        using var scratch = new TempDirectory();
        var (result, text) = await RunAsync(scratch);

        Assert.EndsWith("\n", text);
        var lines = text.Split('\n');
        Assert.Equal("", lines[^1]); // the trailing terminator, not a blank record
        Assert.All(lines[..^1], line => Assert.NotEqual("", line));
        Assert.Equal(result.Facts.Count, lines.Length - 1);
        Assert.Equal(result.Facts.Count, result.Metadata.FactsFileFactCount);
    }

    /// <summary>Each line parses on its own — the point of JSON Lines. A newline inside a field value
    /// (the awkward collector plants one) has to be escaped, not emitted raw, or a streaming reader
    /// would split one fact into two unparseable halves.</summary>
    [Fact]
    public async Task Each_line_parses_independently_as_one_fact_and_matches_the_fact_it_came_from()
    {
        using var scratch = new TempDirectory();
        var (result, text) = await RunAsync(scratch);

        var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        var expected = result.Facts.ToList();
        for (var i = 0; i < lines.Length; i++)
        {
            var fact = JsonSerializer.Deserialize(lines[i], ForenSightJsonContext.Default.Fact);
            Assert.NotNull(fact);
            Assert.Equal(expected[i].ModuleId, fact!.ModuleId);
            Assert.Equal(expected[i].SubArtifact, fact.SubArtifact);
            Assert.Equal(expected[i].Fields, fact.Fields);
        }
    }

}
