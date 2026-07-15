using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Report injection contract (docs/report-data-contract.md): the built template's one
/// placeholder token is fully replaced, the data island holds valid JSON, and an
/// attacker-controlled fact value cannot break out of the &lt;script&gt; island because the
/// default System.Text.Json encoder escapes '&lt;'.
/// </summary>
public sealed class ReportGeneratorTests
{
    private const string IslandOpen = "<script id=\"forensight-data\" type=\"application/json\">";

    /// <summary>Slice out the data-island JSON. Because '&lt;' is escaped in the payload, the
    /// first "&lt;/script&gt;" after the opening tag is always the island's true close.</summary>
    private static string IslandJson(string html)
    {
        var start = html.IndexOf(IslandOpen, StringComparison.Ordinal);
        Assert.True(start >= 0, "data island opening tag not found");
        start += IslandOpen.Length;
        var end = html.IndexOf("</script>", start, StringComparison.Ordinal);
        Assert.True(end >= 0, "data island closing tag not found");
        return html[start..end];
    }

    private static ReportPayload SamplePayload(IReadOnlyDictionary<string, string?> fields) =>
        new(
            new ScanMetadata(
                "1.0.0", DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, HostOs.MacOS,
                "Standard (unprivileged)",
                new List<ModuleRun> { new("crossplatform.osmetrics", "OS Metrics") }),
            new List<Fact> { new("crossplatform.osmetrics", "Test", FactClassification.SystemContextMetric, fields) },
            new List<FootprintEntry>());

    [Fact]
    public async Task Report_has_no_placeholder_token_and_embeds_valid_json()
    {
        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(
            dir.Path, SamplePayload(new Dictionary<string, string?> { ["k"] = "v" }), CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));

        Assert.DoesNotContain(ReportGenerator.DataToken, html);
        using var doc = JsonDocument.Parse(IslandJson(html)); // throws if the island isn't valid JSON
        Assert.Equal("1.0.0",
            doc.RootElement.GetProperty("ScanMetadata").GetProperty("ToolVersion").GetString());
    }

    [Fact]
    public async Task Attacker_controlled_field_cannot_break_out_of_the_data_island()
    {
        const string payloadValue = "</script><script>alert(1)</script>";
        using var dir = new TempDirectory();
        await ReportGenerator.WriteAsync(
            dir.Path, SamplePayload(new Dictionary<string, string?> { ["evil"] = payloadValue }),
            CancellationToken.None);
        var html = await File.ReadAllTextAsync(Path.Combine(dir.Path, "report.html"));

        var island = IslandJson(html);
        // Default encoder escapes '<' as <: no literal '<' from data survives in the island,
        // so no injected "</script>" can close the tag early.
        Assert.False(island.Contains('<'), "data island contains an unescaped '<' — breakout possible");
        // ...yet the value round-trips intact once the island is JSON-parsed.
        using var doc = JsonDocument.Parse(island);
        var got = doc.RootElement.GetProperty("Facts")[0].GetProperty("Fields").GetProperty("evil").GetString();
        Assert.Equal(payloadValue, got);
    }
}
