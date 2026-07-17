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
                new List<ModuleRun> { new("crossplatform.osmetrics", "OS Artifacts") }),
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
        // Enums MUST serialize as their string names (JsonStringEnumConverter), not ints — the
        // frontend parses the string form. This locks the converter against silent removal.
        Assert.Equal("MacOS",
            doc.RootElement.GetProperty("ScanMetadata").GetProperty("HostOs").GetString());
        Assert.Equal("SystemContextMetric",
            doc.RootElement.GetProperty("Facts")[0].GetProperty("Classification").GetString());
    }

    [Fact]
    public void Embedded_template_contains_injection_token_exactly_once()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();
        // Guards against a future npm rebuild shipping a duplicated (or absent) token.
        Assert.Equal(1, template.Split(ReportGenerator.DataToken).Length - 1);
    }

    /// <summary>
    /// v2.3 added a client-side Export menu (src/report-template/src/modules/export.js) whose
    /// CSV path is a new leak/attack surface: sensitive fields (Wi-Fi passwords etc.) must stay
    /// masked in the export, and every cell must be defused against CSV/formula injection
    /// (OWASP "CSV Injection" — a leading =, +, -, @, tab, or CR is a live formula in
    /// Excel/Sheets over forensic evidence values like SSIDs and raw command output). There is
    /// no JS test harness in this repo (Ponytail: no new framework for one check), so this
    /// asserts the built, minified template.html — the artifact that actually ships — still
    /// contains both the defusing regex and the mask, byte for byte, rather than trusting the
    /// source file was rebuilt correctly.
    /// </summary>
    [Fact]
    public void Embedded_template_still_contains_csv_export_defusing_and_masking()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        // Formula-injection defusing: leading-character test regex survives esbuild minification
        // (regex/string literals aren't renamed), same source as export.js's csvCell().
        Assert.Contains("[=+\\-@\\t\\r]", template);
        // Sensitive-field masking: 8-dot mask (matches the on-screen reveal-toggle mask).
        Assert.Contains("repeat(8)", template);
        Assert.Contains("•", template); // the mask character itself, U+2022 BULLET
        // The CSV export filename suffix, confirming the export path itself was actually built in.
        Assert.Contains("facts.csv", template);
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
