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

    /// <summary>
    /// v2.4 added click-to-expand row detail (facts-table.js's <c>detailRow</c>), which renders
    /// every field full-length — a second rendering path for the same sensitive values the
    /// truncated table cell (<c>fieldCell</c>) already masks. Both call the SAME
    /// <c>sensitiveValueNode</c> helper gated by the SAME <c>SENSITIVE_KEY_PATTERN</c> regex
    /// (src/report-template/src/modules/facts-table.js, data.js) rather than each having its own
    /// copy — so there is exactly one place a sensitive field could slip through unmasked, not
    /// two independently-drifting ones. This is a string-level proxy, not proof of correctness in
    /// itself, but it does pin the shared-mechanism shape: the built bundle has exactly as many
    /// masking sites as the source does (one shared cell/detail masker in facts-table.js, one
    /// separate CSV masker in export.js — already covered above), and exactly one canonical
    /// sensitive-field regex. If a future change gave the detail row its own unmasked rendering,
    /// or its own duplicate/looser pattern, these counts would move and this test would catch it.
    /// </summary>
    [Fact]
    public void Embedded_template_detail_expansion_shares_masking_with_table_cell()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        // Exactly one canonical "is this field sensitive" test in the whole bundle: the
        // cell renderer and the new detail renderer both call it, rather than each carrying
        // (or worse, drifting on) their own copy.
        Assert.Equal(1, CountOccurrences(template, "password|passphrase|secret|key\\b/i"));
        // Exactly two mask sites: the shared cell/detail masker (facts-table.js) and the CSV
        // export masker (export.js, already pinned above). A third occurrence would mean the
        // detail row grew its own separate (and unverified) masking copy.
        Assert.Equal(2, CountOccurrences(template, "repeat(8)"));
        Assert.Equal(2, CountOccurrences(template, "•")); // U+2022 BULLET, the mask glyph
    }

    /// <summary>
    /// Every fact field rendered anywhere in the report (table cell, the new v2.4 detail-expansion
    /// row, chips, tooltips) is attacker-controlled seized-device data. dom.js's <c>el()</c> is the
    /// sole chokepoint and only ever uses textContent/createTextNode — this pins that no rebuild
    /// reintroduces an innerHTML-family sink anywhere in the shipped, minified bundle.
    /// </summary>
    [Fact]
    public void Embedded_template_contains_no_innerHtml_style_sinks()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        Assert.DoesNotContain("innerHTML", template);
        Assert.DoesNotContain("outerHTML", template);
        Assert.DoesNotContain("insertAdjacentHTML", template);
        Assert.DoesNotContain("document.write", template);
    }

    /// <summary>
    /// Gateway #7's dedicated RAM Capture Manifest card (src/report-template/src/modules/
    /// ram-manifest.js, wired into main.js's buildViews) is a new sub-module renderer this round —
    /// no JS test harness exists in this repo (Ponytail: no new framework for one check), so this
    /// pins distinctive strings from the built, minified template.html to guard against the module
    /// silently failing to bundle (e.g. an import wired wrong in main.js) on a future npm rebuild.
    /// </summary>
    [Fact]
    public void Embedded_template_still_bundles_the_ram_capture_manifest_card()
    {
        using var stream = typeof(ReportGenerator).Assembly
            .GetManifestResourceStream("ForenSight.Core.Resources.template.html");
        Assert.NotNull(stream);
        using var reader = new StreamReader(stream!);
        var template = reader.ReadToEnd();

        Assert.Contains("RAM Capture Manifest", template);
        Assert.Contains("Kernel code loaded", template);
        Assert.Contains("Download memory image", template);
        Assert.Contains("Footprint disclosure", template);
        // The isRamManifestSubArtifact dispatch key — proves main.js actually branches into this
        // dedicated renderer for the module rather than falling back to the generic table.
        Assert.Contains("crossplatform.ramacquisition", template);
    }

    private static int CountOccurrences(string haystack, string needle) =>
        haystack.Split(needle, StringSplitOptions.None).Length - 1;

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
