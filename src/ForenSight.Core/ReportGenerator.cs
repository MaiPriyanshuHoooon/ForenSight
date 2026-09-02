using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;

namespace ForenSight.Core;

/// <summary>One collector module that ran, for the report header. See report-data-contract.md.</summary>
public sealed record ModuleRun(string Id, string DisplayName);

/// <summary>
/// Scan header block. Field shapes are fixed by docs/report-data-contract.md (§ScanMetadata) —
/// the report frontend parses these names verbatim. <see cref="HostOs"/> serializes as its
/// string name via the converter on the enum; the DateTimeOffsets serialize in ISO-8601 "O"
/// round-trip form (the same form <see cref="FootprintEntry.TimestampUtc"/> already uses).
/// </summary>
public sealed record ScanMetadata(
    string ToolVersion,
    string? CaseNumber,
    DateTimeOffset ScanStartUtc,
    DateTimeOffset ScanEndUtc,
    HostOs HostOs,
    string PrivilegeLevel,
    List<ModuleRun> ModulesRun,
    string TargetPath,
    string? ScanTemplateId,
    long ItemsProcessed,
    long Hits,
    List<ScanSetting> Settings,
    /// SHA-256 of the facts.json written beside this report, and the number of facts in it.
    /// The printed exhibit is deliberately a SUMMARY by default — printing every row of a large
    /// scan runs to four figures of pages, which nobody reads and no printer should be asked for.
    /// What makes that honest rather than lossy is this pair: the complete record is on disk, and
    /// the exhibit names it and its hash, so any omission is verifiable rather than silent.
    /// Null/0 only if facts.json could not be hashed (disclosed in the footprint log when so).
    string? FactsFileSha256 = null,
    long FactsFileFactCount = 0);

/// <summary>Root object injected into the report's data island. PascalCase per the contract.</summary>
public sealed record ReportPayload(
    ScanMetadata ScanMetadata,
    List<Fact> Facts,
    List<FootprintEntry> FootprintEntries,
    /// Gateway #19 §4 Option C: sub-artifacts whose facts did not all fit the report's volume budget.
    /// Empty on an ordinary scan. The frontend renders one banner per entry stating carried/total;
    /// the omitted facts are in facts.json, which is always complete.
    List<FactTruncation>? Truncations = null);

/// <summary>
/// Injects a scan's data into the embedded single-file HTML report shell
/// (Resources/template.html, built from src/report-template — see Resources/README.md) and
/// writes report.html into the scan's --output directory (the only permitted persistent write).
///
/// The template carries exactly one placeholder token; injection is a single plain string
/// replace with the System.Text.Json serialization of <see cref="ReportPayload"/>, using the
/// DEFAULT JavaScriptEncoder (via <see cref="ForenSightJsonContext"/>). The default encoder
/// escapes '&lt;' as <, so an attacker-controlled fact value containing "&lt;/script&gt;"
/// cannot break out of the data island — do NOT switch this to UnsafeRelaxedJsonEscaping
/// (report-data-contract.md §"The injection token").
/// </summary>
public static class ReportGenerator
{
    /// <summary>Placeholder token, occurring exactly once in the built template.</summary>
    public const string DataToken = "__FORENSIGHT_DATA_JSON__";

    private const string ResourceName = "ForenSight.Core.Resources.template.html";

    /// <summary>The report's data island is machine-read by the front-end and never by a human, so
    /// indenting it is pure weight: measured on a real macOS report, the pretty-printed blob was
    /// 22,988,439 bytes and the same data compact is 17,771,166 — 22.7% of the file spent on
    /// whitespace nobody reads.
    ///
    /// CLONED from <see cref="ForenSightJsonContext"/>'s options rather than declared as a second
    /// source-gen context, so the encoder cannot drift. That matters: the class doc above depends on
    /// the DEFAULT JavaScriptEncoder escaping '&lt;' as \u003C, which is what stops an
    /// attacker-controlled fact value containing "&lt;/script&gt;" from breaking out of the island.
    /// Copying the options carries that guarantee by construction; a hand-written duplicate would
    /// only carry it by someone remembering to.
    ///
    /// This does NOT touch facts.json, which stays indented — un-indenting that file changes its
    /// bytes and therefore its hash, which is the operator's call (HANDOFF-NOISE-AND-SCOPE §3.7).</summary>
    private static readonly JsonSerializerOptions CompactOptions =
        new(ForenSightJsonContext.Default.Options) { WriteIndented = false };

    /// <summary>Render <paramref name="payload"/> into report.html inside <paramref name="outputDirectory"/>.</summary>
    public static async Task WriteAsync(string outputDirectory, ReportPayload payload, CancellationToken cancellationToken)
    {
        var template = LoadTemplate();
        // The token must occur exactly once: 0 means a broken/stale template (injection
        // silently no-ops), 2+ means a duplicated island (two data blobs, undefined frontend).
        var tokenCount = template.Split(DataToken).Length - 1;
        if (tokenCount != 1)
            throw new InvalidOperationException(
                $"Report template must contain '{DataToken}' exactly once but found {tokenCount}. " +
                "Rebuild it per Resources/README.md.");
        var json = JsonSerializer.Serialize(payload,
            (JsonTypeInfo<ReportPayload>)CompactOptions.GetTypeInfo(typeof(ReportPayload)));
        // Single replace: the token appears exactly once in the template.
        var html = template.Replace(DataToken, json);
        await File.WriteAllTextAsync(Path.Combine(outputDirectory, "report.html"), html, cancellationToken);
    }

    private static string LoadTemplate()
    {
        var assembly = typeof(ReportGenerator).Assembly;
        using var stream = assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException(
                $"Embedded report template '{ResourceName}' not found. Rebuild it per Resources/README.md.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
