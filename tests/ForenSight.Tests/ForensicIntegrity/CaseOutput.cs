namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// The scan command nests everything it writes in <c>&lt;--output&gt;/&lt;case-number&gt;/</c> so two
/// cases run into one output folder stay separable on disk. Every CLI fixture therefore declares its
/// <c>OutputDir</c> as the CASE FOLDER — the directory report.html/facts.json/footprint.json really
/// land in, and the one the "nothing but these three files" assertions inspect — and hands the CLI
/// its <see cref="Root"/> instead. Centralised here so the layout is stated once rather than
/// re-derived in twelve fixtures.
/// </summary>
internal static class CaseOutput
{
    /// <summary>The single case number every CLI fixture scans under.</summary>
    public const string Number = "TEST-CASE-0001";

    /// <summary>A fixture's case folder: <paramref name="scratchRoot"/>/<paramref name="name"/>/TEST-CASE-0001.</summary>
    public static string Folder(string scratchRoot, string name) => Path.Combine(scratchRoot, name, Number);

    /// <summary>The value to pass as <c>--output</c> for a case folder — its parent.</summary>
    public static string Root(string caseFolder) => Directory.GetParent(caseFolder)!.FullName;
}
