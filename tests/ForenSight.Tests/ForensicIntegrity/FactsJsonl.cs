using System.Text.Json;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// facts.json is JSON Lines — one compact <c>Fact</c> object per line, no enclosing array
/// (PLAN-REPORT-SCALE.md Phase 4). Re-wrapping it as one array here keeps every assertion that walks
/// the record an <c>EnumerateArray()</c> call, so the format change lands in one place instead of
/// twenty. Test-only: production readers stream the file a line at a time.
/// </summary>
internal static class FactsJsonl
{
    /// <summary>The record as one JSON array document. An empty file is an empty array.</summary>
    public static JsonDocument Parse(string jsonl) =>
        JsonDocument.Parse("[" + string.Join(",", Lines(jsonl)) + "]");

    /// <summary>Non-empty lines — one per fact, which is what makes <c>wc -l</c> the fact count.</summary>
    public static string[] Lines(string jsonl) =>
        jsonl.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
