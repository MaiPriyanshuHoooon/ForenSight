using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>
/// Gateway #18 (docs/decisions/scan-templates.md §6.1, Option B): a named, curated preset that
/// expands to the SAME -m/--lab/opt-in-flag inputs the scan CLI command already accepts. A
/// template is a REQUEST — <see cref="TemplateResolver"/> never bypasses
/// <see cref="ModuleRegistry.ForHost(HostOs?, IModuleEntitlement)"/>; it only produces a
/// module-id list that goes through that same gate (§4 point 1).
///
/// <see cref="Flags"/> is a generic name→value bag (§6.1 point 1) — NOT hardcoded C# properties
/// per flag — so a future gateway's new opt-in flag needs zero changes to this type or to
/// <see cref="TemplateResolver"/>, only a catalog JSON update. Unknown/missing flag keys default
/// to false/off (additive-only forward compat, §4 point 3).
///
/// JSON keys are camelCase (id/label/moduleIds/lab/flags/keywordRules) — matches the report's own
/// JSON conventions and this catalog's on-USB, hand-edited-by-an-investigator audience.
/// </summary>
public sealed record ScanTemplate(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("label")] string Label,
    [property: JsonPropertyName("moduleIds")] List<string>? ModuleIds,
    [property: JsonPropertyName("lab")] bool Lab,
    [property: JsonPropertyName("flags")] Dictionary<string, bool>? Flags,
    [property: JsonPropertyName("keywordRules")] List<string>? KeywordRules)
{
    /// <summary>Read a flag from the bag; missing/unknown keys default to false (§4 point 3).</summary>
    public bool Flag(string name) => Flags is not null && Flags.TryGetValue(name, out var v) && v;

    /// <summary>Non-null views over the possibly-null-after-deserialize list/dict properties (a
    /// hand-authored/minimal template JSON may omit any of them).</summary>
    public IReadOnlyList<string> ModuleIdsOrEmpty => ModuleIds ?? (IReadOnlyList<string>)Array.Empty<string>();
    public IReadOnlyList<string> KeywordRulesOrEmpty => KeywordRules ?? (IReadOnlyList<string>)Array.Empty<string>();
}

/// <summary>Flat catalog wrapper — the SAME shape for the embedded default catalog and a USB-side
/// override/additional file (§6.1 point 3), so one schema + one parser serves both.</summary>
public sealed record ScanTemplateCatalog(
    [property: JsonPropertyName("templates")] List<ScanTemplate>? Templates);
