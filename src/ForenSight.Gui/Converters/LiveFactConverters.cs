using Avalonia.Data.Converters;
using ForenSight.Core;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.Converters;

/// <summary>
/// Gateway #17 (docs/gateways/gui-live-scan-facts-grid.md §5.2 item 4) live-scan facts grid binds raw
/// <see cref="Fact"/> rows directly (the locked shape — no GUI-only wrapper type), so unlike
/// <c>SearchHitItem</c>'s pre-computed <c>IsSeverityLow</c>-style properties, the severity badge classes
/// and label are driven straight off <c>Fact.Severity</c> via these converters. Reuses
/// <see cref="SeverityTier"/>'s string-keyed mapping (same four fixed UI.md §1 tiers, same "same color,
/// distinguishable label" rule for the three Critical* variants) rather than re-deriving tier logic.
/// </summary>
public static class LiveFactConverters
{
    private static string? Tier(Severity? severity) => SeverityTier.Map(severity?.ToString()).Tier;

    public static readonly FuncValueConverter<Severity?, bool> IsLow = new(s => Tier(s) == "low");
    public static readonly FuncValueConverter<Severity?, bool> IsMedium = new(s => Tier(s) == "medium");
    public static readonly FuncValueConverter<Severity?, bool> IsHigh = new(s => Tier(s) == "high");
    public static readonly FuncValueConverter<Severity?, bool> IsCritical = new(s => Tier(s) == "critical");

    /// <summary>Badge text — "Low"/"Medium"/"High"/"Critical · CSAM|FDE|IOC", or an em dash for a
    /// collector-only fact that has no severity yet (Fact.Severity stays null until an analyzer scores it).</summary>
    public static readonly FuncValueConverter<Severity?, string> Label =
        new(s => SeverityTier.Map(s?.ToString()).Label ?? "—");

    /// <summary>Compact "key=value" join of a fact's Fields dictionary for the grid's "Key fields"
    /// column — the same free-form fields the CLI's facts.json and the HTML report already carry,
    /// just flattened to one line instead of a full key/value table (that stays the report's job).</summary>
    public static readonly FuncValueConverter<IReadOnlyDictionary<string, string?>?, string> Fields =
        new(fields => fields is null || fields.Count == 0
            ? ""
            : string.Join("   ", fields.Select(kv => $"{kv.Key}={kv.Value}")));
}
