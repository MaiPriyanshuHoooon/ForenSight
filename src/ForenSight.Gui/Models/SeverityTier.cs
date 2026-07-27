namespace ForenSight.Gui.Models;

/// <summary>
/// Maps a stored <c>Fact.Severity</c> enum name (frozen into the content index at scan time — see
/// <c>ForenSight.Modules.Search.SearchHit.Severity</c>) onto UI.md §1's four FIXED severity tiers/colors.
/// The three <c>Critical*</c> variants (CriticalCsam/CriticalFde/CriticalIoc — ForenSight.Core.Fact.cs)
/// all render with the SAME Critical color (never a fifth color), but stay separable via the label suffix
/// — same "same color, distinguishable label" rule the report/charts already use for these three.
/// Pure string-in/string-out, no Avalonia dependency, so it unit-tests directly.
/// </summary>
public static class SeverityTier
{
    /// <summary>One of the four Theme.axaml <c>severity-*</c> style-class suffixes ("low"/"medium"/
    /// "high"/"critical"), or null when there is no severity to show (index built before severity was
    /// frozen in, or a fact type the analyzer never scores).</summary>
    public static (string? Tier, string? Label) Map(string? severity)
    {
        return severity switch
        {
            "Low" => ("low", "Low"),
            "Medium" => ("medium", "Medium"),
            "High" => ("high", "High"),
            "CriticalCsam" => ("critical", "Critical · CSAM"),
            "CriticalFde" => ("critical", "Critical · FDE"),
            "CriticalIoc" => ("critical", "Critical · IOC"),
            _ => (null, null),
        };
    }
}
