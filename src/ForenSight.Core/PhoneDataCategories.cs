namespace ForenSight.Core;

/// <summary>What an operator can choose to collect from a phone — the report's own phone groups
/// (src/report-template/src/modules/report-groups.json; a test keeps the two in step).</summary>
public static class PhoneDataCategories
{
    /// <summary>One selectable category: its id (CLI <c>--phone-data</c>) and the label the report shows.</summary>
    public sealed record Category(string Id, string Label);

    public const string Os = "os", Browser = "browser", Comms = "comms", WhatsApp = "whatsapp", Photos = "photos", Notes = "notes";

    private static readonly Category[] IosCategories =
    {
        new(Os, "OS Artifacts"), new(Browser, "Browser Data"), new(Comms, "Messages & Calls"),
        new(WhatsApp, "WhatsApp"), new(Photos, "Photos"), new(Notes, "Notes"),
    };

    private static readonly Category[] AndroidCategories =
    {
        new(Os, "OS Artifacts"), new(Comms, "Messages & Calls"), new(WhatsApp, "WhatsApp"), new(Photos, "Photos"),
    };

    // Sub-artifact → category, the report-groups.json "map" for each phone module.
    private static readonly Dictionary<string, string> IosMap = new(StringComparer.Ordinal)
    {
        ["Device"] = Os, ["Installed Applications"] = Os, ["Accounts"] = Os, ["iPhone Wi-Fi Networks"] = Os, ["Crash Logs"] = Os,
        ["Browsing History"] = Browser,
        ["Messages"] = Comms, ["Call Log"] = Comms, ["Contacts"] = Comms, ["Contact Interactions"] = Comms,
        ["WhatsApp Messages"] = WhatsApp, ["WhatsApp Calls"] = WhatsApp, ["WhatsApp Group Events"] = WhatsApp, ["WhatsApp Group Summary"] = WhatsApp,
        ["Photos"] = Photos, ["Notes"] = Notes,
    };

    private static readonly Dictionary<string, string> AndroidMap = new(StringComparer.Ordinal)
    {
        ["Device"] = Os, ["Installed Applications"] = Os, ["Accounts"] = Os, ["App Usage"] = Os, ["Bluetooth Devices"] = Os,
        ["Messages"] = Comms, ["Call Log"] = Comms, ["Contacts"] = Comms, ["Calendar"] = Comms,
        ["WhatsApp Messages"] = WhatsApp, ["WhatsApp Calls"] = WhatsApp, ["WhatsApp Group Events"] = WhatsApp, ["WhatsApp Group Summary"] = WhatsApp,
        ["Media"] = Photos,
    };

    /// <summary>The ordered categories for a phone kind; empty for a computer.</summary>
    public static IReadOnlyList<Category> For(TargetKind kind) => kind switch
    {
        TargetKind.IosDevice => IosCategories,
        TargetKind.AndroidDevice => AndroidCategories,
        _ => Array.Empty<Category>(),
    };

    /// <summary>The sub-artifact → category map for a phone kind (empty for a computer).</summary>
    public static IReadOnlyDictionary<string, string> Map(TargetKind kind) => kind switch
    {
        TargetKind.IosDevice => IosMap,
        TargetKind.AndroidDevice => AndroidMap,
        _ => new Dictionary<string, string>(),
    };

    /// <summary>Whether <paramref name="category"/> is selected; a null selection means every category.</summary>
    public static bool Selected(IReadOnlySet<string>? selection, string category) => selection is null || selection.Contains(category);

    /// <summary>Whether a sub-artifact's category is selected; an unmapped sub-artifact is always kept.</summary>
    public static bool SelectedFor(TargetKind kind, IReadOnlySet<string>? selection, string subArtifact) =>
        !Map(kind).TryGetValue(subArtifact, out var category) || Selected(selection, category);

    /// <summary>Parses a comma list against <paramref name="kind"/>'s ids; null + an error naming the bad id(s) and the valid ones.</summary>
    public static IReadOnlySet<string>? Parse(TargetKind kind, string list, out string? error)
    {
        var valid = For(kind).Select(c => c.Id).ToList();
        var ids = list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(s => s.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        var unknown = ids.Where(id => !valid.Contains(id)).ToList();
        error = valid.Count == 0 ? "applies only to a phone scan (--device)."
            : ids.Count == 0 ? $"name at least one category ({string.Join(", ", valid)})."
            : unknown.Count > 0 ? $"unknown categor{(unknown.Count == 1 ? "y" : "ies")} '{string.Join("', '", unknown)}' for this phone; valid: {string.Join(", ", valid)}."
            : null;
        return error is null ? ids : null;
    }
}
