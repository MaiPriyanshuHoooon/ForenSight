namespace ForenSight.Core;

/// <summary>What an operator can choose to collect from a phone — the report's own phone groups
/// (src/report-template/src/modules/report-groups.json; a test keeps the two in step).</summary>
public static class PhoneDataCategories
{
    /// <summary>One selectable category: its id (CLI <c>--phone-data</c>) and the label the report shows.</summary>
    public sealed record Category(string Id, string Label);

    public const string Os = "os", Browser = "browser", Comms = "comms", WhatsApp = "whatsapp", Photos = "photos", Notes = "notes", Files = "files";

    private static readonly Category[] IosCategories =
    {
        new(Os, "OS Artifacts"), new(Browser, "Browser Data"), new(Comms, "Messages & Calls"),
        new(WhatsApp, "WhatsApp"), new(Photos, "Photos"), new(Notes, "Notes"), new(Files, "Files"),
    };

    private static readonly Category[] AndroidCategories =
    {
        new(Os, "OS Artifacts"), new(Comms, "Messages & Calls"), new(Photos, "Photos"), new(Files, "Files"), // no WhatsApp: Android's sandbox keeps its databases from a non-root reader
    };

    // Sub-artifact → category: the report-groups.json "map" for what each phone module actually emits.
    private static readonly Dictionary<string, string> IosMap = new(StringComparer.Ordinal)
    {
        ["Device"] = Os, ["Installed Applications"] = Os, ["Accounts"] = Os, ["iPhone Wi-Fi Networks"] = Os, ["Crash Logs"] = Os, ["SIM Cards"] = Os, ["Setup and Reset History"] = Os, ["App Permissions"] = Os, ["Bluetooth Devices"] = Os,
        ["Browsing History"] = Browser,
        ["Messages"] = Comms, ["Call Log"] = Comms, ["Contacts"] = Comms, ["Contact Interactions"] = Comms, ["Calendar"] = Comms,
        ["WhatsApp Messages"] = WhatsApp, ["WhatsApp Calls"] = WhatsApp, ["WhatsApp Group Events"] = WhatsApp, ["WhatsApp Group Summary"] = WhatsApp,
        ["Photos"] = Photos, ["Screenshot Text"] = Photos, ["Notes"] = Notes, ["Phone Documents"] = Files,
    };

    private static readonly Dictionary<string, string> AndroidMap = new(StringComparer.Ordinal)
    {
        ["Device"] = Os, ["Installed Applications"] = Os, ["Accounts"] = Os, ["App Usage"] = Os, ["Bluetooth Devices"] = Os, ["Android Wi-Fi Networks"] = Os, ["SIM Cards"] = Os, ["Setup and Reset History"] = Os,
        ["Messages"] = Comms, ["Call Log"] = Comms, ["Contacts"] = Comms, ["Calendar"] = Comms, ["Notifications"] = Comms,
        ["Media"] = Photos, ["Screenshot Text"] = Photos, ["Phone Documents"] = Files,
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
        _ => NoMap,
    };

    private static readonly IReadOnlyDictionary<string, string> NoMap = new Dictionary<string, string>();

    /// <summary>Whether <paramref name="category"/> is selected; a null selection means every category.</summary>
    public static bool Selected(IReadOnlySet<string>? selection, string category) => selection is null || selection.Contains(category);

    /// <summary>Whether a sub-artifact's category is selected; an unmapped sub-artifact is always kept.</summary>
    public static bool SelectedFor(TargetKind kind, IReadOnlySet<string>? selection, string subArtifact) =>
        !Map(kind).TryGetValue(subArtifact, out var category) || Selected(selection, category);

    /// <summary>The footprint sentence (after the module's "iPhone: " / "Android Phone: " prefix) naming what the operator selected.</summary>
    public static string Describe(TargetKind kind, IReadOnlySet<string> selection) =>
        $"the operator selected these data categories: {(selection.Count == 0 ? "none" : string.Join(", ", For(kind).Where(c => selection.Contains(c.Id)).Select(c => c.Label)))}. " +
        "Everything in an unselected category was not selected by the operator — not absent from the phone. The Device row is always collected.";

    /// <summary>Parses a comma list against <paramref name="kind"/>'s ids (or the word <c>none</c>: the Device row only); null + an error naming the bad id(s) and the valid ones.</summary>
    public static IReadOnlySet<string>? Parse(TargetKind kind, string list, out string? error)
    {
        var valid = For(kind).Select(c => c.Id).ToList();
        if (valid.Count > 0 && list.Trim().Equals("none", StringComparison.OrdinalIgnoreCase))
        {
            error = null;
            return new HashSet<string>(StringComparer.Ordinal);
        }
        var ids = list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(s => s.ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        var unknown = ids.Where(id => !valid.Contains(id)).ToList();
        error = valid.Count == 0 ? "applies only to a phone scan (--device)."
            : ids.Count == 0 ? $"name at least one category ({string.Join(", ", valid)}) or 'none'."
            : unknown.Count > 0 ? $"unknown categor{(unknown.Count == 1 ? "y" : "ies")} '{string.Join("', '", unknown)}' for this phone; valid: {string.Join(", ", valid)}."
            : null;
        return error is null ? ids : null;
    }
}
