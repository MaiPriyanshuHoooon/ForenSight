namespace ForenSight.Modules.Common;

/// <summary>
/// The Windows user-content root names (CLAUDE.md Forensic Relevance Standard §1) whose per-file
/// MACB timestamps ARE the evidence — a photo's original timestamps, a build tree's own order — and
/// which several Windows round-two rules (W-INSTALLROOT's guard, W-BULKCREATE's exclusion) therefore
/// must never aggregate away or let a hostile registry value claim as its own. Shared here so the
/// same seven names are not re-listed, and cannot drift, across the rules that need them.
/// </summary>
internal static class UserContentRoots
{
    public static readonly string[] Names =
    {
        "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "OneDrive",
    };

    /// <summary>True when a volume-relative Windows path (e.g. <c>Users\alice\Downloads\x\y.zip</c>)
    /// sits AT or BELOW <c>Users\&lt;name&gt;\&lt;one of Names&gt;</c>.</summary>
    public static bool IsUnder(string? volumeRelativePath)
    {
        if (string.IsNullOrEmpty(volumeRelativePath))
            return false;
        var segments = volumeRelativePath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return segments.Length >= 3
            && segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase)
            && Names.Contains(segments[2], StringComparer.OrdinalIgnoreCase);
    }
}
