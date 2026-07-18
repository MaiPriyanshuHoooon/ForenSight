using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Elevation-split home-directory discovery, originally built for browser profile scanning
/// (docs/gateways/browser-artifacts.md §4/§5 #7, mirrors Gateway #1's normal-vs-admin split)
/// and reused verbatim by File Category Scanner's Home-rooted catalog rules
/// (docs/gateways/file-category.md §4 "never a hardcoded absolute path — home enumeration
/// only") — the same elevation split applies to both, so this stays a single shared helper
/// rather than being forked per caller. Unprivileged → current user's home only. Elevated →
/// current user's home plus every sibling home directory that actually exists on disk.
///
/// ponytail: a true "OS user list" (WMI Win32_UserAccount / macOS `dscl . -list /Users` /
/// Linux `/etc/passwd`) is the textbook-correct elevated-scope source and is the upgrade path
/// if account metadata (disabled accounts, non-standard home paths) ever matters here; this v1
/// discovers whatever home directories are actually present next to the current user's home,
/// which is sufficient for every caller today and adds no new OS-shell-out surface.
/// </summary>
internal static class BrowserHomes
{
    private static readonly HashSet<string> ExcludedHomeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Shared", "Public", "Default", "Default User", "All Users", "Guest", ".localized", "lost+found",
    };

    public static IReadOnlyList<string> ResolveHomeDirectories(string moduleId, CollectionContext context)
    {
        var current = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var elevated = Environment.IsPrivilegedProcess;

        // Caller-agnostic wording (not "Browser profile discovery") — this same call now backs
        // File Category Scanner's home-rooted rules too, and the footprint log must describe
        // what actually happened for whichever module recorded it.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Home directory discovery: privilege = {(elevated ? "elevated" : "unprivileged")}; " +
            $"scope = {(elevated ? "all resolved user homes" : "current user only")}.");

        if (!elevated || string.IsNullOrEmpty(current))
            return string.IsNullOrEmpty(current) ? Array.Empty<string>() : new[] { current };

        var homes = new List<string> { current };
        try
        {
            var parent = Directory.GetParent(current)?.FullName;
            if (parent is not null)
            {
                foreach (var dir in Directory.EnumerateDirectories(parent))
                {
                    if (string.Equals(dir, current, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var name = Path.GetFileName(dir);
                    if (ExcludedHomeNames.Contains(name))
                        continue;
                    homes.Add(dir);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Home directory discovery: could not enumerate sibling user homes — {ex.GetType().Name}: {ex.Message}.");
        }
        return homes;
    }
}
