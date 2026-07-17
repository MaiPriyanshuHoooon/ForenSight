using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Elevation-split home-directory discovery for browser profile scanning
/// (docs/gateways/browser-artifacts.md §4/§5 #7, mirrors Gateway #1's normal-vs-admin split).
/// Unprivileged → current user's home only. Elevated → current user's home plus every sibling
/// home directory that actually exists on disk.
///
/// ponytail: a true "OS user list" (WMI Win32_UserAccount / macOS `dscl . -list /Users` /
/// Linux `/etc/passwd`) is the textbook-correct elevated-scope source and is the upgrade path
/// if account metadata (disabled accounts, non-standard home paths) ever matters here; this v1
/// discovers whatever home directories are actually present next to the current user's home,
/// which is sufficient to find the profile data that is the point of this module and adds no
/// new OS-shell-out surface to an already-large module.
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

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Browser profile discovery: privilege = {(elevated ? "elevated" : "unprivileged")}; " +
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
                $"Browser profile discovery: could not enumerate sibling user homes — {ex.GetType().Name}: {ex.Message}.");
        }
        return homes;
    }
}
