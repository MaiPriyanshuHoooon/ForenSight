using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Registry;

namespace ForenSight.Modules.Windows;

/// <summary>
/// W-INSTALLROOT (docs/ANALYSIS-WINDOWS-NOISE-R2.md orchestrator table, §2.1/§2.3): a path under an
/// <c>InstallLocation</c> Windows' own Uninstall registry keys record — the per-user analogue of
/// round one's W-VENDORROOT, an installer's own declared payload root instead of Program Files.
/// Reads the on-disk SOFTWARE hive (HKLM + WOW6432Node) and every user's NTUSER.DAT (HKCU) directly,
/// the same "raw hive file, not the live registry" posture every Gateway #15 phase-1a collector uses
/// — mirrors <see cref="RunKeysCollector"/>'s per-user hive walk rather than reusing
/// <c>WindowsOsMetricsCollector</c>'s (a different Gateway module; each collector here reads its own
/// state independently, per the codebase's existing pattern).
///
/// THE GUARD, and the reason this cannot trust <c>InstallLocation</c> blindly: it is WRITTEN BY THE
/// INSTALLER, so a malicious/broken one could claim <c>C:\Users\x\Documents</c> as its install root
/// and this rule would then classify-then-drop every document in it. Rejected outright: a volume
/// root, a bare profile root (<c>Users\&lt;name&gt;</c>), <c>AppData</c>/<c>Roaming</c>/<c>Local</c>/
/// <c>LocalLow</c> THEMSELVES, or a location that equals or is an ancestor of a user-content root
/// (Desktop/Documents/Downloads/Pictures/Videos/Music/OneDrive).
/// </summary>
internal static class InstallRootScope
{
    private const int MaxUserProfiles = 200; // targeted enumeration, never a full-disk crawl

    private static readonly string[] UserContentRootNames =
    {
        "desktop", "documents", "downloads", "pictures", "videos", "music", "onedrive",
    };

    /// <summary>Every safe, volume-relative <c>InstallLocation</c> found across HKLM (64-bit +
    /// WOW6432Node) and every readable user's HKCU — deduplicated, hostile/unsafe ones already
    /// filtered out by <see cref="IsUnsafeInstallLocation"/>.</summary>
    public static IReadOnlyList<string> Resolve(
        string moduleId, CollectionContext context, WindowsRawVolumeReader? raw, CancellationToken ct)
    {
        var locations = new List<string>();
        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var softwarePath = Path.Combine(windowsDir, "System32", "config", "SOFTWARE");
        var software = WindowsHiveAccess.TryOpenHive(moduleId, context, raw, softwarePath, "W-INSTALLROOT");
        if (software is not null)
        {
            CollectFromUninstallTree(software, @"Microsoft\Windows\CurrentVersion\Uninstall", locations);
            CollectFromUninstallTree(software, @"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", locations);
        }

        var usersRoot = Directory.GetParent(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))?.FullName;
        if (usersRoot is not null && Directory.Exists(usersRoot))
        {
            IReadOnlyList<string> userDirs;
            try { userDirs = Directory.EnumerateDirectories(usersRoot).Take(MaxUserProfiles).ToList(); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { userDirs = Array.Empty<string>(); }

            foreach (var userDir in userDirs)
            {
                ct.ThrowIfCancellationRequested();
                var ntUserPath = Path.Combine(userDir, "NTUSER.DAT");
                var bytes = WindowsHiveAccess.TryReadFileBytes(moduleId, context, raw, ntUserPath);
                if (bytes is null)
                    continue;
                RegistryHive userHive;
                try
                {
                    userHive = new RegistryHive(bytes, ntUserPath);
                    if (!userHive.ParseHive())
                        continue;
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { continue; }
                CollectFromUninstallTree(userHive, @"Software\Microsoft\Windows\CurrentVersion\Uninstall", locations);
            }
        }

        return locations.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static void CollectFromUninstallTree(RegistryHive hive, string keyPath, List<string> into)
    {
        var root = hive.GetKey(keyPath);
        if (root is null)
            return;
        foreach (var app in root.SubKeys)
        {
            var value = app.Values.FirstOrDefault(v => v.ValueName.Equals("InstallLocation", StringComparison.OrdinalIgnoreCase))
                ?.ValueData;
            if (Normalize(value) is { } normalized)
                into.Add(normalized);
        }
    }

    /// <summary>Strips a leading drive letter (registry data carries an absolute path; every other
    /// path this rule is compared against is volume-relative) and a trailing separator, then rejects
    /// anything the guard flags. Null for empty/whitespace/unsafe input.</summary>
    internal static string? Normalize(string? installLocation)
    {
        if (string.IsNullOrWhiteSpace(installLocation))
            return null;
        var p = installLocation.Trim().Trim('"');
        if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':')
            p = p[2..];
        p = p.Trim('\\', '/').Replace('/', '\\');
        return p.Length == 0 || IsUnsafeInstallLocation(p) ? null : p;
    }

    /// <summary>The guard (see the type doc): true when <paramref name="volumeRelative"/> is too
    /// broad to safely classify-then-drop everything beneath it. Pure and directly testable — the
    /// regression this exists to prevent is a hostile <c>InstallLocation</c> of
    /// <c>C:\Users\x\Documents</c> filtering every document in it.</summary>
    internal static bool IsUnsafeInstallLocation(string volumeRelative)
    {
        var segments = volumeRelative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
            return true; // volume root

        if (!segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase))
            return false; // not under a user profile at all -- Program Files, ProgramData, etc.

        if (segments.Length <= 2)
            return true; // "Users" alone, or a bare profile root "Users\<name>" -- ancestor of everything in it

        if (segments.Length == 3 && segments[2].Equals("AppData", StringComparison.OrdinalIgnoreCase))
            return true; // "Users\<name>\AppData" itself

        if (segments.Length == 4 && segments[2].Equals("AppData", StringComparison.OrdinalIgnoreCase)
            && segments[3] is "Roaming" or "Local" or "LocalLow")
            return true; // "Users\<name>\AppData\(Roaming|Local|LocalLow)" itself

        if (segments.Length == 3 && UserContentRootNames.Contains(segments[2], StringComparer.OrdinalIgnoreCase))
            return true; // equals a user-content root, e.g. "Users\<name>\Documents"

        return false;
    }

    /// <summary>True when a volume-relative <paramref name="path"/> sits at or under one of the
    /// resolved install-root markers. Boundary-checked like every other scope in this suite.</summary>
    public static bool IsUnder(string? path, IReadOnlyList<string> markers)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        foreach (var marker in markers)
        {
            if (path.Length < marker.Length || !path.StartsWith(marker, StringComparison.OrdinalIgnoreCase))
                continue;
            if (path.Length == marker.Length || path[marker.Length] == '\\')
                return true;
        }
        return false;
    }

    /// <summary>Classify-then-drop (CLAUDE.md §2a): user-space install roots are suspect-writable, so
    /// a matching fact is STAMPED, not hard-excluded.</summary>
    public static Fact TryStamp(Fact fact, IReadOnlyList<string> markers, ref int stamped)
    {
        if (!IsUnder(fact.Fields.GetValueOrDefault("path"), markers))
            return fact;
        stamped++;
        var fields = new Dictionary<string, string?>(fact.Fields)
        {
            [NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise,
            [NoiseClassifier.NoiseReasonField] =
                "under an InstallLocation Windows' own Uninstall registry keys record for an installed " +
                "application — the installer's own declared payload root, guarded against a hostile " +
                "InstallLocation claiming a volume root, a profile root or a user-content root.",
        };
        return fact with { Fields = fields };
    }
}
