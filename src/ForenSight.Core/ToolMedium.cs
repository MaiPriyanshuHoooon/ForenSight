using System.Globalization;

namespace ForenSight.Core;

/// <summary>
/// The tool medium's own root — the directory holding <c>cases/</c>, <c>versions/</c>, the
/// <c>current</c> pointer and <c>sidecar/</c> (ship plan §4.1).
///
/// Resolved exactly the way <see cref="SidecarBase"/> resolves the sidecar, and for the same reason:
/// on a shipping stick the binary and those folders sit side by side, but in a build tree the binary
/// is buried in bin/&lt;config&gt;/&lt;tfm&gt;/ while the medium layout lives at the repo root. Writing
/// a case folder into the bin directory would be silently wrong rather than loudly broken.
///
/// Writing here is NOT writing to the target. The read-only pillar is about the machine under
/// examination; the medium is ours (ship plan §4.1a note 3).
/// </summary>
public static class ToolMedium
{
    /// <summary>Forced-rollback records left by `triage update rollback --force-rollback`, disclosed on the next scan.</summary>
    public const string DisclosureFileName = "update-disclosure.log";

    /// <summary>The binary's own directory on a flat stick, else the nearest ancestor holding sidecar/, versions/ or cases/.</summary>
    public static string Root()
    {
        var baseDirectory = AppContext.BaseDirectory;
        if (SidecarBase.HasAnyDataset(baseDirectory))
            return baseDirectory;

        for (var dir = SafeDirectory(baseDirectory); dir is not null; dir = dir.Parent)
        {
            if (SidecarBase.HasAnyDataset(Path.Combine(dir.FullName, "sidecar"))
                || DirectoryExists(Path.Combine(dir.FullName, "versions"))
                || DirectoryExists(Path.Combine(dir.FullName, "cases")))
                return dir.FullName;
        }

        return baseDirectory;
    }

    /// <summary>The one-line pointer file naming which installed version is current.</summary>
    public const string PointerFileName = "current";

    /// <summary>The version the `current` pointer names, or null when this is not an update-managed medium.</summary>
    public static string? CurrentVersion(string? root = null)
    {
        try
        {
            var path = Path.Combine(root ?? Root(), PointerFileName);
            if (!File.Exists(path))
                return null;
            var value = File.ReadAllText(path).Trim();
            return IsSafeVersionName(value) ? value : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>One plain sentence relating the build that actually ran to the pointer, for the report header (ship plan §1.1).</summary>
    public static string VersionPointerState(string runningVersion, string? currentVersion) =>
        currentVersion is null
            ? "Not an update-managed medium"
            : string.Equals(currentVersion, runningVersion, StringComparison.OrdinalIgnoreCase)
                ? "Matches the running build"
                : $"Mismatch: the pointer names {currentVersion}; this report was produced by {runningVersion}";

    /// <summary>A pointer value is a directory name under versions/ and nothing else — never a path.</summary>
    private static bool IsSafeVersionName(string name) =>
        !string.IsNullOrWhiteSpace(name) && name != "." && name != ".." &&
        name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 &&
        name.IndexOf('/') < 0 && name.IndexOf('\\') < 0;

    /// <summary>The default --output root. Never inside versions/, so case data survives an update AND a rollback (§4.1a).</summary>
    public static string DefaultCasesDirectory() => Path.Combine(Root(), "cases");

    /// <summary>Appends one timestamped disclosure line to the medium's update log. Never throws; returns false when the line was not written, so a caller that must not proceed undisclosed can refuse.</summary>
    public static bool RecordDisclosure(string root, string detail)
    {
        try
        {
            File.AppendAllText(Path.Combine(root, DisclosureFileName),
                DateTimeOffset.UtcNow.ToString("u", CultureInfo.InvariantCulture) + "  " + detail + Environment.NewLine);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }

    /// <summary>Every disclosure line left on the medium. Absent or unreadable = none.</summary>
    public static IReadOnlyList<string> Disclosures(string? root = null)
    {
        try
        {
            var path = Path.Combine(root ?? Root(), DisclosureFileName);
            return File.Exists(path)
                ? File.ReadAllLines(path).Where(l => !string.IsNullOrWhiteSpace(l)).ToList()
                : Array.Empty<string>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return Array.Empty<string>();
        }
    }

    private static bool DirectoryExists(string path)
    {
        try { return Directory.Exists(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return false; }
    }

    private static DirectoryInfo? SafeDirectory(string path)
    {
        try { return new DirectoryInfo(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }
}
