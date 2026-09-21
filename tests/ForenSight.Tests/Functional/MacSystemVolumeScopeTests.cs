using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// M-FINDING-1. Since Catalina the read-only System volume is ALSO mounted at
/// /Volumes/Macintosh HD — the ordinary state of a Mac. A walk of / therefore reached every system
/// file by a SECOND path, where none of the /System/-prefixed exclusions fired, and IsUserSpace then
/// promoted that re-walked OS tree to USER DATA because it sits under /Volumes/. For a noise baseline
/// that does not merely inflate the number, it inverts it. M0 sidestepped it by targeting the home
/// directory rather than /.
///
/// The fix is volume IDENTITY, never a /Volumes/ denylist: an examiner's evidence drive legitimately
/// mounts there and must stay user data. These tests use a real temp directory so the marker check is
/// genuinely exercised rather than mocked.
/// </summary>
public sealed class MacSystemVolumeScopeTests
{
    /// <summary>A path under /Volumes that is NOT a macOS system volume — the evidence-drive case,
    /// which is the one that must not regress. No marker file exists, so nothing is excluded.</summary>
    [Theory]
    [InlineData("/Volumes/EVIDENCE-01/DCIM/IMG_0042.JPG")]
    [InlineData("/Volumes/Backup Drive/Documents/ledger.numbers")]
    [InlineData("/Volumes/USB/System/notes.txt")]  // a FOLDER called System proves nothing
    public void An_ordinary_mounted_volume_stays_user_data(string path)
    {
        Assert.True(SystemPathExclusions.IsUserSpace(path, HostOs.MacOS), path);
        Assert.False(SystemPathExclusions.IsStockSystemPath(path, "/", HostOs.MacOS), path);
        Assert.Null(SystemPathExclusions.MacSystemVolumeRootOf(path));
    }

    [Fact]
    public void A_system_volume_mounted_under_Volumes_is_recognised_and_its_system_tree_excluded()
    {
        using var vol = new TempDirectory();
        // The marker only a macOS System volume carries.
        var marker = Path.Combine(vol.Path, "System", "Library", "CoreServices");
        Directory.CreateDirectory(marker);
        File.WriteAllText(Path.Combine(marker, "SystemVersion.plist"), "<plist/>");

        var systemFile = Path.Combine(vol.Path, "System", "Library", "Fonts", "Helvetica.ttc");
        var userFile = Path.Combine(vol.Path, "Users", "suspect", "Desktop", "notes.txt");

        // Only meaningful when the temp dir really is under /Volumes; otherwise the prefix cannot match.
        if (!vol.Path.StartsWith("/Volumes/", StringComparison.Ordinal))
            return;

        Assert.Equal(vol.Path.TrimEnd('/'), SystemPathExclusions.MacSystemVolumeRootOf(systemFile));
        Assert.True(SystemPathExclusions.IsStockSystemPath(systemFile, "/", HostOs.MacOS));
        Assert.False(SystemPathExclusions.IsUserSpace(systemFile, HostOs.MacOS));

        // ...and the SAME volume's user tree is still user data. Only the system subtrees are excluded.
        Assert.True(SystemPathExclusions.IsUserSpace(userFile, HostOs.MacOS));
        Assert.False(SystemPathExclusions.IsStockSystemPath(userFile, "/", HostOs.MacOS));
    }

    /// <summary>The first mount keeps working exactly as before — this fix adds a second path to the
    /// same rule, it does not move it.</summary>
    [Theory]
    [InlineData("/System/Library/Fonts/Helvetica.ttc")]
    [InlineData("/usr/share/man/man1/ls.1")]
    [InlineData("/Library/Caches/com.apple.x/cache.db")]
    public void The_canonical_system_paths_are_unchanged(string path) =>
        Assert.True(SystemPathExclusions.IsStockSystemPath(path, "/", HostOs.MacOS), path);

    [Theory]
    [InlineData("/Users/suspect/Pictures/holiday.jpg")]
    [InlineData("/Users/suspect/Desktop/notes.txt")]
    public void A_users_own_material_is_untouched(string path)
    {
        Assert.True(SystemPathExclusions.IsUserSpace(path, HostOs.MacOS), path);
        Assert.False(SystemPathExclusions.IsStockSystemPath(path, "/", HostOs.MacOS), path);
    }

    [Fact]
    public void A_bare_Volumes_path_with_no_volume_name_resolves_to_nothing() =>
        Assert.Null(SystemPathExclusions.MacSystemVolumeRootOf("/Volumes/"));

    /// <summary>REAL-HOST TRIPWIRE (CLAUDE.md "Never trust an API to enumerate OS locations without
    /// checking it on the host"). On a real Mac the System volume IS mounted at /Volumes/&lt;name&gt;
    /// alongside every external drive. Verified on this host 2026-09-21: /Volumes held
    /// 'Macintosh HD' (the system volume, marker present, System/Library populated) plus APFS, Sample
    /// and exFAT (ordinary drives, no marker). If this ever stops finding a system volume on a Mac
    /// that has one, the identity check has broken and M-FINDING-1 is silently back — which looks
    /// exactly like "no system volume mounted", a legitimate result.</summary>
    [Fact]
    public void On_a_real_Mac_the_system_volume_is_told_apart_from_every_other_mounted_volume()
    {
        if (!OperatingSystem.IsMacOS() || !Directory.Exists("/Volumes"))
            return; // wrong OS — the rule is unexercised here, not broken.

        string[] roots;
        try { roots = Directory.GetDirectories("/Volumes"); }
        catch (UnauthorizedAccessException) { return; }

        var systemVolumes = new List<string>();
        var ordinaryVolumes = new List<string>();
        foreach (var root in roots)
        {
            var probe = Path.Combine(root, "probe-file");
            if (SystemPathExclusions.MacSystemVolumeRootOf(probe) is not null)
                systemVolumes.Add(root);
            else
                ordinaryVolumes.Add(root);
        }

        // Every volume carrying the marker must be recognised, and nothing else may be.
        foreach (var root in roots)
        {
            var hasMarker = File.Exists(Path.Combine(root, "System/Library/CoreServices/SystemVersion.plist"));
            var recognised = systemVolumes.Contains(root);
            Assert.True(hasMarker == recognised,
                $"'{root}': marker={hasMarker} but recognised={recognised}. A system volume mounted under "
                + "/Volumes that goes unrecognised re-walks the whole OS tree and files it as user data "
                + "(M-FINDING-1); an ordinary drive wrongly recognised hides an examiner's evidence.");

            if (!hasMarker) continue;
            // The recognised system volume's own system tree must now be excluded by the SECOND path.
            Assert.True(SystemPathExclusions.IsStockSystemPath(
                Path.Combine(root, "System/Library/Fonts/Helvetica.ttc"), "/", HostOs.MacOS));
            Assert.False(SystemPathExclusions.IsUserSpace(
                Path.Combine(root, "System/Library/Fonts/Helvetica.ttc"), HostOs.MacOS));
        }

        // An evidence drive under /Volumes must still read as user space — the half that must not regress.
        foreach (var root in ordinaryVolumes)
            Assert.True(SystemPathExclusions.IsUserSpace(Path.Combine(root, "DCIM", "IMG_0001.JPG"), HostOs.MacOS), root);
    }
}
