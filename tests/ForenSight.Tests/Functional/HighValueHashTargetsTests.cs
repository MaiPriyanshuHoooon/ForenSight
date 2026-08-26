using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Hashing scope beyond the catalog's own matches. The gap this closes: a known-bad sample in
/// Downloads matches no wallet/VPN/P2P rule, so it was never hashed and never matched even with a
/// million-entry set loaded.
/// </summary>
public sealed class HighValueHashTargetsTests
{
    private static (IReadOnlyList<(string Path, long? SizeBytes)> Candidates, FootprintLog Footprint) Resolve(
        Action<string> seed, IReadOnlyCollection<string>? removable = null)
    {
        using var home = new TempDirectory();
        seed(home.Path);
        var footprint = new FootprintLog();
        var context = new CollectionContext
        {
            TargetPath = home.Path,
            OutputDirectory = home.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = home.Path,
        };

        var previous = Environment.GetEnvironmentVariable("HOME");
        try
        {
            Environment.SetEnvironmentVariable("HOME", home.Path);
            return (HighValueHashTargets.Resolve("test.module", context, removable ?? Array.Empty<string>()), footprint);
        }
        finally { Environment.SetEnvironmentVariable("HOME", previous); }
    }

    [Fact]
    public void A_file_in_downloads_matching_no_category_becomes_a_hash_candidate()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return; // HOME redirection drives SpecialFolder.UserProfile on Unix only

        var (candidates, _) = Resolve(home =>
        {
            var downloads = Path.Combine(home, "Downloads");
            Directory.CreateDirectory(downloads);
            File.WriteAllBytes(Path.Combine(downloads, "dropper.exe"), new byte[55]);
        });

        var candidate = Assert.Single(candidates, c => c.Path.EndsWith("dropper.exe", StringComparison.Ordinal));
        // Size comes from the directory entry so the prefilter can reject without opening.
        Assert.Equal(55, candidate.SizeBytes);
    }

    [Fact]
    public void Removable_volume_roots_are_swept_too()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return;

        using var volume = new TempDirectory();
        File.WriteAllBytes(Path.Combine(volume.Path, "payload.bin"), new byte[16]);

        var (candidates, _) = Resolve(_ => { }, new[] { volume.Path });
        Assert.Contains(candidates, c => c.Path.EndsWith("payload.bin", StringComparison.Ordinal));
    }

    [Fact]
    public void The_sweep_discloses_which_roots_it_actually_covered()
    {
        if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return;

        var (_, footprint) = Resolve(home => Directory.CreateDirectory(Path.Combine(home, "Downloads")));
        var entry = Assert.Single(footprint.Snapshot(),
            e => e.Detail.Contains("high-value directory sweep", StringComparison.Ordinal));
        Assert.Contains("Downloads", entry.Detail);
        // A capped sweep that stayed silent would let a partial scan read as a full one.
        Assert.Contains("No root hit the cap", entry.Detail);
    }

    [Fact]
    public void No_resolvable_root_discloses_that_coverage_was_category_matches_only()
    {
        var (candidates, footprint) = Resolve(_ => { });
        if (candidates.Count > 0)
            return; // a real Desktop/Downloads exists on this host; the empty-path case is covered elsewhere

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("CATEGORY-MATCHED files only", StringComparison.Ordinal) &&
            e.Detail.Contains("could not be matched against any loaded hashset", StringComparison.Ordinal));
    }
}
