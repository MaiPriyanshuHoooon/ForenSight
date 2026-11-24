using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Operator rule 2026-11-13: no module may scan a drive the operator did not select. Synthetic mount tables only.</summary>
public sealed class NoUnselectedVolumeTests
{
    private static readonly (string, string)[] MacMounts =
    {
        ("/", "apfs"), ("/System/Volumes/Data", "apfs"), ("/Volumes/exFAT", "exfat"), ("/Volumes/Sample", "apfs"),
    };
    private static readonly string[] MacCandidates = { "/Volumes/exFAT", "/Volumes/Sample" };

    [Fact]
    public void Mac_root_target_scans_no_external_volume_and_names_them_with_counts()
    {
        var log = new FootprintLog();
        var kept = FileCategoryEngine.ResolveRemovableRoots(HostOs.MacOS, "/", log, "crossplatform.filecategory", MacCandidates, MacMounts);

        Assert.Empty(kept);
        var line = Assert.Single(log.Snapshot(), e => e.Detail.Contains("Volume boundary")).Detail;
        Assert.Contains("2 other volumes were not entered", line);
        Assert.Contains("/Volumes/exFAT (exfat)", line);
    }

    [Theory]
    [InlineData("/Volumes/exFAT")]
    [InlineData("/Volumes/exFAT/case/evidence")]
    public void A_volume_that_holds_the_target_is_the_only_one_scanned(string target)
    {
        var kept = FileCategoryEngine.ResolveRemovableRoots(HostOs.MacOS, target, new FootprintLog(), "m", MacCandidates, MacMounts);
        Assert.Equal(new[] { "/Volumes/exFAT" }, kept);
    }

    [Fact]
    public void Even_with_an_unreadable_mount_table_a_Volumes_entry_stays_skipped()
    {
        var kept = FileCategoryEngine.ResolveRemovableRoots(HostOs.MacOS, "/", null, "m", MacCandidates, Array.Empty<(string, string)>());
        Assert.Empty(kept);
    }

    [Fact]
    public void Linux_removable_and_network_mounts_are_skipped_unless_they_are_the_target()
    {
        var mounts = new[] { ("/", "ext4"), ("/media/u/USB", "vfat"), ("/mnt/share", "cifs"), ("/run/media/u/X", "exfat") };
        var cands = new[] { "/media/u/USB", "/mnt/share", "/run/media/u/X" };
        Assert.Empty(FileCategoryEngine.ResolveRemovableRoots(HostOs.Linux, "/", null, "m", cands, mounts));
        Assert.Equal(new[] { "/mnt/share" }, FileCategoryEngine.ResolveRemovableRoots(HostOs.Linux, "/mnt/share/dir", null, "m", cands, mounts));
    }

    [Fact]
    public void Windows_other_drive_letters_are_skipped_unless_selected()
    {
        var log = new FootprintLog();
        var cands = new[] { @"D:\", @"E:\" };
        Assert.Empty(FileCategoryEngine.ResolveRemovableRoots(HostOs.Windows, @"C:\", log, "m", cands, Array.Empty<(string, string)>()));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("2 other volumes were not entered") && e.Detail.Contains(@"D:"));
        Assert.Equal(new[] { @"D:\" }, FileCategoryEngine.ResolveRemovableRoots(HostOs.Windows, @"D:\evidence", null, "m", cands, Array.Empty<(string, string)>()));
    }

    [Fact]
    public void FilterVolumes_keeps_the_system_volume_group_and_drops_externals()
    {
        var kept = MountBoundary.FilterVolumes(new[] { "/System/Volumes/Data", "/Volumes/exFAT" }, "/", HostOs.MacOS, null, "m", "x", MacMounts);
        Assert.Equal(new[] { "/System/Volumes/Data" }, kept);
    }

    // Tripwire: any source file that enumerates mounted drives must route through MountBoundary, or be a listed non-scan use.
    private static readonly string[] NonScanDriveUses =
    {
        "MemoryAcquirerRunner.cs",   // free space of the --output drive
        "RamCapacityCheck.cs",       // free space of the --output drive
        "UnlockedFileReader.cs",     // free space of the destination
        "PathLocality.cs",           // DriveType of a path an artifact names; nothing is read
        "LnkJumpListCollector.cs",   // same: network-drive test of a shortcut target
        // EXEMPT by operator decision 2026-11-13 (docs/decisions/file-category.md amendment): fixed-path, OS-kept records, never a tree walk.
        "FsEventsCollector.cs",      // .fseventsd of mounted volumes
        "MacSpotlightCollector.cs",  // .Spotlight-V100 of mounted volumes
        "EncryptionScan.cs",         // first-sector encryption state of attached drives (device metadata)
        "RecycleTrashCollector.cs",  // .Trashes/<uid> on /Volumes/* (merged into the user's Trash by Finder)
    };

    [Fact]
    public void Every_source_file_enumerating_drives_goes_through_MountBoundary_or_is_a_listed_non_scan_use()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !File.Exists(Path.Combine(dir, "ForenSight.sln"))) dir = Path.GetDirectoryName(dir);
        if (dir is null) return;   // not a source checkout

        var offenders = Directory.EnumerateFiles(Path.Combine(dir, "src", "ForenSight.Modules"), "*.cs", SearchOption.AllDirectories)
            .Where(f => string.Join("\n", File.ReadAllLines(f).Where(l => !l.TrimStart().StartsWith("//"))) is var t && (t.Contains("DriveInfo.GetDrives") || t.Contains("EnumerateDirectories(\"/Volumes") || t.Contains("SafeEnumerateEntries(volumesRoot)"))
                        && !t.Contains("MountBoundary") && !NonScanDriveUses.Contains(Path.GetFileName(f)))
            .Select(Path.GetFileName).ToList();

        Assert.True(offenders.Count == 0, "Reads drives without MountBoundary: " + string.Join(", ", offenders));
    }
    [Fact]
    public void A_relative_target_is_resolved_before_the_volume_rule()
    {
        if (OperatingSystem.IsWindows()) return;   // Unix mount rule; the cwd sits on '/', never on /Volumes/exFAT
        var os = HostOsDetector.Current;
        var b = new MountBoundary("relative-dir", os, new[] { ("/", os == HostOs.MacOS ? "apfs" : "ext4"), ("/Volumes/exFAT", "exfat") });
        Assert.True(b.IsTargetVolume("/"));
    }

    [Fact]
    public void A_unc_target_matches_no_drive_letter()
    {
        Assert.False(new MountBoundary(@"\\server\share\case", HostOs.Windows, Array.Empty<(string, string)>()).IsTargetVolume(@"C:\"));
        Assert.False(new MountBoundary(@"\\?\UNC\server\share", HostOs.Windows, Array.Empty<(string, string)>()).IsTargetVolume(@"C:\"));
    }

    [Fact]
    public void Mount_paths_compare_case_insensitively_on_macOS_and_exactly_on_Linux()
    {
        Assert.True(new MountBoundary("/", HostOs.MacOS, MacMounts).ShouldSkip("/volumes/EXFAT"));
        Assert.False(new MountBoundary("/", HostOs.Linux, new[] { ("/", "ext4"), ("/media/u/USB", "vfat") }).ShouldSkip("/media/u/usb"));
    }

    [Fact]
    public void Wide_hash_root_on_Unix_is_the_targets_own_mount_not_slash()
    {
        if (OperatingSystem.IsWindows()) return;
        Assert.Equal(new[] { "/dev" }, HighValueHashTargets.VolumeRoots(HostOsDetector.Current, "/dev"));   // devfs/devtmpfs: a real non-system mount on both
        Assert.Equal(new[] { "/" }, HighValueHashTargets.VolumeRoots(HostOsDetector.Current, "/"));
    }
}
