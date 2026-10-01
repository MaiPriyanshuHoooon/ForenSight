using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Self-carve guard (plan rule 1): the decision is pure, so every OS's shape is tested off-host.</summary>
public sealed class CarveGuardTests
{
    private static HashSet<string> S(params string[] v) => new(v, StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void Shared_id_refuses_a_different_device_allows_and_unresolved_fails_closed()
    {
        Assert.True(CarveGuard.Evaluate(S("a"), S("a", "b"), false, "s", "o").Refuse);
        Assert.False(CarveGuard.Evaluate(S("a"), S("b"), false, "s", "o").Refuse);
        Assert.True(CarveGuard.Evaluate(S("a"), null, false, "s", "o").Refuse);
        Assert.True(CarveGuard.Evaluate(S("a"), S(), false, "s", "o").Refuse);
        Assert.False(CarveGuard.Evaluate(S("a"), null, true, "s", "o").Refuse);
    }

    // A fake /sys: devices/.../sda/sda1 is real, class/block/sda1 and dev/block/8:1 link to it, as on a kernel.
    private static string FakeSys(TempDirectory dir, params (string Disk, string Part, string MajMin)[] parts)
    {
        var sys = dir.Path;
        Directory.CreateDirectory(Path.Combine(sys, "class", "block"));
        Directory.CreateDirectory(Path.Combine(sys, "dev", "block"));
        foreach (var (disk, part, majMin) in parts)
        {
            var real = Path.Combine(sys, "devices", disk, part);
            Directory.CreateDirectory(real);
            File.WriteAllText(Path.Combine(real, "partition"), "1");
            Directory.CreateSymbolicLink(Path.Combine(sys, "class", "block", part), real);
            Directory.CreateSymbolicLink(Path.Combine(sys, "dev", "block", majMin), real);
        }
        return sys;
    }

    [Fact]
    public void Linux_same_device_partition_of_the_surface_disk_and_tmpfs()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        using var dir = new TempDirectory();
        var sys = FakeSys(dir, ("sda", "sda1", "8:1"));

        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "/dev/sda1", "ext4", "8:1", sys).Refuse);    // same device
        Assert.True(CarveGuard.LinuxDecide("/dev/sda", "/dev/sda1", "ext4", "8:1", sys).Refuse);     // partition of the carved disk
        Assert.False(CarveGuard.LinuxDecide("/dev/sdb1", "/dev/sda1", "ext4", "8:1", sys).Refuse);   // another disk
        Assert.False(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, null, new[] { "Filename Type" }).Refuse);     // RAM-backed
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "server:/x", "nfs4", "0:45", sys).Refuse);   // not provable
    }

    [Fact]
    public void Linux_dev_root_with_no_class_block_entry_resolves_by_major_minor_and_otherwise_fails_closed()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        using var dir = new TempDirectory();
        var sys = FakeSys(dir, ("sda", "sda1", "8:1"));
        // /dev/root has no /sys/class/block/root; MAJ:MIN 8:1 still names sda1 -> same device as the surface -> refuse.
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "/dev/root", "ext4", "8:1", sys).Refuse);
        Assert.False(CarveGuard.LinuxDecide("/dev/sdb1", "/dev/root", "ext4", "8:1", sys).Refuse);
        // Nothing resolves at all: must NOT allow just because the names differ.
        var unknown = CarveGuard.LinuxDecide("/dev/sdb1", "/dev/root", "ext4", "259:9", sys);
        Assert.True(unknown.Refuse);
        Assert.Contains("could not prove", unknown.Reason);
        Assert.Empty(CarveGuard.Ancestry("root", Path.Combine(sys, "class", "block")));
    }

    [Fact]
    public void Linux_mount_point_with_a_space_is_matched_after_octal_unescape()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        var lines = new[]
        {
            "22 1 8:2 / / rw - ext4 /dev/sda2 rw",
            @"90 22 8:17 / /mnt/my\040evidence\134disk rw - ext4 /dev/sdb1 rw",
        };
        var m = LinuxDeletedCollector.ResolveMount("/mnt/my evidence\\disk/out", lines);
        Assert.Equal(("/dev/sdb1", "ext4", "8:17"), m);   // used to fall back to "/" and pick the root disk
        Assert.Equal("a b\\c\td", LinuxDeletedCollector.UnescapeMountinfo(@"a\040b\134c\011d"));
    }

    [Fact]
    public void Output_through_a_symlink_is_judged_by_where_it_really_lands()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var real = Directory.CreateDirectory(Path.Combine(dir.Path, "real", "deeper")).FullName;
        var link = Path.Combine(dir.Path, "link");
        Directory.CreateSymbolicLink(link, Path.Combine(dir.Path, "real"));
        var canonReal = CarveGuard.CanonicalPath(real);   // the temp root itself may be a symlink (macOS /var)
        Assert.NotEqual(Path.Combine(link, "deeper"), canonReal);
        Assert.Equal(canonReal, CarveGuard.CanonicalPath(Path.Combine(link, "deeper")));
        Assert.Equal(canonReal + Path.DirectorySeparatorChar + "new", CarveGuard.CanonicalPath(Path.Combine(link, "deeper", "new")));
    }

    [Fact]
    public void Linux_device_mapper_slaves_are_followed_to_the_surface()
    {
        using var dir = new TempDirectory();
        var sys = FakeSys(dir);
        var cb = Path.Combine(sys, "class", "block");
        Directory.CreateDirectory(Path.Combine(cb, "dm-0", "slaves"));
        Directory.CreateDirectory(Path.Combine(cb, "dm-1", "slaves"));
        File.WriteAllText(Path.Combine(cb, "dm-0", "slaves", "dm-1"), "");   // lvm on luks
        File.WriteAllText(Path.Combine(cb, "dm-1", "slaves", "nvme0n1p3"), "");

        Assert.True(CarveGuard.LinuxDecide("/dev/nvme0n1p3", "/dev/dm-0", "ext4", "", sys).Refuse);
        Assert.False(CarveGuard.LinuxDecide("/dev/nvme1n1p3", "/dev/dm-0", "ext4", "", sys).Refuse);
    }

    private static string AddLoop(string sys, string loopName, string majMin, string backingFile)
    {
        var real = Path.Combine(sys, "devices", "virtual", loopName);
        Directory.CreateDirectory(Path.Combine(real, "loop"));
        File.WriteAllText(Path.Combine(real, "loop", "backing_file"), backingFile + "\n");
        Directory.CreateSymbolicLink(Path.Combine(sys, "class", "block", loopName), real);
        Directory.CreateSymbolicLink(Path.Combine(sys, "dev", "block", majMin), real);
        return loopName;
    }

    [Fact]
    public void Linux_loop_device_output_follows_its_backing_file_to_the_surface()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        using var dir = new TempDirectory();
        var sys = FakeSys(dir, ("sda", "sda1", "8:1"), ("sdb", "sdb1", "8:17"));
        AddLoop(sys, "loop0", "7:0", "/mnt/images/disk.img");

        // Backing file lives on sda1 = the carve surface -> refuse.
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "/dev/loop0", "ext4", "7:0", sys, _ => ("/dev/sda1", "ext4", "8:1")).Refuse);
        // Backing file lives on another disk -> allow.
        Assert.False(CarveGuard.LinuxDecide("/dev/sda1", "/dev/loop0", "ext4", "7:0", sys, _ => ("/dev/sdb1", "ext4", "8:17")).Refuse);
        // Backing file on a mount we cannot resolve, or no resolver at all -> fail closed.
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "/dev/loop0", "ext4", "7:0", sys, _ => null).Refuse);
        Assert.True(CarveGuard.LinuxDecide("/dev/sdb1", "/dev/loop0", "ext4", "7:0", sys).Refuse);
    }

    [Fact]
    public void Linux_tmpfs_output_is_refused_when_swap_sits_on_the_carve_surface()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        using var dir = new TempDirectory();
        var sys = FakeSys(dir, ("sda", "sda1", "8:1"), ("sdb", "sdb2", "8:18"));
        const string header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority";
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, null, new[] { header, "/dev/sda1 partition 1024 0 -2" }).Refuse);
        Assert.True(CarveGuard.LinuxDecide("/dev/sda", "tmpfs", "tmpfs", "0:40", sys, null, new[] { header, "/dev/sda1 partition 1024 0 -2" }).Refuse);   // partition of the surface disk
        Assert.False(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, null, new[] { header, "/dev/sdb2 partition 1024 0 -2" }).Refuse);
        Assert.False(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, null, new[] { header }).Refuse);
        // A swap FILE is followed to its filesystem; one that cannot be tied to a device is refused.
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, _ => ("/dev/sda1", "ext4", "8:1"), new[] { header, "/swapfile file 1024 0 -2" }).Refuse);
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, null, new[] { header, "/swapfile file 1024 0 -2" }).Refuse);
    }

    [Fact]
    public void Linux_ancestry_past_the_node_limit_is_incomplete_and_the_decision_refuses()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        using var dir = new TempDirectory();
        var sys = FakeSys(dir, ("sda", "sda1", "8:1"));
        var cb = Path.Combine(sys, "class", "block");
        var slaves = Directory.CreateDirectory(Path.Combine(cb, "dm-0", "slaves")).FullName;
        for (var i = 0; i < 80; i++) File.WriteAllText(Path.Combine(slaves, $"node{i}"), "");

        CarveGuard.Ancestry("dm-0", cb, out var complete);
        Assert.False(complete);
        var r = CarveGuard.LinuxDecide("/dev/sdb1", "/dev/dm-0", "ext4", "", sys);
        Assert.True(r.Refuse);
        Assert.Contains("walk limit", r.Reason);
    }

    [Fact]
    public void Mac_disk_image_and_Windows_virtual_disk_outputs_cannot_be_proven_off_the_surface()
    {
        Assert.True(CarveGuard.MacDecide("/dev/rdisk4", "/dev/disk5", "disk5s1", null, diskImageOutput: true).Refuse);
        Assert.False(CarveGuard.MacDecide("/dev/rdisk4", "/dev/disk5", "disk5s1", null, diskImageOutput: false).Refuse);
        var info = MacDeletedCollector.ParseDiskutilInfo("   Device Identifier:  disk5s1\n   Protocol:  Disk Image\n   APFS Container Reference:  disk5\n");
        Assert.True(info.IsDiskImage);
        Assert.False(MacDeletedCollector.ParseDiskutilInfo("   Protocol:  Apple Fabric\n").IsDiskImage);

        Assert.True(CarveGuard.WindowsBusIsVirtual(14));    // BusTypeVirtual
        Assert.True(CarveGuard.WindowsBusIsVirtual(15));    // BusTypeFileBackedVirtual (VHD/VHDX)
        Assert.False(CarveGuard.WindowsBusIsVirtual(11));   // SATA
        Assert.False(CarveGuard.WindowsBusIsVirtual(null));
    }

    [Fact]
    public void Windows_bus_type_unknown_virtual_and_storage_spaces_refuse_and_real_buses_do_not()
    {
        Assert.NotNull(CarveGuard.WindowsBusRefusal(null));   // unprovable
        Assert.NotNull(CarveGuard.WindowsBusRefusal(14));
        Assert.NotNull(CarveGuard.WindowsBusRefusal(15));
        Assert.NotNull(CarveGuard.WindowsBusRefusal(16));     // Storage Spaces
        Assert.Null(CarveGuard.WindowsBusRefusal(11));        // SATA
        Assert.Null(CarveGuard.WindowsBusRefusal(7));         // USB
    }

    [Fact]
    public void Linux_tmpfs_output_with_unreadable_swap_list_is_refused()
    {
        if (OperatingSystem.IsWindows()) return;   // Linux mountinfo paths do not resolve on Windows
        using var dir = new TempDirectory();
        var sys = FakeSys(dir, ("sda", "sda1", "8:1"));
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", "0:40", sys, null, null).Refuse);
    }

    [Fact]
    public void Windows_final_path_comes_from_a_handle_on_the_real_directory_and_is_null_elsewhere()
    {
        using var dir = new TempDirectory();
        var final = CarveGuard.WindowsFinalPath(dir.Path);
        if (!OperatingSystem.IsWindows()) { Assert.Null(final); return; }
        Assert.NotNull(final);
        Assert.StartsWith(@"\\?\", final);
    }

    [Theory]
    [InlineData("/dev/rdisk3", "/dev/disk3", "disk3s5", "disk0s2", true)]    // surface = the output's container
    [InlineData("/dev/rdisk3s5", "/dev/disk3", "disk3s5", "disk0s2", true)]  // surface = the output's volume
    [InlineData("/dev/rdisk0s2", "/dev/disk3", "disk3s5", "disk0s2", true)]  // surface = the container's physical store
    [InlineData("/dev/rdisk0", "/dev/disk3", "disk3s5", "disk0s2", true)]    // whole disk under the store
    [InlineData("/dev/rdisk3s1", "/dev/disk3", "disk3s5", "disk0s2", true)]  // another APFS volume of the output's container (widened to diskN)
    [InlineData("/dev/rdisk0s1", "/dev/disk3", "disk3s5", "disk0s2", false)] // a different partition of the store's disk is not the container
    [InlineData("/dev/rdisk4", "/dev/disk3", "disk3s5", "disk0s2", false)]   // an unrelated disk
    public void Mac_container_volume_physical_store_and_whole_disk(string surface, string container, string volume, string store, bool refuse)
        => Assert.Equal(refuse, CarveGuard.MacDecide(surface, container, volume, store).Refuse);

    [Fact]
    public void Windows_guid_letter_and_physical_drive_cases()
    {
        Assert.True(CarveGuard.Evaluate(S(@"\\?\Volume{a}"), S(@"\\?\Volume{a}", "C:", "disk:0"), false, "s", "o").Refuse);
        Assert.True(CarveGuard.Evaluate(S("disk:0"), S(@"\\?\Volume{a}", "disk:0"), false, "s", "o").Refuse);        // PhysicalDrive0 under the output volume
        Assert.False(CarveGuard.Evaluate(S(@"\\?\Volume{b}", "D:"), S(@"\\?\Volume{a}", "C:", "disk:0"), false, "s", "o").Refuse);
    }

    [Theory]
    [InlineData(@"\\.\HarddiskVolume3")]
    [InlineData(@"\\?\GLOBALROOT\Device\HarddiskVolume3")]
    [InlineData(@"\\.\Harddisk0Partition2")]
    [InlineData("")]
    public void Windows_surfaces_that_are_not_drive_guid_or_physical_drive_are_refused(string surface)
        => Assert.Null(CarveGuard.WindowsSurfaceIds(surface, _ => null));

    [Fact]
    public void Windows_recognised_surface_forms_yield_ids()
    {
        Assert.Equal(S("disk:2"), CarveGuard.WindowsSurfaceIds(@"\\.\PhysicalDrive2", _ => null));
        Assert.Equal(S(@"\\?\Volume{ab-1}"), CarveGuard.WindowsSurfaceIds(@"\\.\Volume{ab-1}", _ => null));
        Assert.Equal(S("C:", @"\\?\Volume{z}"), CarveGuard.WindowsSurfaceIds(@"\\.\C:", l => l == "C" ? @"\\?\Volume{z}\" : null));
    }

    /// <summary>Real-host tripwire (Real-Host Gate rule 3): this host's temp dir must resolve to an output id, or the guard
    /// would fail closed on every run and the carve would be unusable, silently.</summary>
    [Fact]
    public async Task This_hosts_output_directory_resolves_to_a_device()
    {
        using var dir = new TempDirectory();
        var host = OperatingSystem.IsLinux() ? HostOs.Linux : OperatingSystem.IsMacOS() ? HostOs.MacOS : OperatingSystem.IsWindows() ? HostOs.Windows : (HostOs?)null;
        if (host is null) return;
        var ctx = new CollectionContext
        {
            TargetPath = dir.Path, OutputDirectory = dir.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = host.Value,
        };
        // A surface that cannot share the host's output device: the result must be a provable ALLOW, not "could not prove".
        var surface = OperatingSystem.IsWindows() ? @"\\.\PhysicalDrive99" : "/dev/forensight-no-such-device";
        var r = await CarveGuard.CheckAsync("crossplatform.carving", ctx, surface, CancellationToken.None);
        Assert.False(r.Refuse, r.Reason);
    }
}
