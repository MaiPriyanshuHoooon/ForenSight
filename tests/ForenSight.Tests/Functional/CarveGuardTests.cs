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

    [Fact]
    public void Linux_same_device_partition_of_the_surface_disk_and_tmpfs()
    {
        using var dir = new TempDirectory();
        var sys = dir.Path;
        // sda/sda1 is the real directory; /sys/class/block/sda1 is a symlink to it, as on a real kernel.
        Directory.CreateDirectory(Path.Combine(sys, "devices", "sda", "sda1"));
        File.WriteAllText(Path.Combine(sys, "devices", "sda", "sda1", "partition"), "1");
        Directory.CreateSymbolicLink(Path.Combine(sys, "sda1"), Path.Combine(sys, "devices", "sda", "sda1"));

        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "/dev/sda1", "ext4", sys).Refuse);    // same device
        Assert.True(CarveGuard.LinuxDecide("/dev/sda", "/dev/sda1", "ext4", sys).Refuse);     // partition of the carved disk
        Assert.False(CarveGuard.LinuxDecide("/dev/sdb1", "/dev/sda1", "ext4", sys).Refuse);   // another disk
        Assert.False(CarveGuard.LinuxDecide("/dev/sda1", "tmpfs", "tmpfs", sys).Refuse);      // RAM-backed
        Assert.True(CarveGuard.LinuxDecide("/dev/sda1", "server:/x", "nfs4", sys).Refuse);    // not provable
    }

    [Fact]
    public void Linux_device_mapper_slaves_are_followed_to_the_surface()
    {
        using var dir = new TempDirectory();
        var sys = dir.Path;
        Directory.CreateDirectory(Path.Combine(sys, "dm-0", "slaves"));
        Directory.CreateDirectory(Path.Combine(sys, "dm-1", "slaves"));
        File.WriteAllText(Path.Combine(sys, "dm-0", "slaves", "dm-1"), "");   // lvm on luks
        File.WriteAllText(Path.Combine(sys, "dm-1", "slaves", "nvme0n1p3"), "");

        Assert.True(CarveGuard.LinuxDecide("/dev/nvme0n1p3", "/dev/dm-0", "ext4", sys).Refuse);
        Assert.False(CarveGuard.LinuxDecide("/dev/nvme1n1p3", "/dev/dm-0", "ext4", sys).Refuse);
    }

    [Theory]
    [InlineData("/dev/rdisk3", "/dev/disk3", "disk3s5", "disk0s2", true)]    // surface = the output's container
    [InlineData("/dev/rdisk3s5", "/dev/disk3", "disk3s5", "disk0s2", true)]  // surface = the output's volume
    [InlineData("/dev/rdisk0s2", "/dev/disk3", "disk3s5", "disk0s2", true)]  // surface = the container's physical store
    [InlineData("/dev/rdisk0", "/dev/disk3", "disk3s5", "disk0s2", true)]    // whole disk under the store
    [InlineData("/dev/rdisk4", "/dev/disk3", "disk3s5", "disk0s2", false)]   // an unrelated disk
    public void Mac_container_volume_physical_store_and_whole_disk(string surface, string container, string volume, string store, bool refuse)
        => Assert.Equal(refuse, CarveGuard.MacDecide(surface, container, volume, store).Refuse);

    [Fact]
    public void Windows_guid_letter_and_physical_drive_cases()
    {
        Assert.True(CarveGuard.WindowsDecide(S(@"\\?\Volume{a}"), S(@"\\?\Volume{a}", "C:", "disk:0"), "s", "o").Refuse);
        Assert.True(CarveGuard.WindowsDecide(S("disk:0"), S(@"\\?\Volume{a}", "disk:0"), "s", "o").Refuse);        // PhysicalDrive0 under the output volume
        Assert.False(CarveGuard.WindowsDecide(S(@"\\?\Volume{b}", "D:"), S(@"\\?\Volume{a}", "C:", "disk:0"), "s", "o").Refuse);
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
