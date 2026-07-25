using ForenSight.Modules.Licensing;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Fixture tests for the per-OS controller-serial PARSERS (docs/gateways/licensing.md §7 Q1). The
/// Windows/Linux readers cannot run on this macOS host, so their pure parsers are exercised against
/// realistic fixture strings (the honest "fixture-tested, §17-hardware-verified" posture); the macOS
/// parsers back the one runtime-verifiable path.
/// </summary>
public sealed class SerialReaderParsersTests
{
    // ---- macOS ----

    [Fact]
    public void MacOs_df_parse_reduces_the_device_node_to_the_whole_disk()
    {
        const string df = "Filesystem   512-blocks      Used Available Capacity  Mounted on\n" +
                          "/dev/disk3s5  1953595632 120000000 1800000000     7%    /System/Volumes/Data\n";
        Assert.Equal("disk3", SerialReaderMacOs.ParseWholeDiskFromDf(df));
    }

    [Fact]
    public void MacOs_system_profiler_parse_maps_bsd_name_to_serial()
    {
        const string json = """
        {
          "SPNVMeDataType": [
            { "_name": "controller",
              "_items": [ { "bsd_name": "disk0", "device_model": "APPLE SSD", "spnvme_serial_num": "NVME-SERIAL-XYZ" } ] }
          ],
          "SPUSBDataType": [
            { "_name": "USB bus",
              "_items": [ { "bsd_name": "disk4", "serial_num": "USB-STICK-9988" } ] }
          ]
        }
        """;
        var map = SerialReaderMacOs.ParseSerialsByBsdName(json);
        Assert.Equal("NVME-SERIAL-XYZ", map["disk0"]);
        Assert.Equal("USB-STICK-9988", map["disk4"]);
    }

    [Fact]
    public void MacOs_system_profiler_parse_tolerates_garbage_without_throwing()
    {
        Assert.Empty(SerialReaderMacOs.ParseSerialsByBsdName("not json at all"));
    }

    // ---- Windows ----

    [Fact]
    public void Windows_parse_reads_serial_from_a_single_json_object()
    {
        Assert.Equal("WD-WMC1234", SerialReaderWindows.ParseFirstSerial(
            """{ "DeviceID": "\\\\.\\PHYSICALDRIVE0", "SerialNumber": "WD-WMC1234" }"""));
    }

    [Fact]
    public void Windows_parse_reads_first_nonempty_serial_from_a_json_array()
    {
        const string json = """
        [ { "DeviceID": "\\\\.\\PHYSICALDRIVE0", "SerialNumber": "   " },
          { "DeviceID": "\\\\.\\PHYSICALDRIVE1", "SerialNumber": "ST-500-ABC" } ]
        """;
        Assert.Equal("ST-500-ABC", SerialReaderWindows.ParseFirstSerial(json));
    }

    [Fact]
    public void Windows_parse_returns_null_when_no_serial_present()
    {
        Assert.Null(SerialReaderWindows.ParseFirstSerial("""{ "DeviceID": "x" }"""));
        Assert.Null(SerialReaderWindows.ParseFirstSerial("garbage"));
    }

    // ---- Linux ----

    [Fact]
    public void Linux_resolve_mount_device_picks_the_longest_prefix_mount()
    {
        const string mounts =
            "/dev/sda1 / ext4 rw 0 0\n" +
            "/dev/sdb1 /media/usb vfat rw 0 0\n" +
            "tmpfs /tmp tmpfs rw 0 0\n";
        Assert.Equal("/dev/sdb1", SerialReaderLinux.ResolveMountDevice(mounts, "/media/usb/ForenSight"));
        Assert.Equal("/dev/sda1", SerialReaderLinux.ResolveMountDevice(mounts, "/home/user"));
    }

    [Theory]
    [InlineData("/dev/sda3", "sda")]
    [InlineData("/dev/sdb1", "sdb")]
    [InlineData("/dev/nvme0n1p2", "nvme0n1")]
    [InlineData("/dev/mmcblk0p1", "mmcblk0")]
    [InlineData("/dev/vda1", "vda")]
    public void Linux_whole_disk_name_strips_the_partition_suffix(string device, string expected)
    {
        Assert.Equal(expected, SerialReaderLinux.WholeDiskName(device));
    }
}
