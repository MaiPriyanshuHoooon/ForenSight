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

    /// <summary>Shape taken from a real `ioreg -a -l -r -c IOUSBHostDevice` on this Mac (Samsung PSSD
    /// T7, 2026-08-16): the serial sits on the USB device node and the BSD names hang several levels
    /// below it — including the APFS synthesised container (disk6), which is what the old
    /// system_profiler bsd_name match could never see.</summary>
    private const string IoregUsbPlist = """
    <?xml version="1.0" encoding="UTF-8"?>
    <plist version="1.0"><array>
      <dict>
        <key>USB Product Name</key><string>PSSD T7</string>
        <key>USB Serial Number</key><string>S6XPNS0T722830R</string>
        <key>IORegistryEntryChildren</key><array>
          <dict>
            <key>IOObjectClass</key><string>IOUSBHostInterface</string>
            <key>IORegistryEntryChildren</key><array>
              <dict>
                <key>BSD Name</key><string>disk5</string>
                <key>IORegistryEntryChildren</key><array>
                  <dict><key>BSD Name</key><string>disk5s3</string></dict>
                  <dict><key>BSD Name</key><string>disk6</string></dict>
                </array>
              </dict>
            </array>
          </dict>
        </array>
      </dict>
    </array></plist>
    """;

    [Fact]
    public void MacOs_ioreg_parse_maps_every_bsd_name_under_a_device_to_its_serial()
    {
        var map = SerialReaderMacOs.ParseMediaByBsdName(IoregUsbPlist);
        // The whole disk, a partition, AND the APFS synthesised container all resolve to the stick.
        Assert.Equal("S6XPNS0T722830R", map["disk5"].Serial);
        Assert.Equal("S6XPNS0T722830R", map["disk5s3"].Serial);
        Assert.Equal("S6XPNS0T722830R", map["disk6"].Serial);
    }

    [Fact]
    public void MacOs_ioreg_parse_reads_a_serial_from_a_characteristics_dict_and_prefers_the_deeper_device()
    {
        const string xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><array>
          <dict>
            <key>Device Characteristics</key><dict>
              <key>Product Name</key><string>HUB</string>
              <key>Serial Number</key><string>OUTER-HUB-0001</string>
            </dict>
            <key>BSD Name</key><string>disk9</string>
            <key>IORegistryEntryChildren</key><array>
              <dict>
                <key>Device Characteristics</key><dict><key>Serial Number</key><string>APPLE-SSD-ABC</string></dict>
                <key>BSD Name</key><string>disk0</string>
                <key>IORegistryEntryChildren</key><array>
                  <dict><key>BSD Name</key><string>disk3</string></dict>
                </array>
              </dict>
            </array>
          </dict>
        </array></plist>
        """;
        var map = SerialReaderMacOs.ParseMediaByBsdName(xml);
        Assert.Equal("OUTER-HUB-0001", map["disk9"].Serial);
        Assert.Equal("APPLE-SSD-ABC", map["disk0"].Serial);
        Assert.Equal("APPLE-SSD-ABC", map["disk3"].Serial); // inherited from the nearest ancestor with a serial
    }

    [Fact]
    public void MacOs_ioreg_parse_ignores_a_device_that_publishes_no_serial()
    {
        // The T7 reports NO serial at the mass-storage layer — the reason a second ioreg class exists.
        // A bsd name with no serial anywhere above it must be absent, not mapped to someone else's.
        const string xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><array>
          <dict><key>Device Characteristics</key><dict><key>Product Name</key><string>PSSD T7</string></dict>
                <key>BSD Name</key><string>disk5</string></dict>
        </array></plist>
        """;
        Assert.Empty(SerialReaderMacOs.ParseMediaByBsdName(xml));
    }

    [Fact]
    public void MacOs_ioreg_parse_tolerates_garbage_without_throwing()
    {
        Assert.Empty(SerialReaderMacOs.ParseMediaByBsdName("not a plist at all"));
    }

    // ---- Windows ----

    // A host with the boot disk AND a tool USB attached. Note the disks are listed with the USB FIRST:
    // WMI really does enumerate out of index order (observed on the VM, 2026-08-16), which is what made
    // the old "take the first serial" reader unstable as well as wrong.
    private const string TwoDiskJson = """
    {
      "Disks": [
        { "Index": 1, "DeviceID": "\\\\.\\PHYSICALDRIVE1", "SerialNumber": "USB-STICK-9988" },
        { "Index": 0, "DeviceID": "\\\\.\\PHYSICALDRIVE0", "SerialNumber": "BOOT-NVME-0001" }
      ],
      "Partitions": [
        { "DiskNumber": 0, "DriveLetter": 67, "AccessPaths": [ "C:\\", "\\\\?\\Volume{aaaa0000-0000-0000-0000-000000000001}\\" ] },
        { "DiskNumber": 1, "DriveLetter": 69, "AccessPaths": [ "E:\\", "\\\\?\\Volume{bbbb0000-0000-0000-0000-000000000002}\\" ] }
      ]
    }
    """;

    [Fact]
    public void Windows_binds_to_the_disk_holding_the_tool_not_the_first_disk_listed()
    {
        // lic-2: the tool runs from the USB, so the USB's serial is the anchor — even though the boot
        // disk exists and even though WMI listed the USB first. Both directions of the old bug.
        var usb = SerialReaderWindows.SelectSerialForToolVolume(
            TwoDiskJson, "\\\\?\\Volume{bbbb0000-0000-0000-0000-000000000002}\\", "E:\\");
        Assert.Equal("USB-STICK-9988", usb.Serial);
        Assert.Equal(1, usb.DiskNumber);

        // Installed on the workstation instead: same rule, different medium — 1 licence = 1 PC.
        var boot = SerialReaderWindows.SelectSerialForToolVolume(
            TwoDiskJson, "\\\\?\\Volume{aaaa0000-0000-0000-0000-000000000001}\\", "C:\\");
        Assert.Equal("BOOT-NVME-0001", boot.Serial);
        Assert.Equal(0, boot.DiskNumber);
    }

    [Fact]
    public void Windows_matches_a_volume_mounted_as_a_directory_by_its_guid_path()
    {
        // No drive letter at all: the letter fallback cannot help, the volume GUID must carry it.
        var r = SerialReaderWindows.SelectSerialForToolVolume(
            TwoDiskJson, "\\\\?\\Volume{bbbb0000-0000-0000-0000-000000000002}\\", driveRoot: null);
        Assert.Equal("USB-STICK-9988", r.Serial);
    }

    [Fact]
    public void Windows_falls_back_to_the_drive_letter_when_access_paths_are_absent()
    {
        const string noAccessPaths = """
        { "Disks": [ { "Index": 1, "SerialNumber": "USB-STICK-9988" } ],
          "Partitions": [ { "DiskNumber": 1, "DriveLetter": "E" } ] }
        """;
        // DriveLetter as a STRING here; PowerShell 5.1 emits the char's code point instead, covered above.
        var r = SerialReaderWindows.SelectSerialForToolVolume(noAccessPaths, volumeGuidPath: null, driveRoot: "E:\\");
        Assert.Equal("USB-STICK-9988", r.Serial);
    }

    [Fact]
    public void Windows_hard_fails_rather_than_substituting_another_disks_serial()
    {
        // The tool's own disk reports no serial (virtual disk / cheap flash / USB bridge). The boot
        // disk's serial is right there in the same payload — taking it is exactly the lic-2 bug.
        const string toolDiskHasNoSerial = """
        { "Disks": [ { "Index": 0, "SerialNumber": "BOOT-NVME-0001" }, { "Index": 1, "SerialNumber": "" } ],
          "Partitions": [ { "DiskNumber": 0, "DriveLetter": 67 }, { "DiskNumber": 1, "DriveLetter": 69 } ] }
        """;
        var r = SerialReaderWindows.SelectSerialForToolVolume(toolDiskHasNoSerial, null, "E:\\");
        Assert.Null(r.Serial);
        Assert.Contains("no controller serial", r.Failure);
        Assert.DoesNotContain("BOOT-NVME-0001", r.Failure);

        // Tool volume matches no partition at all → also a hard fail, never "use disk 0".
        var unmatched = SerialReaderWindows.SelectSerialForToolVolume(TwoDiskJson, null, "Z:\\");
        Assert.Null(unmatched.Serial);

        Assert.Null(SerialReaderWindows.SelectSerialForToolVolume("garbage", null, "C:\\").Serial);
    }

    [Theory]
    [InlineData("C:\\Users\\x\\bin", "C:\\")]
    [InlineData("E:\\", "E:\\")]
    [InlineData("\\\\server\\share\\tool", null)]
    public void Windows_drive_root_is_only_taken_from_a_fully_qualified_local_path(string path, string? expected)
    {
        Assert.Equal(expected, SerialReaderWindows.TryGetDriveRoot(path));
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

    [Fact]
    public void Linux_serial_candidates_start_at_the_device_node_and_never_leave_sysfs()
    {
        var candidates = SerialReaderLinux.SerialPathCandidates("sdb").ToList();
        // The SCSI/NVMe attribute is tried first — that is the only path the reader had, and it is
        // absent for a USB stick, which is why a USB bridge could never be bound to on Linux.
        Assert.Equal("/sys/block/sdb/device/serial", candidates[0]);
        Assert.All(candidates, c => Assert.StartsWith("/sys/", c));
        Assert.All(candidates, c => Assert.EndsWith("/serial", c));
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
