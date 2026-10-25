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

    /// <summary>A quarantined unsigned .app launched from an exFAT stick runs from a Gatekeeper App
    /// Translocation nullfs mirror: df's filesystem column is the original bundle path, so there is no
    /// /dev node to bind to (the "UNREADABLE (via macOS df)" refusal on 0.9.9) until that path is followed.</summary>
    [Fact]
    public void MacOs_translocated_bundle_resolves_to_its_original_path_with_spaces_and_inode_columns()
    {
        const string df = "Filesystem                                512-blocks      Used Available Capacity iused ifree %iused  Mounted on\n" +
                          "/Volumes/exFAT/ForenSight 0.9.9/ForenSight.app  250000000 100000000 150000000    41%       1     0  100%   " +
                          "/private/var/folders/xy/abc123/T/AppTranslocation/0A1B2C3D-0000-1111-2222-333344445555\n";
        Assert.Null(SerialReaderMacOs.ParseWholeDiskFromDf(df));
        Assert.Equal("/Volumes/exFAT/ForenSight 0.9.9/ForenSight.app", SerialReaderMacOs.ParseTranslocationSource(df));
    }

    [Theory]
    // A device-backed mount is never treated as a mirror, even at a path that mentions AppTranslocation.
    [InlineData("/dev/disk4s1  250000000 100000000 150000000    41%    /private/var/folders/x/T/AppTranslocation/ID\n")]
    // A non-device source that is NOT a translocation mirror (e.g. a network or other nullfs mount) stays a hard fail.
    [InlineData("/Users/x/share  250000000 100000000 150000000    41%    /Volumes/share\n")]
    // A mirror of a mirror is refused rather than chased.
    [InlineData("/private/var/folders/x/T/AppTranslocation/A/d/F.app  1 1 1 1%  /private/var/folders/x/T/AppTranslocation/B\n")]
    public void MacOs_only_a_plain_translocation_mirror_is_followed(string df) =>
        Assert.Null(SerialReaderMacOs.ParseTranslocationSource(df));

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
        { "Index": 1, "DeviceID": "\\\\.\\PHYSICALDRIVE1", "SerialNumber": "SECOND-DISK-9988", "Ancestors": [
            { "Id": "SCSI\\DISK&VEN_NVME&PROD_WD_BLACK_SN850X\\5&1A2B3C4D&0&010000", "Caps": 0 },
            { "Id": "PCI\\VEN_15B7&DEV_5030&SUBSYS_501615B7&REV_01\\4&2E3F4A5B&0&00E8", "Caps": 0 } ] },
        { "Index": 0, "DeviceID": "\\\\.\\PHYSICALDRIVE0", "SerialNumber": "BOOT-NVME-0001", "Ancestors": [
            { "Id": "SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_MZVL2512\\5&2F2A9B3C&0&000000", "Caps": 0 },
            { "Id": "PCI\\VEN_144D&DEV_A80A&SUBSYS_A801144D&REV_00\\4&1D2F5A6B&0&0008", "Caps": 0 } ] }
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
        Assert.Equal("SECOND-DISK-9988", usb.Serial);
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
        Assert.Equal("SECOND-DISK-9988", r.Serial);
    }

    [Fact]
    public void Windows_falls_back_to_the_drive_letter_when_access_paths_are_absent()
    {
        const string noAccessPaths = """
        { "Disks": [ { "Index": 1, "SerialNumber": "SECOND-DISK-9988", "Ancestors": [ { "Id": "SCSI\\DISK&VEN_X\\1&0" }, { "Id": "PCI\\VEN_1\\2&0" } ] } ],
          "Partitions": [ { "DiskNumber": 1, "DriveLetter": "E" } ] }
        """;
        // DriveLetter as a STRING here; PowerShell 5.1 emits the char's code point instead, covered above.
        var r = SerialReaderWindows.SelectSerialForToolVolume(noAccessPaths, volumeGuidPath: null, driveRoot: "E:\\");
        Assert.Equal("SECOND-DISK-9988", r.Serial);
    }

    [Fact]
    public void Windows_hard_fails_rather_than_substituting_another_disks_serial()
    {
        // The tool's own disk reports no serial (virtual disk / cheap flash / USB bridge). The boot
        // disk's serial is right there in the same payload — taking it is exactly the lic-2 bug.
        const string toolDiskHasNoSerial = """
        { "Disks": [ { "Index": 0, "SerialNumber": "BOOT-NVME-0001", "Ancestors": [ { "Id": "SCSI\\DISK&VEN_X\\1&0" }, { "Id": "PCI\\VEN_1\\2&0" } ] },
                     { "Index": 1, "SerialNumber": "", "Ancestors": [ { "Id": "SCSI\\DISK&VEN_Y\\3&0" }, { "Id": "PCI\\VEN_2\\4&0" } ] } ],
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

    // ---- USB anchor: one stick, one fingerprint, every OS ----

    // Synthetic serial in a real T7 shape; the device reports mixed case so canonicalisation is exercised.
    private const string DeviceISerial = "S7abcd0T123456x";
    private static readonly string Expected = DeviceFingerprint.Compute("S7ABCD0T123456X");

    // A UAS USB SSD as Windows presents it: Win32_DiskDrive.SerialNumber is the bridge's SCSI VPD serial,
    // the disk devnode is SCSI\..., and its PnP parent is the USB device whose instance-ID tail is the iSerial.
    private static string WindowsUsbJson(string parentId, uint caps) => $$"""
    { "Disks": [
        { "Index": 0, "SerialNumber": "BOOT-NVME-0001", "Ancestors": [
            { "Id": "SCSI\\DISK&VEN_NVME&PROD_SAMSUNG_MZVL2512\\5&2F2A9B3C&0&000000", "Caps": 0 },
            { "Id": "PCI\\VEN_144D&DEV_A80A&SUBSYS_A801144D&REV_00\\4&1D2F5A6B&0&0008", "Caps": 0 } ] },
        { "Index": 2, "SerialNumber": "0000_0000_0000_0000_0025_3852_1234_5678.", "Model": "Samsung PSSD T7 SCSI Disk Device",
          "Size": 500105249280, "InterfaceType": "SCSI", "Ancestors": [
            { "Id": "SCSI\\DISK&VEN_SAMSUNG&PROD_PSSD_T7&REV_\\7&3A1B2C4D&0&000000", "Caps": 132 },
            { "Id": "{{parentId.Replace("\\", "\\\\")}}", "Caps": {{caps}} } ] } ],
      "Partitions": [ { "DiskNumber": 0, "DriveLetter": 67 }, { "DiskNumber": 2, "DriveLetter": 69 } ] }
    """;

    [Fact]
    public void Windows_usb_medium_binds_to_the_usb_iserial_not_the_scsi_serial()
    {
        // Caps 0x94 = UNIQUEID | REMOVABLE | SURPRISEREMOVALOK: what the hub reports for a device with a real iSerial.
        var r = SerialReaderWindows.SelectSerialForToolVolume(WindowsUsbJson("USB\\VID_04E8&PID_4001\\S7ABCD0T123456X", 0x94), null, "E:\\");
        Assert.Equal("S7ABCD0T123456X", r.Serial);
        Assert.Equal(2, r.DiskNumber);
        Assert.Equal("USB\\VID_04E8&PID_4001", r.UsbDevice);
        Assert.Equal("Samsung PSSD T7 SCSI Disk Device, 500.11 GB, USB", r.Medium);
        Assert.DoesNotContain("S7ABCD", r.UsbDevice); // the source line never carries the raw serial

        // Non-USB disk on the same host keeps Win32_DiskDrive.SerialNumber byte-for-byte.
        Assert.Equal("BOOT-NVME-0001", SerialReaderWindows.SelectSerialForToolVolume(WindowsUsbJson("USB\\VID_04E8&PID_4001\\X", 0x94), null, "C:\\").Serial);
    }

    [Fact]
    public void Windows_superspeed_usbhub3_prefix_is_stripped_so_the_fingerprint_matches_macos()
    {
        // Real host 2026-09-30: T7 on a USB 3 port enumerates as MSFT30<iSerial>, caps 0x14.
        var r = SerialReaderWindows.SelectSerialForToolVolume(WindowsUsbJson("USB\\VID_04E8&PID_4001\\MSFT30S6XPNS0T722830R", 0x14), null, "E:\\");
        Assert.Equal("S6XPNS0T722830R", r.Serial);
        Assert.StartsWith("9ffae37b", DeviceFingerprint.Compute(r.Serial!));
    }

    [Theory]
    [InlineData("USB\\VID_058F&PID_6387\\6&1234ABC&0&2", 0x84u)]   // no iSerial: Windows-generated ID, UniqueID clear
    [InlineData("USB\\VID_058F&PID_6387\\6&1234ABC&0&2", 0x94u)]   // generated shape even if the capability read lies
    [InlineData("USB\\VID_04E8&PID_4001\\S7ABCD0T123456X", 0x84u)] // serial-looking tail but hub did not vouch for it
    public void Windows_usb_medium_without_a_real_iserial_is_a_hard_fail(string parentId, uint caps)
    {
        var r = SerialReaderWindows.SelectSerialForToolVolume(WindowsUsbJson(parentId, caps), null, "E:\\");
        Assert.Null(r.Serial);
        Assert.Contains("no USB serial number", r.Failure);
        Assert.DoesNotContain("0000_0000", r.Failure); // the SCSI serial is never substituted
    }

    [Fact]
    public void Windows_bot_stick_and_composite_parent_resolve_to_the_usb_device()
    {
        // A bulk-only stick: USBSTOR disk devnode (tail "<serial>&0" is NOT used — the parent's is).
        const string bot = """
        { "Disks": [ { "Index": 1, "SerialNumber": "4C530001230515106503", "Ancestors": [
            { "Id": "USBSTOR\\DISK&VEN_SANDISK&PROD_CRUZER_BLADE&REV_1.00\\4C530001230515106503&0", "Caps": 148 },
            { "Id": "USB\\VID_0781&PID_5567\\4C530001230515106503", "Caps": 148 } ] } ],
          "Partitions": [ { "DiskNumber": 1, "DriveLetter": 70 } ] }
        """;
        Assert.Equal("4C530001230515106503", SerialReaderWindows.SelectSerialForToolVolume(bot, null, "F:\\").Serial);

        Assert.False(SerialReaderWindows.IsUsbDeviceId("USB\\VID_1234&PID_5678&MI_00\\7&ABC&0&0000"));
        Assert.False(SerialReaderWindows.IsUsbDeviceId("USBSTOR\\DISK&VEN_X\\1&0"));
        Assert.True(SerialReaderWindows.IsUsbDeviceId("USB\\VID_1234&PID_5678\\SERIAL01"));
    }

    [Fact]
    public void Windows_unreadable_ancestry_is_a_hard_fail_not_a_fallback_to_the_scsi_serial()
    {
        // Get-PnpDeviceProperty failed: only the disk itself is known, so USB-ness is undecidable.
        const string json = """
        { "Disks": [ { "Index": 2, "SerialNumber": "0000_0000_0025_3852.", "Ancestors": [ { "Id": "SCSI\\DISK&VEN_SAMSUNG\\7&3A&0&000000" } ] } ],
          "Partitions": [ { "DiskNumber": 2, "DriveLetter": 69 } ] }
        """;
        var r = SerialReaderWindows.SelectSerialForToolVolume(json, null, "E:\\");
        Assert.Null(r.Serial);
        Assert.Contains("ancestry", r.Failure);
    }

    [Fact]
    public void Windows_ancestry_cut_short_below_the_usb_device_is_a_hard_fail()
    {
        // Parent read failed at the second hop: no USB node seen, but the walk never reached a bus root either.
        const string json = """
        { "Disks": [ { "Index": 2, "SerialNumber": "0000_0000_0025_3852.", "Ancestors": [
            { "Id": "SCSI\\DISK&VEN_SAMSUNG\\7&3A&0&000000" }, { "Id": "SCSI\\SAMSUNG_UAS_BRIDGE\\8&1&0" } ] } ],
          "Partitions": [ { "DiskNumber": 2, "DriveLetter": 69 } ] }
        """;
        var r = SerialReaderWindows.SelectSerialForToolVolume(json, null, "E:\\");
        Assert.Null(r.Serial);
        Assert.Contains("bus root", r.Failure);
        Assert.DoesNotContain("0000_0000", r.Failure);
    }

    [Theory]
    [InlineData("USB\\VID_04E8&PID_4001\\MSFT30")]
    [InlineData("USB\\VID_04E8&PID_4001\\msft30")]
    [InlineData("USB\\VID_04E8&PID_4001\\MSFT305&1234&0&2")]
    public void Windows_usbhub3_prefix_alone_or_over_a_generated_tail_is_never_a_serial(string id)
    {
        Assert.Null(SerialReaderWindows.UsbSerialFromInstanceId(id, 0x14));
    }

    private static string MacUsbPlist(string? serial, bool behindHubWithSerial = false)
    {
        var device = $"""
            <dict>
              <key>IOObjectClass</key><string>IOUSBHostDevice</string>
              <key>idVendor</key><integer>1256</integer><key>bDeviceClass</key><integer>0</integer>
              <key>USB Vendor Name</key><string>Samsung</string><key>USB Product Name</key><string>PSSD T7</string>
              {(serial is null ? "" : $"<key>USB Serial Number</key><string>{serial}</string>")}
              <key>IORegistryEntryChildren</key><array><dict>
                <key>IOObjectClass</key><string>IOUSBHostInterface</string><key>idVendor</key><integer>1256</integer>
                <key>IORegistryEntryChildren</key><array><dict>
                  <key>BSD Name</key><string>disk4</string><key>Size</key><integer>500107862016</integer>
                  <key>IORegistryEntryChildren</key><array><dict><key>BSD Name</key><string>disk5</string></dict></array>
                </dict></array>
              </dict></array>
            </dict>
            """;
        var body = behindHubWithSerial
            ? $"""
              <dict><key>idVendor</key><integer>2109</integer><key>bDeviceClass</key><integer>9</integer>
                <key>USB Serial Number</key><string>HUB-SERIAL-0001</string>
                <key>IORegistryEntryChildren</key><array>{device}</array></dict>
              """
            : device;
        return $"""<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array>{body}</array></plist>""";
    }

    [Fact]
    public void MacOs_usb_medium_binds_to_the_canonical_usb_serial_and_never_inherits_a_hubs()
    {
        var r = SerialReaderMacOs.SelectUsbSerial(MacUsbPlist(DeviceISerial), "disk5");
        Assert.True(r.UnderUsb);
        Assert.Equal("S7ABCD0T123456X", r.Serial);

        // A serial-less stick behind a hub that HAS a serial: under USB, but no serial — never the hub's.
        var noSerial = SerialReaderMacOs.SelectUsbSerial(MacUsbPlist(null, behindHubWithSerial: true), "disk4");
        Assert.True(noSerial.UnderUsb);
        Assert.Null(noSerial.Serial);

        // An internal disk is not under USB at all → falls through to the unchanged block-storage path.
        Assert.False(SerialReaderMacOs.SelectUsbSerial(MacUsbPlist(DeviceISerial), "disk0").UnderUsb);
    }

    private static string FakeLinuxUsbTree(string root, string? deviceSerial)
    {
        var usbDev = Path.Combine(root, "sys/devices/pci0000:00/0000:00:14.0/usb2/2-1");
        var block = Path.Combine(usbDev, "2-1:1.0/host0/target0:0:0/0:0:0:0/block/sdb");
        Directory.CreateDirectory(block);
        File.WriteAllText(Path.Combine(root, "sys/devices/pci0000:00/0000:00:14.0/usb2/idVendor"), "1d6b\n");
        File.WriteAllText(Path.Combine(root, "sys/devices/pci0000:00/0000:00:14.0/usb2/serial"), "0000:00:14.0\n"); // root hub
        File.WriteAllText(Path.Combine(usbDev, "idVendor"), "04e8\n");
        if (deviceSerial is not null)
            File.WriteAllText(Path.Combine(usbDev, "serial"), deviceSerial + "\n");
        return block;
    }

    [Fact]
    public void Linux_usb_medium_binds_to_its_usb_device_serial_and_never_the_root_hubs()
    {
        if (OperatingSystem.IsWindows()) return;   // sysfs fixtures need colon-named paths, invalid on NTFS
        var root = Directory.CreateTempSubdirectory("fs-sysfs-").FullName;
        try
        {
            var block = FakeLinuxUsbTree(root, DeviceISerial);
            var dev = SerialReaderLinux.NearestUsbDevice(block, Path.Combine(root, "sys"));
            Assert.EndsWith("/usb2/2-1", dev);
            Assert.Equal("S7ABCD0T123456X", SerialReaderLinux.ReadUsbSerial(dev!));

            File.Delete(Path.Combine(dev!, "serial")); // no iSerial: null, not the root hub's PCI address
            Assert.Null(SerialReaderLinux.ReadUsbSerial(dev!));

            Assert.Null(SerialReaderLinux.NearestUsbDevice(Path.Combine(root, "sys/devices/pci0000:00/0000:00:1d.0/nvme/nvme0/nvme0n1"), Path.Combine(root, "sys")));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public void Same_usb_iserial_gives_the_same_fingerprint_on_macos_windows_and_linux()
    {
        if (OperatingSystem.IsWindows()) return;   // sysfs fixtures need colon-named paths, invalid on NTFS
        var mac = SerialReaderMacOs.SelectUsbSerial(MacUsbPlist(DeviceISerial), "disk5").Serial!;
        // Windows carries the serial in the instance ID; case is not trusted, so feed it upper-cased.
        var win = SerialReaderWindows.SelectSerialForToolVolume(
            WindowsUsbJson("USB\\VID_04E8&PID_4001\\" + DeviceISerial.ToUpperInvariant(), 0x94), null, "E:\\").Serial!;
        var root = Directory.CreateTempSubdirectory("fs-sysfs-").FullName;
        string linux;
        try
        {
            var block = FakeLinuxUsbTree(root, " " + DeviceISerial);
            linux = SerialReaderLinux.ReadUsbSerial(SerialReaderLinux.NearestUsbDevice(block, Path.Combine(root, "sys"))!)!;
        }
        finally { Directory.Delete(root, recursive: true); }

        Assert.Equal(Expected, DeviceFingerprint.Compute(mac));
        Assert.Equal(Expected, DeviceFingerprint.Compute(win));
        Assert.Equal(Expected, DeviceFingerprint.Compute(linux));
    }

    [Fact]
    public void Canonicalisation_leaves_an_already_canonical_serial_and_its_fingerprint_unchanged()
    {
        // Every USB row in the issuance ledger was minted from an upper-case iSerial, so its fingerprint survives.
        Assert.Equal("S7ABCD0T123456X", DeviceFingerprint.CanonicalUsbSerial("S7ABCD0T123456X"));
        Assert.Null(DeviceFingerprint.CanonicalUsbSerial("   "));
    }

    [Fact]
    public void No_licence_or_gui_code_blocks_on_async_work()
    {
        // The Windows reader blocked on ProcessRunner with GetAwaiter().GetResult(); called from the GUI's
        // UI thread (Licensing → Import licence) the awaited continuation needed that same thread: a
        // permanent deadlock, and a process left in Task Manager after the window closed.
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        var roots = new[] { "src/ForenSight.Modules/licensing", "src/ForenSight.Gui" }.Select(r => Path.Combine(dir!.FullName, r));
        var offenders = roots.SelectMany(r => Directory.EnumerateFiles(r, "*.cs", SearchOption.AllDirectories))
            .Where(f => !f.Contains("/obj/") && !f.Contains("/bin/") && !f.Contains("\\obj\\") && !f.Contains("\\bin\\"))
            .Where(f => File.ReadAllText(f) is var t && (t.Contains("GetAwaiter().GetResult()") || t.Contains(".Wait()")))
            .ToList();
        Assert.Empty(offenders);
    }

    [Fact]
    public void Licence_path_shows_exactly_the_file_the_operator_imported()
    {
        const string canonical = @"E:\ForenSight\license.forensight";
        Assert.Equal(@"E:\ForenSight\license1.forensight",
            ForenSight.Gui.ViewModels.LicensingViewModel.DisplayPath(canonical, @"E:\ForenSight\license1.forensight", canonical));
        Assert.Equal(canonical, ForenSight.Gui.ViewModels.LicensingViewModel.DisplayPath(canonical, null, canonical)); // fresh launch
        Assert.Equal(canonical, ForenSight.Gui.ViewModels.LicensingViewModel.DisplayPath(canonical, canonical, canonical)); // re-import of the copy itself
    }

    [Fact]
    public void Licence_dates_show_local_time_with_its_offset()
    {
        var ist = TimeZoneInfo.CreateCustomTimeZone("IST", TimeSpan.FromHours(5.5), "IST", "IST");
        var issued = new DateTimeOffset(2026, 9, 24, 21, 15, 4, TimeSpan.Zero);
        Assert.Equal("2026-09-25 02:45 (UTC+05:30)",
            ForenSight.Gui.ViewModels.LicensingViewModel.LocalWithOffset(issued, ist));
    }
}
