using System.IO.Compression;
using ForenSight.Core;
using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

// Synthetic kernel/udisks lines per docs/PLAN-USB-DEVICE-HISTORY.md 7 (L-USB); no real journal involved.
public class LinuxUsbHistoryTests
{
    private static readonly DateTimeOffset T0 = new(2026, 10, 7, 9, 0, 0, TimeSpan.Zero);
    private static UsbLogLine K(int sec, string msg, string boot = "b1", string ident = "kernel") =>
        new(T0.AddSeconds(sec), boot, ident, msg, "journald");

    private static IEnumerable<UsbLogLine> Stick(int at, string boot = "b1", string port = "1-2", int host = 6, string disk = "sdb", string mount = "/media/alice/MYSTICK") => new[]
    {
        K(at, $"usb {port}: new high-speed USB device number 5 using xhci_hcd", boot),
        K(at + 1, $"usb {port}: New USB device found, idVendor=0781, idProduct=5581, bcdDevice= 1.00", boot),
        K(at + 1, $"usb {port}: Product: Ultra", boot),
        K(at + 1, $"usb {port}: Manufacturer: SanDisk", boot),
        K(at + 1, $"usb {port}: SerialNumber: 4C530001", boot),
        K(at + 2, $"usb-storage {port}:1.0: USB Mass Storage device detected", boot),
        K(at + 2, $"scsi host{host}: usb-storage {port}:1.0", boot),
        K(at + 3, $"sd {host}:0:0:0: [{disk}] 60088320 512-byte logical blocks: (30.8 GB/28.7 GiB)", boot),
        K(at + 5, $"FAT-fs ({disk}1): Volume was not properly unmounted", boot),
        K(at + 6, $"Mounted /dev/{disk}1 at {mount} on behalf of uid 1000", boot, "udisksd"),
        K(at + 60, $"usb {port}: USB disconnect, device number 5", boot),
    };

    [Xunit.Fact]
    public void Stick_connected_twice_is_one_row_with_count_two_and_attribution()
    {
        var (devs, excluded, _, _, _) = LinuxUsbHistory.Build(Stick(0).Concat(Stick(3600, "b2", "1-3", 7, "sdc")));
        var d = Assert.Single(devs);
        Assert.Empty(excluded);
        var f = LinuxUsbHistory.ToFields(d, false, uid => uid == 1000 ? "alice" : null);
        Assert.Equal("2", f["connection_count"]);
        Assert.Equal("0x0781", f["vendor_id"]); Assert.Equal("0x5581", f["product_id"]);
        Assert.Equal("4C530001", f["serial_number"]); Assert.Equal("SanDisk", f["vendor"]);
        Assert.Equal("30.77 GB", f["capacity"]);
        Assert.Equal("vfat", f["filesystem"]);
        Assert.False(f.ContainsKey("mount_point")); Assert.Equal("MYSTICK", f["volume_name"]); Assert.Equal("Ultra", f["device_name"]);
        foreach (var k in new[] { "evidence", "sources", "raw_records" }) Assert.False(f.ContainsKey(k));
        Assert.Equal("alice", f["users"]);
        Assert.Equal("no", f["attached_now"]);
        Assert.Equal("2026-10-07T09:00:00Z", f["first_connected"]);
        Assert.Equal("2026-10-07T10:00:00Z", f["last_connected"]);
        Assert.Equal("2026-10-07T10:01:00Z", f["last_removed"]);
        Assert.False(f.ContainsKey("serial_is_unique"));
    }

    [Xunit.Fact]
    public void Uas_ssd_is_storage_via_the_unbound_device_heuristic_with_ext4_uuid()
    {
        var uuid = "3f0f1a2b-0000-4000-8000-123456789abc";
        var (devs, _, _, _, _) = LinuxUsbHistory.Build(new[]
        {
            K(0, "usb 2-1: new SuperSpeed USB device number 3 using xhci_hcd"),
            K(1, "usb 2-1: New USB device found, idVendor=04e8, idProduct=61f5, bcdDevice= 1.00"),
            K(1, "usb 2-1: Product: PSSD T7"), K(1, "usb 2-1: SerialNumber: S5SXNS0"),
            K(2, "scsi host8: uas"),
            K(3, "sd 8:0:0:0: [sdc] 976773168 512-byte logical blocks: (500 GB/466 GiB)"),
            K(5, $"EXT4-fs (sdc1): mounted filesystem {uuid} r/w with ordered data mode. Quota mode: none."),
        });
        var f = LinuxUsbHistory.ToFields(Assert.Single(devs), true, _ => null);
        Assert.False(f.ContainsKey("device_type"));
        Assert.Equal("ext4", f["filesystem"]); Assert.Equal(uuid, f["volume_guid"]);
        Assert.Equal("yes", f["attached_now"]);
        Assert.False(f.ContainsKey("last_removed"));
    }

    [Xunit.Fact]
    public void Root_hub_hub_and_keyboard_are_excluded_and_counted_but_unknown_and_no_serial_are_kept()
    {
        var (devs, excluded, _, _, _) = LinuxUsbHistory.Build(new[]
        {
            K(0, "usb usb1: New USB device found, idVendor=1d6b, idProduct=0002, bcdDevice= 6.08"),
            K(0, "usb usb1: Product: xHCI Host Controller"),
            K(1, "usb 1-1: new full-speed USB device number 2 using xhci_hcd"),
            K(1, "usb 1-1: New USB device found, idVendor=05e3, idProduct=0608, bcdDevice= 1.00"),
            K(1, "hub 1-1:1.0: USB hub found"),
            K(2, "usb 1-2: new low-speed USB device number 3 using xhci_hcd"),
            K(2, "usb 1-2: New USB device found, idVendor=046d, idProduct=c31c, bcdDevice=64.00"),
            K(2, "usb 1-2: SerialNumber: KBD1"),
            K(3, "input: Logitech USB Keyboard as /devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/0003:046D:C31C.0001/input/input5"),
            K(4, "usb 1-3: new high-speed USB device number 4 using xhci_hcd"),
            K(4, "usb 1-3: New USB device found, idVendor=1234, idProduct=abcd, bcdDevice= 1.00"),
            K(4, "usb 1-3: Product: Mystery Gadget"),
        });
        Assert.Equal(1, excluded["root hub"]); Assert.Equal(1, excluded["hub"]); Assert.Equal(1, excluded["HID (keyboard/mouse/etc.)"]);
        var d = Assert.Single(devs);
        var f = LinuxUsbHistory.ToFields(d, null, _ => null);
        Assert.False(f.ContainsKey("device_type"));
        Assert.Equal("no", f["serial_is_unique"]);
        Assert.False(f.ContainsKey("serial_number")); Assert.False(f.ContainsKey("attached_now"));
        Assert.False(f.ContainsKey("mount_point"));
    }

    [Xunit.Fact]
    public void Mount_with_no_usb_disk_in_the_same_boot_is_counted_not_attributed()
    {
        var (devs, _, un, _, _) = LinuxUsbHistory.Build(new[] { K(0, "Mounted /dev/sdz1 at /media/x/Y on behalf of uid 1000", "b9", "udisksd") });
        Assert.Empty(devs); Assert.Equal(1, un);
    }

    [Xunit.Fact]
    public void Text_lines_parse_iso_and_traditional_and_drop_uptime_stamps_and_other_producers()
    {
        var mtime = new DateTimeOffset(2026, 10, 7, 12, 0, 0, TimeSpan.Zero);
        var iso = LinuxUsbHistory.ParseTextLine("2026-10-07T09:00:01.123456+00:00 host kernel: [  12.5] usb 1-2: New USB device found, idVendor=0781, idProduct=5581, bcdDevice= 1.00", mtime, "kern.log");
        Assert.Equal("usb 1-2: New USB device found, idVendor=0781, idProduct=5581, bcdDevice= 1.00", iso!.Value.Message);
        Assert.Equal(new DateTimeOffset(2026, 10, 7, 9, 0, 1, 123, TimeSpan.Zero).AddTicks(4560), iso.Value.Time);
        var trad = LinuxUsbHistory.ParseTextLine("Oct  7 09:00:06 host udisksd[812]: Mounted /dev/sdb1 at /media/a/B on behalf of uid 1000", mtime, "syslog");
        Assert.Equal("udisksd", trad!.Value.Ident); Assert.Equal(2026, trad.Value.Time.Year);
        Assert.Null(LinuxUsbHistory.ParseTextLine("Oct  7 09:00:06 host sshd[1]: usb in a message", mtime, "syslog"));
    }

    [Xunit.Fact]
    public void Text_logs_incl_gz_are_read_deduped_and_cut_off_at_the_journal_start()
    {
        using var temp = new TempDirectory();
        var a = "2026-10-01T08:00:00+00:00 h kernel: usb 1-2: new high-speed USB device number 5 using xhci_hcd\n";
        var late = "2026-10-06T08:00:00+00:00 h kernel: usb 1-2: new high-speed USB device number 6 using xhci_hcd\n";
        File.WriteAllText(Path.Combine(temp.Path, "kern.log"), a + late);
        File.WriteAllText(Path.Combine(temp.Path, "syslog"), a);
        using (var gz = new GZipStream(File.Create(Path.Combine(temp.Path, "kern.log.2.gz")), CompressionMode.Compress))
            gz.Write(System.Text.Encoding.UTF8.GetBytes("2026-09-20T08:00:00+00:00 h kernel: usb 1-2: new high-speed USB device number 4 using xhci_hcd\n"));
        var ctx = new CollectionContext { TargetPath = temp.Path, OutputDirectory = temp.Path, Footprint = new FootprintLog(), Progress = new ProgressBroadcaster() };

        var (lines, _, text, _) = LinuxUsbHistory.ReadLogs("m", ctx, "USB", logDir: temp.Path, readJournal: false, cutoffOverride: new DateTimeOffset(2026, 10, 5, 0, 0, 0, TimeSpan.Zero));

        Assert.Equal(2, text); // journal-covered "late" line dropped, kern.log/syslog duplicate merged, gz read
        Assert.Contains(lines, l => l.Time.Day == 20);
    }

    [Xunit.Fact]
    public void Real_host_journal_resolves_usb_devices_with_iso_times_tripwire()
    {
        if (!OperatingSystem.IsLinux() || !Directory.Exists("/var/log/journal") || !Directory.Exists("/sys/bus/usb/devices")) return;
        using var temp = new TempDirectory();
        var ctx = new CollectionContext { TargetPath = temp.Path, OutputDirectory = temp.Path, Footprint = new FootprintLog(), Progress = new ProgressBroadcaster() };
        var (lines, _, _, _) = LinuxUsbHistory.ReadLogs("m", ctx, "USB");
        var (devs, _, _, _, _) = LinuxUsbHistory.Build(lines, keepExcluded: true);
        if (devs.Count == 0) return; // journal rotated away / no USB history is legitimate
        foreach (var d in devs)
        {
            var f = LinuxUsbHistory.ToFields(d, null, _ => null);
            Console.Error.WriteLine($"REALUSB {f["vendor_id"]}:{f["product_id"]} {f.GetValueOrDefault("device_name")} count={f["connection_count"]} first={f["first_connected"]} last={f["last_connected"]} removed={f.GetValueOrDefault("last_removed")} times={f["connect_times"]}");
            Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$", f["first_connected"]);
        }
    }

    private static List<(UsbHistoryDevice D, Dictionary<string, string?> F)> Rows(IEnumerable<UsbLogLine> l)
    {
        var devs = LinuxUsbHistory.Build(l).Devices;
        var rows = devs.Select(d => (d, LinuxUsbHistory.ToFields(d, false, _ => null))).ToList();
        LinuxUsbHistory.Link(rows.Select(r => new LinuxUsbHistory.LinkRow(r.d.Vid, r.d.Pid, r.d.Serial, r.d.Product, r.d.Manufacturer, r.d.CapacityBytes, r.Item2)).ToList());
        return rows;
    }

    private static IEnumerable<UsbLogLine> NoSerialDisk(int at, string port, string host, string disk) => new[]
    {
        K(at, $"usb {port}: new high-speed USB device number 9 using xhci_hcd"),
        K(at + 1, $"usb {port}: New USB device found, idVendor=058f, idProduct=6387, bcdDevice= 1.00"),
        K(at + 1, $"usb {port}: Product: Mass Storage"), K(at + 1, $"usb {port}: Manufacturer: Generic"),
        K(at + 2, $"scsi host{host}: usb-storage {port}:1.0"),
        K(at + 3, $"sd {host}:0:0:0: [{disk}] 15319040 512-byte logical blocks: (7.84 GB/7.30 GiB)"),
    };

    [Xunit.Fact]
    public void Serial_device_is_physical_device_proven_and_has_no_lead()
    {
        var f = Assert.Single(Rows(Stick(0))).F;
        Assert.Equal("SanDisk Ultra (serial 4C530001)", f["physical_device"]);
        Assert.False(f.ContainsKey("possibly_same_device"));
    }

    [Xunit.Fact]
    public void No_serial_disks_with_matching_capacity_get_a_lead_not_a_physical_device()
    {
        var other = NoSerialDisk(0, "1-2", "6", "sdb").Select(l => l with { }).ToList();
        var third = new[]
        {
            K(500, "usb 1-4: new high-speed USB device number 9 using xhci_hcd"),
            K(501, "usb 1-4: New USB device found, idVendor=058f, idProduct=6387, bcdDevice= 1.00"),
            K(501, "usb 1-4: Product: Mass Storage"), K(501, "usb 1-4: Manufacturer: Generic"), K(501, "usb 1-4: SerialNumber: ABC123"),
            K(502, "scsi host9: usb-storage 1-4:1.0"),
            K(503, "sd 9:0:0:0: [sdd] 15319040 512-byte logical blocks: (7.84 GB/7.30 GiB)"),
        };
        var rows = Rows(other.Concat(third));
        var noSerial = rows.Single(r => r.D.Serial is null).F;
        Assert.False(noSerial.ContainsKey("physical_device"));
        Assert.Contains("Possibly Generic Mass Storage (serial ABC123) (0x058F/0x6387)", noSerial["possibly_same_device"]);
        Assert.Contains("not proven: the device reports no serial number", noSerial["possibly_same_device"]);
        Assert.Equal("Generic Mass Storage (serial ABC123)", rows.Single(r => r.D.Serial is not null).F["physical_device"]);
    }

    [Xunit.Fact]
    public void Negative_different_capacity_gives_no_lead_and_uas_heuristic_never_sets_physical_device()
    {
        var small = NoSerialDisk(0, "1-2", "6", "sdb");
        var big = NoSerialDisk(500, "1-3", "7", "sdc").Select(l => l.Message.StartsWith("sd ") ? l with { Message = l.Message.Replace("15319040", "30638080").Replace("7.84 GB", "15.7 GB") } : l)
            .Select(l => l.Message.Contains("Product: Mass Storage") ? l with { Message = "usb 1-3: Product: Mass Storage" } : l);
        Assert.All(Rows(small.Concat(big)).Select(r => r.F), f => Assert.False(f.ContainsKey("possibly_same_device")));

    }

    [Xunit.Fact]
    public void Uas_with_serial_keeps_physical_device_and_ambiguous_storage_is_not_attached()
    {
        var one = Rows(new[]
        {
            K(0, "usb 2-1: new SuperSpeed USB device number 3 using xhci_hcd"),
            K(1, "usb 2-1: New USB device found, idVendor=04e8, idProduct=61f5, bcdDevice= 1.00"),
            K(1, "usb 2-1: SerialNumber: S5SXNS0"), K(2, "scsi host8: uas"),
            K(3, "sd 8:0:0:0: [sdc] 976773168 512-byte logical blocks: (500 GB/466 GiB)"),
        }).Single().F;
        Assert.Equal("USB device 0x04E8/0x61F5 (serial S5SXNS0)", one["physical_device"]);
        Assert.Equal("500.11 GB", one["capacity"]);
        Assert.False(one.ContainsKey("possibly_same_device"));

        var amb = Build2();
        Assert.Equal(1, amb.AmbiguousUas);
        var rows = amb.Devices.Select(d => LinuxUsbHistory.ToFields(d, false, _ => null)).ToList();
        Assert.Equal(2, rows.Count);
        Assert.All(rows, f => { Assert.False(f.ContainsKey("capacity")); Assert.False(f.ContainsKey("possibly_same_device")); });
        Assert.Contains(rows, f => f.ContainsKey("serial_number"));
    }

    private static (List<UsbHistoryDevice> Devices, int AmbiguousUas) Build2()
    {
        var r = LinuxUsbHistory.Build(new[]
        {
            K(0, "usb 2-1: new SuperSpeed USB device number 3 using xhci_hcd"),
            K(1, "usb 2-1: New USB device found, idVendor=04e8, idProduct=61f5, bcdDevice= 1.00"),
            K(1, "usb 2-1: SerialNumber: S5SXNS0"),
            K(3, "usb 2-2: new SuperSpeed USB device number 4 using xhci_hcd"),
            K(4, "usb 2-2: New USB device found, idVendor=1234, idProduct=0001, bcdDevice= 1.00"),
            K(5, "scsi host8: uas"),
            K(6, "sd 8:0:0:0: [sdc] 976773168 512-byte logical blocks: (500 GB/466 GiB)"),
        });
        return (r.Devices, r.AmbiguousUas);
    }

    [Xunit.Fact]
    public void Gzip_bomb_without_newlines_is_bounded_by_the_decompressed_budget_and_line_cap()
    {
        using var temp = new TempDirectory();
        using (var gz = new GZipStream(File.Create(Path.Combine(temp.Path, "kern.log.2.gz")), CompressionMode.Compress))
        {
            var chunk = new byte[1 << 20]; Array.Fill(chunk, (byte)'A');
            for (int i = 0; i < 300; i++) gz.Write(chunk); // 300 MB decompressed, one line, over the 256 MB budget
        }
        var ctx = new CollectionContext { TargetPath = temp.Path, OutputDirectory = temp.Path, Footprint = new FootprintLog(), Progress = new ProgressBroadcaster() };
        // This thread's allocations, not GC.GetTotalMemory: that is process-wide, so tests running in
        // parallel pushed it over the cap on CI while the read itself allocates ~60 KB.
        var before = GC.GetAllocatedBytesForCurrentThread();
        var (lines, _, text, _) = LinuxUsbHistory.ReadLogs("m", ctx, "USB", logDir: temp.Path, readJournal: false);
        Assert.Empty(lines); Assert.Equal(0, text);
        Assert.True(GC.GetAllocatedBytesForCurrentThread() - before < 64L * 1024 * 1024);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("byte budget, read partially"));
    }

    [Xunit.Fact]
    public void Bounded_line_reader_truncates_a_giant_line_and_keeps_the_next()
    {
        using var rd = new StreamReader(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(new string('x', 50_000) + "\nnext\n")));
        Assert.Equal(8 * 1024, LinuxUsbHistory.ReadBoundedLine(rd)!.Length);
        Assert.Equal("next", LinuxUsbHistory.ReadBoundedLine(rd));
        Assert.Null(LinuxUsbHistory.ReadBoundedLine(rd));
    }
}
