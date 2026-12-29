using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Synthetic SYSTEM/SOFTWARE/NTUSER hives and EVTX fixtures for the Windows USB Device History correlator.</summary>
public sealed class UsbDeviceHistoryTests
{
    private const string Cont1 = "{11111111-1111-1111-1111-111111111111}"; // SanDisk stick
    private const string Cont2 = "{22222222-2222-2222-2222-222222222222}"; // UAS SSD
    private const string Cont3 = "{33333333-3333-3333-3333-333333333333}"; // MTP phone
    private const string Cont4 = "{44444444-4444-4444-4444-444444444444}"; // hub
    private const string Cont5 = "{55555555-5555-5555-5555-555555555555}"; // composite
    private const string Internal = "{00000000-0000-0000-FFFF-FFFFFFFFFFFF}";
    private const string StickPath = @"_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00#4C530001231234&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}";
    private const string VolGuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    private static readonly DateTime FirstInstall = new(2025, 3, 1, 8, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Arrival = new(2025, 6, 1, 9, 0, 0, DateTimeKind.Utc);
    private static readonly DateTime Removal = new(2025, 6, 1, 9, 30, 0, DateTimeKind.Utc);

    private static void Props(SyntheticKey inst, DateTime? first = null, DateTime? arrival = null, DateTime? removal = null)
    {
        var g = inst.Key(@"Properties\{83da6326-97a6-4088-9453-a1923f573b29}");
        g.Key(@"0064\00000000").FileTime("", (first ?? FirstInstall).AddDays(1));
        if (first is not null) g.Key(@"0065\00000000").FileTime("", first.Value);
        if (arrival is not null) g.Key(@"0066\00000000").FileTime("", arrival.Value);
        if (removal is not null) g.Key(@"0067\00000000").FileTime("", removal.Value);
    }

    private static SyntheticKey Node(SyntheticKey root, string path, string container, string? service = null, string? friendly = null, string? desc = null, string? cls = null, string? prefix = null)
    {
        var k = root.Key($@"ControlSet001\Enum\{path}");
        k.Str("ContainerID", container);
        if (service is not null) k.Str("Service", service);
        if (friendly is not null) k.Str("FriendlyName", friendly);
        if (desc is not null) k.Str("DeviceDesc", desc);
        if (cls is not null) k.Str("Class", cls);
        if (prefix is not null) k.Str("ParentIdPrefix", prefix);
        return k;
    }

    private static byte[] Utf16(string s) => Encoding.Unicode.GetBytes(s + "\0");

    private static byte[] MbrValue(uint sig, ulong offset)
    {
        var b = new byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(b, sig);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(4), offset);
        return b;
    }

    /// <summary>A real-shaped 1006 PartitionTable: DRIVE_LAYOUT_INFORMATION_EX with 144-byte partition entries from byte 48.</summary>
    private static byte[] Table(bool gpt, uint mbrSig, params (ulong Offset, Guid Id)[] parts)
    {
        var b = new byte[48 + 144 * parts.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(b, gpt ? 1u : 0u);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), (uint)parts.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), mbrSig);
        for (var i = 0; i < parts.Length; i++)
        {
            var o = 48 + i * 144;
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(o), gpt ? 1u : 0u);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(o + 8), parts[i].Offset);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(o + 16), 1UL << 30);
            if (gpt) parts[i].Id.TryWriteBytes(b.AsSpan(o + 48, 16));
        }
        return b;
    }

    private static readonly Guid T7PartitionId = new("2c6b9f32-881c-4d48-81ff-213678380ab7");

    private static byte[] Fat32Vbr(uint vsn)
    {
        var b = new byte[512];
        Encoding.ASCII.GetBytes("MSDOS5.0").CopyTo(b, 3);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x43), vsn);
        Encoding.ASCII.GetBytes("FAT32   ").CopyTo(b, 0x52);
        return b;
    }

    private static byte[] ExfatVbr(uint vsn)
    {
        var b = new byte[512];
        Encoding.ASCII.GetBytes("EXFAT   ").CopyTo(b, 3);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x64), vsn);
        return b;
    }

    private static SyntheticKey BuildSystem()
    {
        var root = new SyntheticKey("SYSTEM");
        root.Key("Select").Dword("Current", 1);

        // 1. USBSTOR stick (also exposed through Enum\USB and STORAGE\Volume)
        var usb1 = Node(root, @"USB\VID_0781&PID_5581\4C530001231234", Cont1, service: "USBSTOR", desc: "@usbstor.inf,%generic%;USB Mass Storage Device", prefix: "7&1b8f6c3&0");
        Props(usb1, FirstInstall, Arrival, Removal);
        var st1 = Node(root, @"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\4C530001231234&0", Cont1, service: "disk", friendly: "SanDisk Cruzer Blade USB Device");
        Props(st1, FirstInstall, Arrival, Removal);
        Node(root, @"STORAGE\Volume\" + StickPath, Cont1);

        // 2. UAS SSD: SCSI only, never in USBSTOR
        var usb2 = Node(root, @"USB\VID_04E8&PID_4001\MSFT30S4ABC123456", Cont2, service: "UASPStor", desc: "@uaspstor.inf,%d%;USB Attached SCSI (UAS) Mass Storage Device");
        usb2.Multi("HardwareID", @"USB\VID_04E8&PID_4001&REV_0100", @"USB\VID_04E8&PID_4001");
        Props(usb2, FirstInstall, Arrival, Removal);
        Node(root, @"SCSI\Disk&Ven_Samsung&Prod_PSSD_T7&Rev_0\5&1a2b3c&0&000000", Cont2, service: "disk", friendly: "Samsung PSSD T7 SCSI Disk Device");

        // 3. MTP phone
        Node(root, @"USB\VID_18D1&PID_4EE1\R58M123ABC", Cont3, service: "WUDFWpdMtp", desc: "@oem1.inf,%d%;MTP USB Device");
        Node(root, @"SWD\WPDBUSENUM\{aaaa1111-0000-0000-0000-000000000001}#0000000000000000", Cont3, friendly: "Pixel 6");

        // 4. hubs and an internal webcam
        Node(root, @"USB\VID_05E3&PID_0610\5&abcdef&0&1", Cont4, service: "USBHUB3");
        root.Key(@"ControlSet001\Enum\USB\ROOT_HUB30\4&1&0&0").Str("Service", "USBHUB3");
        Node(root, @"USB\VID_04F2&PID_B6D0\0001", Internal, service: "usbvideo");

        // 5. composite: parent usbccgp, MI_00 mass storage, MI_01 HID
        Node(root, @"USB\VID_0951&PID_1666\ABCDEF0123", Cont5, service: "usbccgp");
        Node(root, @"USB\VID_0951&PID_1666&MI_00\7&2f1e3d&0&0000", Cont5, service: "USBSTOR");
        Node(root, @"USB\VID_0951&PID_1666&MI_01\7&2f1e3d&0&0001", Cont5, service: "HidUsb", cls: "HIDClass");
        Node(root, @"USBSTOR\Disk&Ven_Kingston&Prod_DT_100&Rev_PMAP\ABCDEF0123&0", Cont5, service: "disk");

        // 6. device with no serial (synthesised instance id) and no 0065
        Node(root, @"USBSTOR\Disk&Ven_Generic&Prod_Flash&Rev_8.07\7&3a2b1c&0&0", "{66666666-6666-6666-6666-666666666666}", service: "disk");

        // two serial-less units sharing the stick's VID/PID/product: one capacity-close to it (lead), one far away (no lead)
        Node(root, @"USB\VID_0781&PID_5581\6&abc123&0&2", "{77777777-7777-7777-7777-777777777777}", service: "USBSTOR", prefix: "6&abc123&0");
        Node(root, @"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\6&abc123&0&0", "{77777777-7777-7777-7777-777777777777}", service: "disk");
        Node(root, @"USB\VID_0781&PID_5581\6&def456&0&2", "{88888888-8888-8888-8888-888888888888}", service: "USBSTOR", prefix: "6&def456&0");
        Node(root, @"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\6&def456&0&0", "{88888888-8888-8888-8888-888888888888}", service: "disk");

        // internal NVMe disk must never become a USB row
        Node(root, @"SCSI\Disk&Ven_NVMe&Prod_Samsung\5&99&0&000000", Internal, service: "disk");

        // MountedDevices
        var md = root.Key("MountedDevices");
        md.Bin(@"\DosDevices\E:", Utf16(StickPath));
        md.Bin(@"\??\Volume{" + VolGuid + "}", Utf16(StickPath));
        md.Bin(@"\DosDevices\F:", [.. Encoding.ASCII.GetBytes("DMIO:ID:"), .. T7PartitionId.ToByteArray()]);   // GPT partition id, as on a real laptop
        md.Bin(@"\DosDevices\H:", MbrValue(0x0BADCAFE, 1UL << 20));                                          // MBR signature + offset (wiped-Enum stick)
        md.Bin(@"\??\Volume{99999999-0000-0000-0000-000000000009}", Utf16(@"_??_USBSTOR#Disk&Ven_Verbatim&Prod_Store_n_Go&Rev_PMAP#0780000000AB&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"));
        md.Bin(@"\DosDevices\C:", MbrValue(0x11223344, 1UL << 20));
        return root;
    }

    private static SyntheticKey BuildSoftware()
    {
        var sw = new SyntheticKey("SOFTWARE");
        sw.Key(@"Microsoft\Windows Portable Devices\Devices\STORAGE#VOLUME#" + StickPath.Replace("Disk&", "DISK&").ToUpperInvariant()).Str("FriendlyName", "CRUZER");
        sw.Key(@"Microsoft\Windows NT\CurrentVersion\EMDMgmt\" + StickPath + "_CRUZER_3735928559");
        return sw;
    }

    private static SyntheticKey BuildNtuser(bool withMount)
    {
        var nt = new SyntheticKey("NTUSER");
        var mp = nt.Key(@"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2");
        mp.Key("{" + (withMount ? VolGuid : "deadbeef-0000-0000-0000-000000000000") + "}").LastWriteUtc = new DateTime(2025, 6, 1, 9, 1, 0, DateTimeKind.Utc);
        return nt;
    }

    private static UsbPartitionEvent P(DateTime t, string parent, string serial, long cap, byte[]? table, params byte[][] vbrs) =>
        new(t, 1, parent, serial, "SanDisk", "Cruzer Blade", "1.00", cap, cap > 0, table, vbrs);

    private static (UsbInputs Inputs, CollectionContext Ctx) Fixture(string? examiner = null)
    {
        var inputs = new UsbInputs
        {
            System = SyntheticHive.Build(BuildSystem()),
            Software = SyntheticHive.Build(BuildSoftware()),
            Users = [("alice", SyntheticHive.Build(BuildNtuser(true))), ("bob", SyntheticHive.Build(BuildNtuser(false)))],
            PartitionEvents =
            [
                P(new(2025, 6, 1, 9, 0, 5, DateTimeKind.Utc), @"USB\VID_0781&PID_5581\4C530001231234", "4C530001231234", 15_500_000_000, null, Fat32Vbr(0xAAAA5555)),
                P(new(2025, 6, 1, 9, 30, 0, DateTimeKind.Utc), @"USB\VID_0781&PID_5581\4C530001231234", "4C530001231234", 0, null),
                P(new(2025, 7, 2, 10, 0, 0, DateTimeKind.Utc), @"USB\VID_0781&PID_5581\4C530001231234", "4C530001231234", 15_500_000_000, null, Fat32Vbr(0xAAAA5555)),
                P(new(2025, 6, 5, 12, 0, 0, DateTimeKind.Utc), @"SCSI\Disk&Ven_Samsung&Prod_PSSD_T7&Rev_0\5&1a2b3c&0&000000", "S4ABC123456", 500_088_569_856, Table(true, 0, (1UL << 20, T7PartitionId)), ExfatVbr(0x11112222)),
                P(new(2025, 8, 1, 10, 0, 0, DateTimeKind.Utc), @"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\6&abc123&0&0", "", 15_550_000_000, null),
                P(new(2025, 8, 2, 10, 0, 0, DateTimeKind.Utc), @"USBSTOR\Disk&Ven_SanDisk&Prod_Cruzer_Blade&Rev_1.00\6&def456&0&0", "", 64_000_000_000, null),
                // device whose Enum keys were wiped
                P(new(2025, 5, 1, 7, 0, 0, DateTimeKind.Utc), @"USB\VID_1234&PID_5678\WIPED0000001", "WIPED0000001", 8_000_000_000, Table(false, 0x0BADCAFE, (1UL << 20, Guid.Empty)), Fat32Vbr(0x0BADF00D)),
            ],
            PnpEvents =
            [
                new(new(2025, 6, 1, 9, 0, 1, DateTimeKind.Utc), 400, @"USB\VID_0781&PID_5581\4C530001231234"),
                new(new(2025, 6, 1, 9, 0, 9, DateTimeKind.Utc), 400, @"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER_BLADE&REV_1.00\4C530001231234&0"),
                new(new(2025, 7, 2, 10, 0, 2, DateTimeKind.Utc), 400, @"USB\VID_0781&PID_5581\4C530001231234"),
            ],
            SetupSections =
            [
                new(@"USBSTOR\Disk&Ven_Generic&Prod_Flash&Rev_8.07\7&3a2b1c&0&0", "2024-11-02 14:03:09", new(2024, 11, 2, 14, 3, 9)),
                new(@"USBSTOR\Disk&Ven_Wiped&Prod_Gone&Rev_1\WIPED0000002&0", "2024-01-01 01:02:03", new(2024, 1, 1, 1, 2, 3)),
            ],
            ExaminerSerial = examiner,
        };
        var ctx = new CollectionContext
        {
            TargetPath = Path.GetTempPath(), OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        };
        return (inputs, ctx);
    }

    private static Dictionary<string, Fact> ByName(IReadOnlyList<Fact> facts) =>
        facts.ToDictionary(f => f.Fields.GetValueOrDefault("serial_number") ?? f.Fields["volume_name"], StringComparer.OrdinalIgnoreCase);

    [Fact]
    public void A_new_volume_serial_between_two_connections_is_a_reformat()
    {
        DateTime At(int day) => new(2025, 6, day, 9, 0, 0, DateTimeKind.Utc);
        UsbPartitionEvent E(int day, params byte[][] vbrs) => P(At(day), @"USB\VID_0781&PID_5581\1", "1", 1_000, null, vbrs);

        Assert.Null(UsbDeviceCorrelator.ReformattedBetween([E(1, Fat32Vbr(1)), E(2, Fat32Vbr(1))]));
        Assert.Null(UsbDeviceCorrelator.ReformattedBetween([E(1, Fat32Vbr(1)), E(2, new byte[512]), E(3, Fat32Vbr(1), ExfatVbr(2))]));   // unreadable record; second partition added
        Assert.Equal("2025-06-02T09:00:00Z and 2025-06-05T09:00:00Z",
            UsbDeviceCorrelator.ReformattedBetween([E(5, ExfatVbr(9)), E(1, Fat32Vbr(1)), E(2, Fat32Vbr(1))]));
    }

    [Fact]
    public void One_row_per_physical_device_and_every_class_is_handled()
    {
        var (inputs, ctx) = Fixture();
        var facts = UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs);
        var rows = ByName(facts);

        Assert.All(facts, f => { Assert.Null(f.Severity); Assert.Equal("USB Device History", f.SubArtifact); });
        // Every row carries the same columns in the same order, so the report's column order is fixed across OSes.
        var order = facts[0].Fields.Keys.ToList();
        Assert.All(facts, f => Assert.Equal(order, f.Fields.Keys.Take(order.Count)));
        Assert.Equal("volume_name", order[0]);
        Assert.All(facts, f => Assert.DoesNotContain(f.Fields.Keys, k => k is "evidence" or "sources" or "raw_records" or "last_seen_utc" or "device_kind" or "device_class"));

        // stick, UAS SSD, MTP phone, composite, serial-less stick, and the two event-only devices
        Assert.Equal(10, facts.Count);
        Assert.Contains("4C530001231234", rows.Keys);
        Assert.Contains("S4ABC123456", rows.Keys);
        Assert.Contains("R58M123ABC", rows.Keys);
        Assert.Contains("ABCDEF0123", rows.Keys);
        Assert.Contains("WIPED0000001", rows.Keys);

        var log = string.Join("\n", ctx.Footprint.Snapshot().Select(e => e.Detail));
        Assert.Contains("hubs 1", log);
        Assert.Contains("root hubs 1", log);
        Assert.Contains("webcams and audio 1", log);
        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("device_name")?.Contains("NVMe") == true);
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Mounted Devices");
    }

    [Fact]
    public void Usbstor_stick_is_fully_correlated()
    {
        var (inputs, ctx) = Fixture();
        var f = ByName(UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs))["4C530001231234"].Fields;

        Assert.Equal("SanDisk Cruzer Blade USB Device", f["device_name"]);   // differs from the volume label, so both appear
        Assert.Equal("SanDisk", f["vendor"]);
        Assert.Equal("Cruzer Blade", f["product"]);
        Assert.Equal("1.00", f["revision"]);
        Assert.Equal("0x0781", f["vendor_id"]);
        Assert.Equal("0x5581", f["product_id"]);
        Assert.False(f.HasValue("serial_is_unique"));
        Assert.Equal("2025-03-01T08:00:00Z", f["first_connected"]);
        Assert.Equal("2025-07-02T10:00:00Z", f["last_connected"]);   // newer 1006 beats Properties 0066
        Assert.Equal("2025-06-01T09:30:00Z", f["last_removed"]);
        Assert.Equal("2", f["connection_count"]);                       // 1006 + two PnP 400s inside two minutes are ONE plug-in
        Assert.Equal("2025-06-01T09:00:01Z; 2025-07-02T10:00:00Z", f["connect_times"]);
        Assert.Equal("unknown", f["attached_now"]);
        Assert.Equal("E:", f["mount_point"]);
        Assert.Equal("{" + VolGuid + "}", f["volume_guid"]);
        Assert.Equal("CRUZER", f["volume_name"]);
        Assert.Equal("AAAA-5555; DEAD-BEEF", f["volume_serial"]);
        Assert.Equal("FAT32", f["filesystem"]);
        Assert.Equal("15.5 GB", f["capacity"]);
        Assert.Equal("alice", f["users"]);
        Assert.False(f.HasValue("is_examiner_media"));
    }

    [Fact]
    public void Uas_ssd_with_only_a_scsi_node_still_produces_a_row_and_links_its_drive_letter_through_the_mbr()
    {
        var (inputs, ctx) = Fixture();
        var f = ByName(UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs))["S4ABC123456"].Fields;

        Assert.Equal("Samsung", f["vendor"]);
        Assert.Equal("PSSD T7", f["product"]);
        Assert.Equal("Samsung PSSD T7 SCSI Disk Device", f["device_name"]);
        Assert.Equal("F:", f["mount_point"]);                    // DMIO:ID: GPT partition id matched through the real 1006 PartitionTable layout
        Assert.Equal("0x04E8", f["vendor_id"]);
        Assert.Equal("0x4001", f["product_id"]);
        Assert.Equal("1.00", f["revision"]);      // USB bcdDevice from the HardwareID REV_0100, not the SCSI "0"
        Assert.Equal("exFAT", f["filesystem"]);
        Assert.Equal("1111-2222", f["volume_serial"]);
        Assert.Equal("500.09 GB", f["capacity"]);
        Assert.False(f.HasValue("users"));
    }

    [Fact]
    public void Mtp_phone_composite_and_serialless_stick()
    {
        var (inputs, ctx) = Fixture();
        var rows = ByName(UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs));

        var phone = rows["R58M123ABC"].Fields;
        Assert.Equal("Pixel 6", phone["volume_name"]);
        Assert.False(phone.HasValue("device_name"));          // equals the volume name, so not repeated

        var comp = rows["ABCDEF0123"].Fields;                    // parent + MI_00 + MI_01 + USBSTOR fold into ONE row
        Assert.Equal("Kingston", comp["vendor"]);
        Assert.Equal("DT 100", comp["product"]);

        var nameless = rows["7&3a2b1c&0"].Fields;
        Assert.Equal("no", nameless["serial_is_unique"]);
        Assert.StartsWith("2024-11-02T14:03:09 (host local time", nameless["first_connected"]);
    }

    [Fact]
    public void A_mapped_usbstor_volume_with_no_enum_key_becomes_a_device_only_row()
    {
        var (inputs, ctx) = Fixture();
        var rows = ByName(UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs));
        var v = rows["0780000000AB"].Fields;
        Assert.Equal("Verbatim", v["vendor"]);
        Assert.Equal("Store n Go", v["product"]);
        Assert.Equal("{99999999-0000-0000-0000-000000000009}", v["volume_guid"]);
        Assert.Equal("Verbatim Store n Go (serial 0780000000AB)", v["physical_device"]);
        Assert.False(v.HasValue("first_connected"));
    }

    [Fact]
    public void Usb_history_is_emitted_by_os_metrics_only_never_by_windows_artifacts()
    {
        var dir = AppContext.BaseDirectory;
        while (dir is not null && !Directory.Exists(Path.Combine(dir, "src", "ForenSight.Modules"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        var win = Path.Combine(dir!, "src", "ForenSight.Modules", "windows");
        Assert.DoesNotContain("UsbRegistryCollector.Collect(", File.ReadAllText(Path.Combine(win, "WindowsArtifactsModule.cs")));
        Assert.Contains("UsbRegistryCollector.Collect(", File.ReadAllText(Path.Combine(win, "WindowsOsMetricsCollector.cs")));
    }

    [Fact]
    public void Examiner_serial_peek_never_starts_a_read_and_ignores_unfinished_or_failed_reads()
    {
        Assert.Null(ForenSight.Modules.Licensing.DeviceFingerprint.Peek(null));
        var pending = new TaskCompletionSource<(ForenSight.Modules.Licensing.SerialReadResult, IReadOnlyList<FootprintEntry>)>();
        Assert.Null(ForenSight.Modules.Licensing.DeviceFingerprint.Peek(pending.Task));
        var bad = Task.FromResult<(ForenSight.Modules.Licensing.SerialReadResult, IReadOnlyList<FootprintEntry>)>((ForenSight.Modules.Licensing.SerialReadResult.Unreadable("x", "n"), []));
        Assert.Null(ForenSight.Modules.Licensing.DeviceFingerprint.Peek(bad));
        var ok = Task.FromResult<(ForenSight.Modules.Licensing.SerialReadResult, IReadOnlyList<FootprintEntry>)>((new("ABC123", "t"), []));
        Assert.Equal("ABC123", ForenSight.Modules.Licensing.DeviceFingerprint.Peek(ok)!.Serial);
    }

    [Fact]
    public void Msft30_prefix_is_stripped_from_the_serial()
    {
        Assert.Equal("S6XPNS0T722830R", UsbDeviceCorrelator.RealSerial("MSFT30S6XPNS0T722830R"));
        Assert.Equal("00000000NACN0L5W", UsbDeviceCorrelator.RealSerial("MSFT3000000000NACN0L5W"));
        Assert.Equal("MSFT30", UsbDeviceCorrelator.RealSerial("MSFT30"));
        Assert.Equal("1.00", UsbDeviceCorrelator.BcdFromHardwareIds("USB\\VID_04E8&PID_4001&REV_0100\0USB\\VID_04E8&PID_4001"));
        Assert.Null(UsbDeviceCorrelator.BcdFromHardwareIds("nothing"));
    }

    [Fact]
    public void Devices_whose_enum_keys_were_wiped_survive_from_the_logs()
    {
        var (inputs, ctx) = Fixture();
        var rows = ByName(UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs));

        var wiped = rows["WIPED0000001"].Fields;
        Assert.Equal("0BAD-F00D", wiped["volume_serial"]);
        Assert.Equal("H:", wiped["mount_point"]);                // 12-byte MBR signature+offset value
        Assert.Equal("2025-05-01T07:00:00Z", wiped["last_connected"]);

        var setupOnly = rows["WIPED0000002"].Fields;
        Assert.Equal("Wiped", setupOnly["vendor"]);
        Assert.Contains("host local time", setupOnly["first_connected"]);
    }

    [Fact]
    public void Physical_device_is_proven_only_and_possibly_same_device_is_a_lead_with_a_reason()
    {
        var (inputs, ctx) = Fixture();
        var facts = UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs);
        var rows = ByName(facts);

        Assert.Equal("SanDisk Cruzer Blade (serial 4C530001231234)", rows["4C530001231234"].Fields["physical_device"]);
        Assert.Equal("Samsung PSSD T7 (serial S4ABC123456)", rows["S4ABC123456"].Fields["physical_device"]);
        Assert.False(rows["4C530001231234"].Fields.HasValue("possibly_same_device"));

        var near = rows["6&abc123&0&2"].Fields;
        Assert.False(near.HasValue("physical_device"));
        Assert.Equal("no", near["serial_is_unique"]);
        Assert.Equal("Possibly SanDisk Cruzer Blade (serial 4C530001231234) — same vendor/product ID and product, capacity 15.55 GB vs 15.5 GB; not proven: Windows assigned this device a non-unique serial, so it cannot be tied to one physical unit",
            near["possibly_same_device"]);

        var far = rows["6&def456&0&2"].Fields;                  // capacity 64 GB is not within 1%: no lead, and never a physical_device
        Assert.False(far.HasValue("possibly_same_device"));
        Assert.False(far.HasValue("physical_device"));
        Assert.False(rows["7&3a2b1c&0"].Fields.HasValue("possibly_same_device")); // no VID/PID/capacity at all
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("possibly_same_device, a lead only"));
    }

    [Fact]
    public void Examiner_media_is_flagged_not_hidden()
    {
        var (inputs, ctx) = Fixture(examiner: " 4c530001231234 ");
        var rows = ByName(UsbRegistryCollector.CollectFrom("crossplatform.osmetrics", ctx, inputs));

        Assert.Equal("yes", rows["4C530001231234"].Fields["is_examiner_media"]);
        Assert.All(rows.Where(r => r.Key != "4C530001231234"), r => Assert.False(r.Value.Fields.HasValue("is_examiner_media")));
    }

    [Fact]
    public void The_dead_system_channel_device_mapping_is_gone_and_20001_remains()
    {
        Assert.Null(EventLogsCollector.Bucket("System", 1006));
        Assert.Null(EventLogsCollector.Bucket("System", 2100));
        Assert.Equal("Device Events", EventLogsCollector.Bucket("System", 20001));
        Assert.DoesNotContain(EventLogChannels.Live, c => c.Contains("Partition") || c.Contains("Kernel-PnP"));
    }

    [Fact]
    public void Wrong_os_returns_empty_without_throwing()
    {
        if (OperatingSystem.IsWindows()) return;
        var ctx = new CollectionContext
        {
            TargetPath = Path.GetTempPath(), OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        };
        Assert.Empty(UsbRegistryCollector.Collect("crossplatform.osmetrics", ctx, null, CancellationToken.None));
    }

    [Fact]
    public void Partition_and_pnp_events_decode_from_real_evtx_bytes()
    {
        var t = new DateTime(2025, 6, 1, 9, 0, 0, DateTimeKind.Utc);
        var vbr = Convert.ToHexString(Fat32Vbr(0xAAAA5555));
        var evtx = EvtxBuilder.BuildFileOfEvents("Microsoft-Windows-Partition/Diagnostic",
            (1006, t, [("ParentId", @"USB\VID_0781&PID_5581\4C530001231234"), ("SerialNumber", "4C530001231234"), ("Capacity", "15500000000"), ("Vbr0", vbr)]),
            (1006, t.AddMinutes(30), [("ParentId", @"USB\VID_0781&PID_5581\4C530001231234"), ("SerialNumber", "4C530001231234"), ("Capacity", "0"), ("Vbr0", new string('0', 1024))]),
            (1007, t, [("ParentId", "x")]));
        var parsed = EvtxParser.Parse(evtx, false, 1000)!;
        var events = parsed.Records.Select(UsbEventSources.ToPartitionEvent).Where(e => e is not null).Select(e => e!).ToList();

        Assert.Equal(2, events.Count);
        Assert.True(events[0].Connect);
        Assert.Equal(t, events[0].TimeUtc);
        Assert.Equal("AAAA-5555", UsbEventSources.ParseVbr(Assert.Single(events[0].Vbrs))!.VolumeSerial);
        Assert.False(events[1].Connect);
        Assert.Empty(events[1].Vbrs);

        var pnp = EvtxBuilder.BuildFileOfEvents("Microsoft-Windows-Kernel-PnP/Configuration",
            (400, t, [("DeviceInstanceId", @"USB\VID_0781&PID_5581\4C530001231234")]), (410, t, [("Other", "x")]));
        var pe = EvtxParser.Parse(pnp, false, 1000)!.Records.Select(UsbEventSources.ToPnpEvent).Where(e => e is not null).ToList();
        Assert.Single(pe);
        Assert.Equal(400, pe[0]!.EventId);
    }

    [Fact]
    public void Setupapi_sections_keep_only_usb_devices_and_never_throw_on_junk()
    {
        const string log = ">>>  [Device Install (Hardware initiated) - USB\\VID_0781&PID_5581\\4C53]\n>>>  Section start 2023/05/01 10:11:12.345\n  noise\n" +
            ">>>  [Device Install (Hardware initiated) - PCI\\VEN_8086&DEV_1234\\3&1]\n>>>  Section start 2023/05/02 10:11:12.345\n" +
            ">>>  [Device Install (Hardware initiated) - USB\\VID_0781&PID_5581&MI_00\\7&1]\n>>>  Section start 2023/05/03 10:11:12.345\n" +
            ">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_A&Prod_B&Rev_1\\4C53&0]\n>>>  Section start 2023/05/01 10:11:13.000\n" +
            ">>>  [broken\n\0\0\n";
        var s = UsbEventSources.ParseSetupApi(log);
        Assert.Equal(2, s.Count);
        Assert.Equal("2023-05-01 10:11:12", s[0].LocalStamp);
        Assert.Empty(UsbEventSources.ParseSetupApi(""));
    }

    [Fact]
    public void Hostile_binary_values_degrade_to_null()
    {
        Assert.Null(UsbEventSources.ParseVbr(new byte[4]));
        Assert.Null(UsbEventSources.HexToBytes("ZZ"));
        Assert.Null(UsbEventSources.HexToBytes("ABC"));
        Assert.Empty(UsbEventSources.ParsePartitionTable(new byte[10]));
        Assert.Empty(UsbEventSources.ParsePartitionTable(new byte[2000]));
    }
}

// USB rows carry every canonical column (blank when unknown), so "absent" means "no value".
internal static class UsbFieldAssertions
{
    public static bool HasValue(this IReadOnlyDictionary<string, string?> fields, string key) =>
        fields.TryGetValue(key, out var value) && !string.IsNullOrEmpty(value);
}
