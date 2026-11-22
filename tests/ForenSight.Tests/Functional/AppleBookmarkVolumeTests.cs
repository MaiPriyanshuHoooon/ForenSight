using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Synthetic two-TOC bookmark: TOC 0x1 = external T7, TOC 0xF000 = boot volume (the fabrication trap).</summary>
public class AppleBookmarkVolumeTests
{
    private const string T7Uuid = "59A0C2DA-43FE-367B-9737-750EBF32CDAA";
    private const string BootUuid = "D8CDC078-A90C-409E-85D3-A0849F4AD60E";

    private static byte[] Build(ulong flags, ulong mask, bool secondToc = true)
    {
        var data = new List<byte>();
        data.AddRange(new byte[4]); // first-TOC offset, patched below
        uint Add(int type, byte[] body)
        {
            var off = (uint)data.Count;
            data.AddRange(BitConverter.GetBytes((uint)body.Length));
            data.AddRange(BitConverter.GetBytes((uint)type));
            data.AddRange(body);
            while (data.Count % 4 != 0) data.Add(0);
            return off;
        }
        byte[] Str(string s) => System.Text.Encoding.UTF8.GetBytes(s);
        byte[] Flags(ulong f, ulong m) => BitConverter.GetBytes(f).Concat(BitConverter.GetBytes(m)).Concat(new byte[8]).ToArray();

        var t7 = new (uint key, uint off)[]
        {
            (0x2002, Add(0x101, Str("/Volumes/T7"))), (0x2010, Add(0x101, Str("T7"))),
            (0x2011, Add(0x101, Str(T7Uuid))), (0x2012, Add(0x304, BitConverter.GetBytes(500088569856L))),
            (0x2013, Add(0x400, BitConverter.GetBytes(-978307200.0).Reverse().ToArray())),
            (0x2020, Add(0x201, Flags(flags, mask))),
        };
        var boot = new (uint key, uint off)[]
        {
            (0x2002, Add(0x101, Str("/"))), (0x2010, Add(0x101, Str("Macintosh HD"))),
            (0x2011, Add(0x101, Str(BootUuid))), (0x2012, Add(0x304, BitConverter.GetBytes(245107195904L))),
            (0x2020, Add(0x201, Flags(0x81, mask))),
        };

        uint Toc(uint id, (uint key, uint off)[] e, Func<uint> next)
        {
            var off = (uint)data.Count;
            data.AddRange(BitConverter.GetBytes(0u)); // size, unused by the reader
            data.AddRange(BitConverter.GetBytes(0xFFFFFFFEu));
            data.AddRange(BitConverter.GetBytes(id));
            var nextAt = data.Count;
            data.AddRange(BitConverter.GetBytes(0u));
            data.AddRange(BitConverter.GetBytes((uint)e.Length));
            foreach (var (k, o) in e) { data.AddRange(BitConverter.GetBytes(k)); data.AddRange(BitConverter.GetBytes(o)); data.AddRange(new byte[4]); }
            var n = next();
            data.RemoveRange(nextAt, 4); data.InsertRange(nextAt, BitConverter.GetBytes(n));
            return off;
        }
        var first = Toc(1, t7, () => secondToc ? Toc(0xF000, boot, () => 0) : 0);
        var bytes = data.ToArray();
        BitConverter.GetBytes(first).CopyTo(bytes, 0);

        var blob = new List<byte>();
        blob.AddRange("book"u8.ToArray());
        blob.AddRange(BitConverter.GetBytes((uint)(48 + bytes.Length)));
        blob.AddRange(new byte[4]);
        blob.AddRange(BitConverter.GetBytes(48u));
        blob.AddRange(new byte[32]);
        blob.AddRange(bytes);
        return blob.ToArray();
    }

    [Fact]
    public void Reads_the_target_volume_and_never_the_boot_volume_toc()
    {
        var v = AppleBookmark.TryReadVolume(Build(0x101, 0x1_0000_13EF));
        Assert.NotNull(v);
        Assert.Equal(T7Uuid, v!.Uuid);
        Assert.Equal("T7", v.Name);
        Assert.Equal(500088569856L, v.Size);
        Assert.Null(v.CreatedUtc); // exFAT has no creation date (1970)
        Assert.True(v.Local && v.External);
        Assert.False(v.Internal || v.DiskImage);
    }

    [Fact]
    public void Flags_outside_the_valid_mask_are_not_trusted_and_disk_image_is_detected()
    {
        Assert.False(AppleBookmark.TryReadVolume(Build(0x101, 0x1))!.External);
        Assert.True(AppleBookmark.TryReadVolume(Build(0x269, 0x13EF))!.DiskImage);
    }

    [Fact]
    public void Malformed_blob_returns_null()
    {
        Assert.Null(AppleBookmark.TryReadVolume(new byte[] { 1, 2, 3 }));
        var b = Build(0x101, 0x13EF);
        Assert.Null(AppleBookmark.TryReadVolume(b.AsSpan(0, 60)));
    }
}

public class MacIoregUsbTests
{
    [Fact]
    public void Ioreg_device_yields_hex_ids_serial_and_descendant_whole_disk()
    {
        var media = new Dictionary<string, object?> { ["BSD Name"] = "disk4s3" };
        var disk = new Dictionary<string, object?> { ["BSD Name"] = "disk4", ["IORegistryEntryChildren"] = new List<object?> { media } };
        var dev = new Dictionary<string, object?>
        {
            ["idVendor"] = 1256L, ["idProduct"] = 16385L, ["bcdDevice"] = 256L,
            ["USB Serial Number"] = "S6XPNS0T722830R", ["USB Product Name"] = "PSSD T7", ["USB Vendor Name"] = "Samsung",
            ["IORegistryEntryChildren"] = new List<object?> { disk },
        };
        var u = ForenSight.Modules.MacOS.MacOsMetricsCollector.IoregUsbDevice(dev)!;
        Assert.Equal("0x04E8", u.VendorId);
        Assert.Equal("0x4001", u.ProductId);
        Assert.Equal("S6XPNS0T722830R", u.Serial);
        Assert.Equal("1.00", u.Revision); // bcdDevice as major.minor, same as the Windows rows
        Assert.Equal(new[] { "disk4" }, u.Disks);
    }
}

public class MacAttachTimeTests
{
    private static readonly DateTime Now = new(2026, 10, 6, 23, 0, 0, DateTimeKind.Utc);
    private const double Hz = 24_000_000, Uptime = 217_584.03;
    private const long Ticks = 5182002602677; // 215,916.78 s of uptime

    private static ForenSight.Modules.MacOS.MacOsMetricsCollector.MacClock Clock(DateTime? wake, bool known = true) =>
        new(Hz, Uptime, Now, wake, known);

    [Fact]
    public void No_sleep_since_attach_is_exact_and_matches_the_wall_time()
    {
        var t = Clock(Now.AddSeconds(-100_000)).AttachTimeFor(Ticks)!.Value;
        Assert.True(t.Exact);
        Assert.Equal(Now.AddSeconds(-(Uptime - 215_916.78)), t.Utc, TimeSpan.FromSeconds(0.1));
    }

    [Fact]
    public void Wake_after_attach_is_flagged_approximate()
    {
        var t = Clock(Now.AddSeconds(-85)).AttachTimeFor(Ticks)!.Value;
        Assert.False(t.Exact);
    }

    [Fact]
    public void Never_slept_is_exact_unknown_wake_is_not_and_impossible_ticks_are_rejected()
    {
        Assert.True(Clock(null).AttachTimeFor(Ticks)!.Value.Exact);
        Assert.False(Clock(null, known: false).AttachTimeFor(Ticks)!.Value.Exact);
        Assert.Null(Clock(null).AttachTimeFor((long)(Hz * (Uptime + 10))));
        Assert.Null(Clock(null).AttachTimeFor(0));
    }
}

public class MacSameDeviceLeadTests
{
    private static readonly DateTime D = new(2026, 8, 13, 16, 30, 31, DateTimeKind.Utc);
    private static readonly ForenSight.Modules.MacOS.MacOsMetricsCollector.LeadDevice T7 = new(
        "Samsung PSSD T7 (serial S6XPNS0T722830R)", 500_107_862_016L,
        new (string, long, DateTime?)[] { ("APFS", 214_655_406_080L, D), ("exFAT", 285_231_677_440L, null) });

    private static string? Lead(long size, DateTime? created) =>
        ForenSight.Modules.MacOS.MacOsMetricsCollector.PossiblySame(size, created, new[] { T7 });

    [Fact]
    public void Fires_for_the_t7_family()
    {
        Assert.Contains("whole-disk", Lead(500_088_569_856L, null)); // T7
        Assert.Contains("exFAT volume", Lead(285_108_482_048L, new DateTime(2026, 8, 13, 16, 36, 19, DateTimeKind.Utc))); // exFAT Partition
        Assert.NotNull(Lead(285_242_699_776L, null));
        var ssd = Lead(499_763_888_128L, D.AddSeconds(-13));
        Assert.Contains("Samsung PSSD T7 (serial S6XPNS0T722830R)", ssd);
        Assert.Contains("not proven", ssd);
    }

    [Fact]
    public void Does_not_fire_for_unrelated_volumes()
    {
        Assert.Null(Lead(2_000_346_411_008L, new DateTime(2025, 11, 6, 11, 20, 3, DateTimeKind.Utc))); // New Volume (bigger than the disk)
        Assert.Null(Lead(31_330_402_304L, new DateTime(2018, 4, 3, 8, 50, 26, DateTimeKind.Utc)));      // Untitled
        Assert.Null(Lead(7_832_203_264L, null));                                                          // ITS ME
    }

    [Fact]
    public void Same_day_creation_alone_links_a_smaller_volume()
    {
        Assert.Contains("created within 24 h", Lead(100_000_000_000L, D.AddHours(5)));
    }
}

public class AppleBookmarkItemsBudgetTests
{
    // bplist with `dicts` NSKeyedArchiver-style dicts that all share one `shared`-element NS.keys/NS.objects array.
    private static byte[] Hostile(int dicts, int shared)
    {
        var objs = new List<byte[]>();
        byte[] Str(string s) => new byte[] { (byte)(0x50 | s.Length) }.Concat(System.Text.Encoding.ASCII.GetBytes(s)).ToArray();
        byte[] Refs(params int[] r) => r.SelectMany(x => new[] { (byte)(x >> 8), (byte)x }).ToArray();
        byte[] Arr(int[] r) => new byte[] { 0xAF, 0x11, (byte)(r.Length >> 8), (byte)r.Length }.Concat(Refs(r)).ToArray();
        objs.Add(Str("NS.keys"));            // 0
        objs.Add(Str("NS.objects"));         // 1
        objs.Add(Str("x"));                  // 2
        objs.Add(Arr(Enumerable.Repeat(2, shared).ToArray())); // 3 shared array
        objs.Add(Str("$objects"));           // 4
        objs.Add(Arr(new[] { 2 }));          // 5
        objs.Add(new byte[] { 0xD1 }.Concat(Refs(4)).Concat(Refs(5)).ToArray()); // 6 root {$objects: [..]}
        for (var i = 0; i < dicts; i++)
            objs.Add(new byte[] { 0xD2 }.Concat(Refs(0, 1)).Concat(Refs(3, 3)).ToArray());
        var body = new List<byte>("bplist00"u8.ToArray());
        var offsets = new List<int>();
        foreach (var o in objs) { offsets.Add(body.Count); body.AddRange(o); }
        var tableAt = body.Count;
        foreach (var o in offsets) body.AddRange(BitConverter.GetBytes(o).Reverse());
        body.AddRange(new byte[6]);
        body.AddRange(new byte[] { 4, 2 });
        body.AddRange(BitConverter.GetBytes((long)objs.Count).Reverse());
        body.AddRange(BitConverter.GetBytes(6L).Reverse());
        body.AddRange(BitConverter.GetBytes((long)tableAt).Reverse());
        return body.ToArray();
    }

    [Fact]
    public void Shared_array_archive_is_cut_off_by_the_work_budget_and_returns_quickly()
    {
        var file = Hostile(dicts: 20_000, shared: 20_000); // ~4x10^8 entries if every dict were expanded
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var items = ForenSight.Modules.MacOS.AppleBookmark.ReadItems(file, out var over);
        Assert.True(over);
        Assert.Empty(items);
        // the budget cuts ~4x10^8 entries to a bounded amount of work; the wall bound only has to tell that from the unbounded case, even on a loaded runner
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"took {sw.Elapsed}");
    }

    [Fact]
    public void Small_archive_stays_within_budget()
    {
        ForenSight.Modules.MacOS.AppleBookmark.ReadItems(Hostile(dicts: 3, shared: 3), out var over);
        Assert.False(over);
    }
}
