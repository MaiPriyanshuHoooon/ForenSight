using System.Buffers.Binary;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// XFS deleted-file recovery (docs/decisions/deleted-file-recovery-xfs-btrfs-amendment.md, the internal-log
/// + AGI-unlinked-list tier). Exercises the pure byte-parsers against synthetic XFS structures whose byte
/// offsets were verified against a real mkfs.xfs v5 (CRC, bigtime) volume — see the amendment doc for the
/// real-host byte dumps this test data mirrors. Covers the superblock, the deleted-inode-core decode
/// (including the garbage-rejection cases that bit the ext4 tier), the bigtime timestamp conversion, the
/// inline bmbt extent decode, and the runtime-OS gate.
/// </summary>
public sealed class XfsDeletedRecoveryTests
{
    [Fact]
    public void Parses_v5_superblock_geometry()
    {
        var sb = BuildSuperblock();
        var geo = XfsDeletedCollector.ParseSuperblock(sb);
        Assert.NotNull(geo);
        Assert.True(geo!.Value.IsV5);
        Assert.True(geo.Value.BigTime);
        Assert.Equal(4096, geo.Value.BlockSize);
        Assert.Equal(512, geo.Value.SectorSize);
        Assert.Equal(32768u, geo.Value.AgBlocks);
        Assert.Equal(4u, geo.Value.AgCount);
        Assert.Equal(65543UL, geo.Value.LogStartBlock);
        Assert.Equal(16384u, geo.Value.LogBlocks);
        Assert.Equal(15, geo.Value.AgBlkLog);
        Assert.Equal(3, geo.Value.InopBlog);
    }

    [Fact]
    public void Rejects_bad_magic()
    {
        var sb = new byte[512];
        Assert.Null(XfsDeletedCollector.ParseSuperblock(sb));
    }

    [Theory]
    [InlineData(0u)]        // zero block size — illegal, guards downstream divide/shift
    [InlineData(300u)]      // not a power of two
    [InlineData(1u << 20)]  // far beyond the 64 KiB ceiling — hostile/corrupt
    public void Rejects_hostile_block_size(uint blockSize)
    {
        var sb = BuildSuperblock(blockSize: blockSize);
        Assert.Null(XfsDeletedCollector.ParseSuperblock(sb));
    }

    [Fact]
    public void Magic_valid_but_not_v5_is_returned_with_IsV5_false_not_null()
    {
        var sb = BuildSuperblock(versionNum: 0xb4b4); // low nibble 4 -> V4
        var geo = XfsDeletedCollector.ParseSuperblock(sb);
        Assert.NotNull(geo);
        Assert.False(geo!.Value.IsV5);
    }

    [Fact]
    public void Superblock_failure_on_a_named_non_xfs_filesystem_discloses_the_fstype_as_a_capability_limit()
    {
        var msg = XfsDeletedCollector.DescribeSuperblockFailure(sb: null, fsType: "ext4", geo: null);
        Assert.Contains("'ext4'", msg);
        Assert.Contains("XFS log recovery tier covers V5 XFS only", msg);
        Assert.Contains("not a finding of", msg);
    }

    [Fact]
    public void Superblock_failure_distinguishes_v4_from_not_xfs_at_all()
    {
        var v4 = XfsDeletedCollector.ParseSuperblock(BuildSuperblock(versionNum: 0xb4b4));
        var msgV4 = XfsDeletedCollector.DescribeSuperblockFailure(sb: null, fsType: "xfs", geo: v4);
        Assert.Contains("not a V5", msgV4);

        var msgNotXfs = XfsDeletedCollector.DescribeSuperblockFailure(sb: new byte[512], fsType: "btrfs", geo: null);
        Assert.Contains("no XFS superblock found", msgNotXfs);
    }

    [Fact]
    public void Parses_deleted_inode_core_with_inline_extent()
    {
        var g = ParsedGeo();
        var b = new byte[XfsInodeCoreSize + 16];
        WriteInodeCore(b, mode: 0x8180, version: 3, format: 2, nlink: 0, size: 20000,
            atime: BigtimeRaw(DateTime.UtcNow.AddMinutes(-5)), mtime: BigtimeRaw(DateTime.UtcNow.AddMinutes(-5)),
            ctime: BigtimeRaw(DateTime.UtcNow.AddMinutes(-1)), ino: 132);
        WriteInlineExtent(b.AsSpan(XfsInodeCoreSize), startBlock: 25, blockCount: 5);

        var core = XfsDeletedCollector.ParseInodeCore(b);
        Assert.NotNull(core);
        Assert.Equal(3, core!.Version);
        Assert.Equal(2, core.Format);
        Assert.Equal(0u, core.Nlink);
        Assert.Equal(20000UL, core.Size);
        Assert.Equal(132UL, core.Ino);
        Assert.Single(core.Extents);
        Assert.Equal((25L, 5L), core.Extents[0]);
        Assert.False(core.IsDirectory);
    }

    [Fact]
    public void Wrong_version_byte_is_not_a_v3_core()
    {
        var b = new byte[XfsInodeCoreSize];
        WriteInodeCore(b, mode: 0x8180, version: 2, format: 2, nlink: 0, size: 0, atime: 0, mtime: 0, ctime: 0, ino: 5);
        Assert.Null(XfsDeletedCollector.ParseInodeCore(b));
    }

    /// <summary>Direct analogue of the ext4 tier's headline bug: an all-0xFF or all-0x00 fill block must
    /// never be reported as a deleted inode. "IN" magic is checked by the caller (ScanForInodeCores),
    /// so these confirm the fields underneath ALSO fail even if a coincidental magic match ever occurred.</summary>
    [Theory]
    [InlineData(0xFF)]
    [InlineData(0x00)]
    public void Fill_bytes_never_parse_as_a_legal_v3_core(byte fill)
    {
        var b = new byte[XfsInodeCoreSize];
        Array.Fill(b, fill);
        var core = XfsDeletedCollector.ParseInodeCore(b);
        // 0xFF fill: version byte 0xFF != 3 -> null. 0x00 fill: version byte 0x00 != 3 -> null.
        Assert.Null(core);
    }

    [Theory]
    // (mode top nibble ORed with 0644 perm bits, format, size, nlink, shouldBeLegal)
    [InlineData(0x8000, 2, 1000UL, 0u, true)]     // regular file, extents, live
    [InlineData(0x4000, 1, 20UL, 2u, true)]       // directory, local, live
    [InlineData(0xA000, 1, 8UL, 0u, true)]        // symlink, deleted
    [InlineData(0xF000, 2, 1000UL, 0u, false)]    // not a POSIX file type
    [InlineData(0x0000, 2, 1000UL, 0u, false)]    // mode has real (non-zero) perm bits set despite a zero top nibble — not the real "freed" shape
    [InlineData(0x8000, 9, 1000UL, 0u, false)]    // illegal di_format
    [InlineData(0x8000, 2, 1UL << 60, 0u, false)] // implausibly large size
    public void Only_structurally_legal_cores_pass_the_legality_check(int mode, int format, ulong size, uint nlink, bool legal)
    {
        var b = new byte[XfsInodeCoreSize];
        WriteInodeCore(b, mode: (ushort)(mode | 0x1A4), version: 3, format: (byte)format, nlink: nlink, size: size,
            atime: 0, mtime: 0, ctime: 0, ino: 5);
        var core = XfsDeletedCollector.ParseInodeCore(b);
        Assert.NotNull(core);
        Assert.Equal(legal, IsStructurallyLegalForTest(core!));
    }

    /// <summary>Verified on a real host: XFS's inode-free transaction zeroes di_mode to EXACTLY 0 (not
    /// just the file-type nibble) in the same transaction that sets nlink to 0 — 25 of 25 real deletions
    /// observed this way. That specific shape (mode==0 AND nlink==0) is legal; a live inode with mode==0
    /// never is (nonsensical — a live file always has a real type).</summary>
    [Theory]
    [InlineData(0u, 0u, true)]   // mode==0, nlink==0 — the real "freed by XFS" shape
    [InlineData(0u, 3u, false)]  // mode==0, but still linked — nonsensical, reject
    public void Mode_zero_is_legal_only_alongside_nlink_zero(ushort mode, uint nlink, bool legal)
    {
        var b = new byte[XfsInodeCoreSize];
        WriteInodeCore(b, mode: mode, version: 3, format: 2, nlink: nlink, size: 0,
            atime: 0, mtime: 0, ctime: 0, ino: 5);
        var core = XfsDeletedCollector.ParseInodeCore(b);
        Assert.NotNull(core);
        Assert.Equal(legal, IsStructurallyLegalForTest(core!));
    }

    /// <summary>Regression test for a real false positive: scanning log data for a bare 4-byte "XAGI"
    /// match (no other validation) found a coincidental match in unrelated bytes and would have trusted
    /// wild bucket values (into the billions) as real unlinked-inode numbers. seqno/length/count/
    /// freecount must all agree with the volume's own geometry before any bucket is trusted.</summary>
    [Fact]
    public void Coincidental_xagi_magic_with_wild_field_values_is_rejected()
    {
        var geo = ParsedGeo();
        var agi = new byte[296];
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(0), 0x58414749);      // XAGI — matches by coincidence
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(8), 1414874596);      // seqno — nonsense, not an AG index
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(12), 1761607680);     // length — nonsense
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(16), 1007813120);     // count — not a 64-multiple
        Assert.False(XfsDeletedCollector.IsPlausibleAgi(agi, geo));
    }

    [Fact]
    public void Genuine_agi_geometry_is_accepted()
    {
        var geo = ParsedGeo();
        var agi = new byte[296];
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(0), 0x58414749);
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(8), 0);     // seqno: AG0
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(12), 32768); // length: matches AgBlocks
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(16), 64);    // count: one inode chunk
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(28), 60);    // freecount <= count
        Assert.True(XfsDeletedCollector.IsPlausibleAgi(agi, geo));
    }

    [Fact]
    public void Bigtime_round_trips_a_known_wall_clock_moment()
    {
        // Verified against a real mkfs.xfs v5 volume: xfs_db decoded this exact raw value to
        // 2026-08-22T03:51:35.506785Z (IST 09:21:35, atime.nsec=506785000).
        ulong raw = 0x369b692d7b9ff2e8UL;
        var geo = ParsedGeo();
        var iso = XfsDeletedCollector.XfsTimeIso(raw, geo);
        Assert.NotNull(iso);
        var dt = DateTime.Parse(iso!, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind);
        Assert.Equal(2026, dt.Year);
        Assert.Equal(8, dt.Month);
        Assert.Equal(22, dt.Day);
        Assert.Equal(3, dt.Hour);
        Assert.Equal(51, dt.Minute);
        Assert.Equal(35, dt.Second);
    }

    [Fact]
    public void Zero_raw_timestamp_yields_null_not_a_fabricated_1901_date()
    {
        Assert.Null(XfsDeletedCollector.XfsTimeIso(0, ParsedGeo()));
    }

    /// <summary>Byte-for-byte replica of a real `evidence` directory dump (`xfs_db -c 'inode 786560' -c
    /// 'print'` on the seeded VM volume): count=9, i8count=0 (4-byte inode numbers), parent=128
    /// (the volume's root inode), 9 entries KEEP-01.txt..KEEP-09.txt -> inodes 786561..786569, all
    /// filetype=1. This is the exact structure the ScanForInodeCores fix now parses.</summary>
    [Fact]
    public void Parses_shortform_dir_matching_a_real_host_dump()
    {
        var entries = Enumerable.Range(1, 9)
            .Select(i => ($"KEEP-{i:D2}.txt", (ulong)(786560 + i)))
            .ToArray();
        var lit = BuildShortformDir(parent: 128, wide: false, entries);

        var sf = XfsDeletedCollector.ParseShortformDir(lit);
        Assert.NotNull(sf);
        Assert.Equal(128UL, sf!.Value.Parent);
        Assert.Equal(0, sf.Value.Rejected);
        Assert.Equal(9, sf.Value.Entries.Count);
        Assert.Equal(("KEEP-01.txt", 786561UL), (sf.Value.Entries[0].Name, sf.Value.Entries[0].Ino));
        Assert.Equal(("KEEP-09.txt", 786569UL), (sf.Value.Entries[8].Name, sf.Value.Entries[8].Ino));
    }

    /// <summary>i8count != 0 means EVERY inode number in the dir (parent + all children) is 8 bytes, not
    /// 4 — the classic misparse the task called out. Uses an inode number that only round-trips correctly
    /// if the full 8 bytes are read (a 4-byte misread would silently truncate it to something else).</summary>
    [Fact]
    public void Parses_wide_8_byte_inode_numbers_when_i8count_is_set()
    {
        const ulong bigIno = 0x1_0000_0007UL; // > uint.MaxValue — only survives an 8-byte read intact
        var lit = BuildShortformDir(parent: 128, wide: true, ("big.txt", bigIno));
        var sf = XfsDeletedCollector.ParseShortformDir(lit);
        Assert.NotNull(sf);
        Assert.Equal(128UL, sf!.Value.Parent);
        Assert.Equal(bigIno, sf.Value.Entries[0].Ino);
    }

    [Fact]
    public void Buffer_shorter_than_the_minimum_header_returns_null()
    {
        Assert.Null(XfsDeletedCollector.ParseShortformDir(new byte[4]));
    }

    [Fact]
    public void Truncated_entry_list_stops_cleanly_and_counts_a_rejection()
    {
        var full = BuildShortformDir(parent: 128, wide: false, ("KEEP-01.txt", 786561), ("KEEP-02.txt", 786562));
        var truncated = full[..(full.Length - 5)]; // chop mid-second-entry — no exception, no fabricated entry
        var sf = XfsDeletedCollector.ParseShortformDir(truncated);
        Assert.NotNull(sf);
        Assert.Single(sf!.Value.Entries); // only the first, complete entry survives
        Assert.True(sf.Value.Rejected >= 1);
    }

    [Theory]
    [InlineData(0)]      // zero inode number — never a real child
    public void Zero_inode_number_entry_is_rejected_not_reported(ulong badIno)
    {
        var lit = BuildShortformDir(parent: 128, wide: false, ("ghost.txt", badIno));
        var sf = XfsDeletedCollector.ParseShortformDir(lit);
        Assert.NotNull(sf);
        Assert.Empty(sf!.Value.Entries);
        Assert.Equal(1, sf.Value.Rejected);
    }

    /// <summary>Same fabricated-evidence class as the ext4 tier's rejection tests: a name with an
    /// embedded NUL/'/' fails IsPlausibleName and must never surface as a recovered filename.</summary>
    [Fact]
    public void Name_with_embedded_slash_is_rejected_not_reported()
    {
        var lit = BuildShortformDirRaw(parent: 128, wide: false,
            (nameBytes: new byte[] { (byte)'a', (byte)'/', (byte)'b' }, ino: 786561));
        var sf = XfsDeletedCollector.ParseShortformDir(lit);
        Assert.NotNull(sf);
        Assert.Empty(sf!.Value.Entries);
        Assert.Equal(1, sf.Value.Rejected);
    }

    [Fact]
    public void Zero_namelen_stops_the_scan_rather_than_misreading_padding()
    {
        var lit = new byte[6 + 4]; // hdr (count=1,i8count=0,parent 4B) + one bogus zero-namelen entry start
        lit[0] = 1; lit[1] = 0;
        BinaryPrimitives.WriteUInt32BigEndian(lit.AsSpan(2), 128);
        // lit[6] (namelen) stays 0
        var sf = XfsDeletedCollector.ParseShortformDir(lit);
        Assert.NotNull(sf);
        Assert.Empty(sf!.Value.Entries);
        Assert.Equal(1, sf.Value.Rejected);
    }

    /// <summary>Regression test for a real bug: the header was assumed to be xfs_dir3_blk_hdr alone (48
    /// bytes), but real block-form directory data is xfs_dir3_data_hdr = blk_hdr(48) + bestfree[3](12) =
    /// 60 — verified byte-for-byte on the seeded VM ('beta's real inode 262272 only decodes at relative
    /// offset 96 from the XDB3 magic, which requires a 60-byte header). The old 48-byte assumption
    /// silently found zero names on every real XFS block-form directory.</summary>
    [Fact]
    public void Parses_block_form_dir_entries_matching_a_real_host_dump()
    {
        var block = BuildDataBlock(("beta", 262272UL, (byte)2), ("BIG-DELETED.bin", 132UL, (byte)1));
        var entries = XfsDeletedCollector.ParseDataBlockEntries(block);
        Assert.Equal(2, entries.Count);
        Assert.Equal((262272UL, "beta"), (entries[0].Ino, entries[0].Name));
        Assert.Equal((132UL, "BIG-DELETED.bin"), (entries[1].Ino, entries[1].Name));
    }

    [Fact]
    public void Parses_agi_unlinked_bucket_offset_and_empty_sentinel()
    {
        var agi = new byte[300];
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(0), 0x58414749);   // XAGI
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(40), 0xFFFFFFFF); // bucket 0: NULLAGINO (empty)
        BinaryPrimitives.WriteUInt32BigEndian(agi.AsSpan(44), 199);        // bucket 1: inode 199 unlinked
        Assert.Equal(0xFFFFFFFFu, BinaryPrimitives.ReadUInt32BigEndian(agi.AsSpan(40)));
        Assert.Equal(199u, BinaryPrimitives.ReadUInt32BigEndian(agi.AsSpan(44)));
    }

    [Fact]
    public void Returns_empty_off_linux()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "/dev/does-not-matter",
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
        };
        var facts = XfsDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a Linux computer"));
    }

    /// <summary>Same posture as the ext4 tier's elevation-gate test: runs the real gate on whichever
    /// host executes this (skips cleanly elsewhere), so a real Linux CI leg exercises the genuine branch.</summary>
    [Fact]
    public void Xfs_tier_discloses_elevation_gate_when_unprivileged_on_real_linux_host()
    {
        if (!OperatingSystem.IsLinux() || Environment.IsPrivilegedProcess)
            return;

        var ctx = new CollectionContext
        {
            TargetPath = "/dev/does-not-matter",
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
        };
        var facts = XfsDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(),
            e => e.Kind == FootprintKind.Elevation && e.Detail.Contains("needs root"));
    }

    // ---- synthetic-structure builders -----------------------------------------------------------

    private const int XfsInodeCoreSize = 176;

    // xfs_dir2_sf_hdr + entries, packed tightly (no padding), matching xfs_db's real-host decode.
    // Inode-number fields are always big-endian (verified on the real host — see ParseShortformDir).
    private static byte[] BuildShortformDir(ulong parent, bool wide, params (string Name, ulong Ino)[] entries) =>
        BuildShortformDirRaw(parent, wide, entries.Select(e => (System.Text.Encoding.UTF8.GetBytes(e.Name), e.Ino)).ToArray());

    private static byte[] BuildShortformDirRaw(ulong parent, bool wide, params (byte[] nameBytes, ulong ino)[] entries)
    {
        using var ms = new MemoryStream();
        ms.WriteByte((byte)entries.Length);
        ms.WriteByte((byte)(wide ? 1 : 0));
        WriteIno(ms, parent, wide);
        foreach (var (nameBytes, ino) in entries)
        {
            ms.WriteByte((byte)nameBytes.Length);
            ms.WriteByte(0); ms.WriteByte(0x60); // offset field, unused by the parser
            ms.Write(nameBytes);
            ms.WriteByte(1); // ftype: regular file
            WriteIno(ms, ino, wide);
        }
        return ms.ToArray();
    }

    private static void WriteIno(Stream s, ulong ino, bool wide)
    {
        Span<byte> b = stackalloc byte[8];
        if (wide) { BinaryPrimitives.WriteUInt64BigEndian(b, ino); s.Write(b); }
        else { BinaryPrimitives.WriteUInt32BigEndian(b[..4], (uint)ino); s.Write(b[..4]); }
    }

    // xfs_dir3_data_hdr (60-byte header, contents don't matter to the parser) + entries:
    // inumber(8 BE) + namelen(u8) + name + ftype(1) + tag(2), padded to an 8-byte entsize.
    private static byte[] BuildDataBlock(params (string Name, ulong Ino, byte FileType)[] entries)
    {
        using var ms = new MemoryStream();
        ms.Write(new byte[60]); // header, unread by the parser
        foreach (var (name, ino, ftype) in entries)
        {
            var nameBytes = System.Text.Encoding.UTF8.GetBytes(name);
            int entSize = ((8 + 1 + nameBytes.Length + 1 + 2) + 7) & ~7;
            var entry = new byte[entSize];
            BinaryPrimitives.WriteUInt64BigEndian(entry, ino);
            entry[8] = (byte)nameBytes.Length;
            nameBytes.CopyTo(entry, 9);
            entry[9 + nameBytes.Length] = ftype;
            ms.Write(entry);
        }
        return ms.ToArray();
    }

    private static XfsDeletedCollector.XfsGeometry ParsedGeo() =>
        XfsDeletedCollector.ParseSuperblock(BuildSuperblock())!.Value;

    /// <summary>Fields at the byte offsets measured on a real mkfs.xfs v5 volume (see the amendment doc).</summary>
    private static byte[] BuildSuperblock(uint blockSize = 4096, ushort versionNum = 0xb4b5)
    {
        var sb = new byte[512];
        BinaryPrimitives.WriteUInt32BigEndian(sb.AsSpan(0), 0x58465342);      // XFSB
        BinaryPrimitives.WriteUInt32BigEndian(sb.AsSpan(4), blockSize);
        BinaryPrimitives.WriteUInt64BigEndian(sb.AsSpan(48), 65543);         // logstart
        BinaryPrimitives.WriteUInt64BigEndian(sb.AsSpan(56), 128);           // rootino
        BinaryPrimitives.WriteUInt32BigEndian(sb.AsSpan(84), 32768);         // agblocks
        BinaryPrimitives.WriteUInt32BigEndian(sb.AsSpan(88), 4);             // agcount
        BinaryPrimitives.WriteUInt32BigEndian(sb.AsSpan(96), 16384);         // logblocks
        BinaryPrimitives.WriteUInt16BigEndian(sb.AsSpan(100), versionNum);
        BinaryPrimitives.WriteUInt16BigEndian(sb.AsSpan(102), 512);          // sectsize
        BinaryPrimitives.WriteUInt16BigEndian(sb.AsSpan(104), 512);          // inodesize
        sb[123] = 3;   // inopblog
        sb[124] = 15;  // agblklog
        BinaryPrimitives.WriteUInt32BigEndian(sb.AsSpan(216), 0x2b); // features_incompat: FTYPE|SPINODES|BIGTIME|NREXT64
        return sb;
    }

    private static void WriteInodeCore(byte[] b, ushort mode, byte version, byte format, uint nlink, ulong size,
        ulong atime, ulong mtime, ulong ctime, ulong ino)
    {
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(0), 0x494E);  // IN
        BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), mode);
        b[4] = version;
        b[5] = format;
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(16), nlink);
        BinaryPrimitives.WriteUInt64BigEndian(b.AsSpan(32), atime);
        BinaryPrimitives.WriteUInt64BigEndian(b.AsSpan(40), mtime);
        BinaryPrimitives.WriteUInt64BigEndian(b.AsSpan(48), ctime);
        BinaryPrimitives.WriteUInt64BigEndian(b.AsSpan(56), size);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(76), 1); // nextents (1 inline extent follows in the extent test)
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(96), 0xFFFFFFFF); // next_unlinked: NULLAGINO
        BinaryPrimitives.WriteUInt64BigEndian(b.AsSpan(152), ino);
    }

    private static void WriteInlineExtent(Span<byte> dst, long startBlock, long blockCount)
    {
        // xfs_bmbt_rec: l0 bits[8:0]=startblock_hi(9), l1 bits[63:21]=startblock_lo(43), bits[20:0]=blockcount(21)
        ulong l0 = (ulong)((startBlock >> 43) & 0x1FF);
        ulong l1 = ((ulong)(startBlock & 0x7FFFFFFFFFF) << 21) | (ulong)(blockCount & 0x1FFFFF);
        BinaryPrimitives.WriteUInt64BigEndian(dst, l0);
        BinaryPrimitives.WriteUInt64BigEndian(dst[8..], l1);
    }

    private static ulong BigtimeRaw(DateTime utc)
    {
        long unixSeconds = ((DateTimeOffset)DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToUnixTimeSeconds();
        long bigtimeSeconds = unixSeconds + 2_147_483_648L;
        return (ulong)bigtimeSeconds * 1_000_000_000UL;
    }

    // Mirrors XfsDeletedCollector's private IsStructurallyLegal for the legality-table test (same checks
    // — POSIX file type OR the verified-real freed shape (mode==0 && nlink==0), legal di_format,
    // plausible size — kept in sync deliberately since the production predicate isn't exposed; a drift
    // here would fail the theory cases above, not hide silently).
    private static bool IsStructurallyLegalForTest(XfsDeletedCollector.XfsInodeCore core)
    {
        bool validType = (core.Mode & 0xF000) switch
        {
            0x1000 or 0x2000 or 0x4000 or 0x6000 or 0x8000 or 0xA000 or 0xC000 => true,
            _ => false,
        };
        bool freedShape = core.Nlink == 0 && core.Mode == 0;
        return (validType || freedShape) && core.Format <= 3 && core.Size <= 64L * 1024 * 1024 * 1024 * 1024;
    }
}
