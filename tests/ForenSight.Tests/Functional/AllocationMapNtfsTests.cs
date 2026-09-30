using System.Buffers.Binary;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// NTFS $Bitmap (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4, NTFS section). Every fixture is a synthetic
/// byte array built directly against the on-disk offsets — no real NTFS volume available on this (macOS)
/// dev host, so a fragmented-MFT real-host image and a `ntfsinfo`-checked count remain for the Windows
/// VM real-host gate (see the handoff report). The FILE-record/fixup/data-run builders below deliberately
/// mirror MftBulkReadTests' own synthetic-record approach (same proven shape), not a second one.
/// </summary>
public sealed class AllocationMapNtfsTests
{
    [Fact]
    public void Ntfs_reads_free_clusters_from_record_6()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, bitmapLcn = 10, totalClusters = 64;

        var mftRuns = EncodeDataRuns((4, mftLcn));               // $MFT: one contiguous run, 4 clusters @ LCN 1
        var record0 = BuildFileRecord(recordSize, BuildDataAttr(mftRuns));
        var bitmapRuns = EncodeDataRuns((1, bitmapLcn));          // $Bitmap: one run, 1 cluster @ LCN 10
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(bitmapRuns, realSize: 8), BuildFileNameAttr("$Bitmap"));

        var bitmap = new byte[bytesPerCluster];
        bitmap[0] = 0xFF;  // clusters 0..7 allocated
        bitmap[1] = 0x03;  // clusters 8..9 allocated, 10..15 free (rest of the volume's 64 clusters stay 0 = free)

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6), // logical MFT byte 6144 -> logical cluster 1 -> physical LCN 2
            (bitmapLcn * bytesPerCluster, bitmap));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("NTFS", map.Reason);
        Assert.Equal(bytesPerCluster, map.ClusterBytes);
        Assert.Equal(new (long, long)[] { (10L * bytesPerCluster, 54L * bytesPerCluster) }, map.Extents);
    }

    /// <summary>$Bitmap's OWN data-run list spans two physical fragments — the free run this test plants
    /// straddles the boundary between them, so a reader that stops consuming at the first run's bytes
    /// (or mis-numbers units past it) reports the wrong free extent instead of one contiguous 10-unit run.</summary>
    [Fact]
    public void Ntfs_bitmap_run_list_is_followed_across_fragments()
    {
        const int bytesPerCluster = 512; // small cluster so the bitmap needs more than one cluster of bytes
        const int recordSize = 1024;
        const long mftLcn = 1, totalClusters = 5000;

        var mftRuns = EncodeDataRuns((20, mftLcn)); // contiguous, comfortably covers records 0..6
        var record0 = BuildFileRecord(recordSize, BuildDataAttr(mftRuns));
        // Two 1-cluster (512 B = 4096-bit) fragments: LCN 50 covers global units 0..4095, LCN 60 covers 4096..4999.
        var bitmapRuns = EncodeDataRuns((1, 50), (1, 10));
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(bitmapRuns, realSize: 625), BuildFileNameAttr("$Bitmap"));

        var run0 = new byte[bytesPerCluster];
        Array.Fill(run0, (byte)0xFF);
        run0[511] = 0x03; // bits 0,1 allocated (units 4088,4089); bits 2..7 FREE (units 4090..4095)
        var run1 = new byte[bytesPerCluster];
        Array.Fill(run1, (byte)0xFF);
        run1[0] = 0xF0; // bits 0..3 FREE (units 4096..4099); bits 4..7 allocated

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 1, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (13 * bytesPerCluster, record6), // logical byte 6144 -> logical cluster 12 -> physical LCN 1+12=13
            (50L * bytesPerCluster, run0),
            (60L * bytesPerCluster, run1));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Equal(new (long, long)[] { (4090L * bytesPerCluster, 10L * bytesPerCluster) }, map.Extents);
    }

    /// <summary>$MFT itself (record 0's own $DATA) is fragmented into two runs; record 6 lives in the
    /// SECOND, physically distant run. A reader that assumes $MFT is contiguous from the boot sector's
    /// $MFT LCN reads the wrong bytes here and fails to parse a "FILE" record at all.</summary>
    [Fact]
    public void Ntfs_record_6_located_through_a_fragmented_mft_run_list()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, mftFragmentLcn = 50, bitmapLcn = 60, totalClusters = 64;

        // Logical cluster 0 (records 0-3) @ LCN 1; logical cluster 1 (records 4-7, incl. record 6) far away @ LCN 50.
        var mftRuns = EncodeDataRuns((1, mftLcn), (1, mftFragmentLcn - mftLcn));
        var record0 = BuildFileRecord(recordSize, BuildDataAttr(mftRuns));
        var bitmapRuns = EncodeDataRuns((1, bitmapLcn));
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(bitmapRuns, realSize: 8), BuildFileNameAttr("$Bitmap"));

        var bitmap = new byte[bytesPerCluster];
        bitmap[0] = 0xFF;
        bitmap[1] = 0x03;

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (mftFragmentLcn * bytesPerCluster + 2048, record6), // logical byte 6144 within logical cluster 1 (offset 2048)
            (bitmapLcn * bytesPerCluster, bitmap));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Equal(new (long, long)[] { (10L * bytesPerCluster, 54L * bytesPerCluster) }, map.Extents);
    }

    [Fact]
    public void Ntfs_sparse_bitmap_run_fails_open()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, totalClusters = 64;

        var record0 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((4, mftLcn))));
        // offsetDelta 0 -> sparse. Identifies as $Bitmap so the sparse-run check (not the identity check) is
        // what actually refuses here.
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((1, 0)), realSize: 8), BuildFileNameAttr("$Bitmap"));

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.False(map.Recognised);
        Assert.Contains("sparse", map.Reason);
    }

    [Fact]
    public void Ntfs_attribute_list_on_bitmap_fails_open()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, bitmapLcn = 10, totalClusters = 64;

        var record0 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((4, mftLcn))));
        // A record carrying an $ATTRIBUTE_LIST may continue its real $DATA elsewhere — this reader
        // refuses rather than trust a $Bitmap it cannot see the whole of.
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((1, bitmapLcn))), BuildAttributeListAttr());

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6),
            (bitmapLcn * bytesPerCluster, new byte[bytesPerCluster]));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.False(map.Recognised);
        Assert.Contains("ATTRIBUTE_LIST", map.Reason);
    }

    [Fact]
    public void Ntfs_short_run_list_fails_open()
    {
        const int bytesPerCluster = 512;
        const int recordSize = 1024;
        const long mftLcn = 1, totalClusters = 5000;

        var record0 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((20, mftLcn))));
        // Only ONE cluster of $Bitmap (4,096 bits) for a 5,000-cluster volume — runs out before the end.
        // realSize is generous (larger than the run actually delivers) so the SHORT-RUN check, not the
        // identity check, is what refuses here.
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((1, 50)), realSize: 625), BuildFileNameAttr("$Bitmap"));

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 1, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (13 * bytesPerCluster, record6),
            (50L * bytesPerCluster, Enumerable.Repeat((byte)0xFF, bytesPerCluster).ToArray()));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.False(map.Recognised);
        Assert.Contains("needed for", map.Reason);
    }

    /// <summary>A seized NTFS volume's $Bitmap data-run list is hostile input — run lengths and LCN offset
    /// deltas are raw signed/unsigned fields multiplied by the cluster size, which is unchecked arithmetic
    /// that can wrap. None of these may throw; mirrors
    /// <c>ApfsAllocationMapTests.Hostile_counts_and_addresses_never_throw_or_overflow</c> for NTFS.</summary>
    [Fact]
    public void Ntfs_hostile_run_lengths_and_offsets_never_throw_or_overflow()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, totalClusters = 64;

        var record0 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((4, mftLcn))));

        var hostileRuns = new byte[][]
        {
            EncodeDataRuns((0x00FF_FFFF_FFFF_FFFF, 10)),               // near-max run length
            EncodeDataRuns((1, long.MaxValue / 2)),                    // huge positive offset delta
            EncodeDataRuns((1, -(0x0000_7FFF_FFFF_FFFF))),             // huge negative offset delta
            EncodeDataRuns((long.MaxValue, 5)),                        // length itself at long.MaxValue
            EncodeDataRuns((1, 5), (0x00FF_FFFF_FFFF_FFFF, long.MaxValue / 4)), // hostile SECOND run after a normal first one
        };

        foreach (var runs in hostileRuns)
        {
            var record6 = BuildFileRecord(recordSize, BuildDataAttr(runs));
            var volume = BuildVolume(totalClusters * bytesPerCluster,
                (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
                (mftLcn * bytesPerCluster, record0),
                (2 * bytesPerCluster + 2048, record6));

            AllocationMap.FreeSpace? map = null;
            var ex = Record.Exception(() => map = AllocationMap.Read(new MemoryStream(volume), volume.Length));

            Assert.Null(ex);
            Assert.NotNull(map);
            // None of these record6 fixtures identify as $Bitmap (no $FILE_NAME attribute at all), so the
            // identity check refuses every one of them regardless of how the hostile run list itself behaves.
            Assert.False(map!.Recognised);
        }
    }

    /// <summary>BLOCKING B2: nothing before this check verified record 6 actually IS $Bitmap — only that it
    /// FILE/fixup-parses with a plausible non-resident $DATA shape. A mis-mapped $MFT run list (or a crafted
    /// volume) landing record index 6 on an unrelated file would otherwise produce a plausible but WRONG map
    /// still marked Recognised.</summary>
    [Fact]
    public void Ntfs_record_6_that_is_not_dollar_bitmap_fails_open()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, bitmapLcn = 10, totalClusters = 64;

        var record0 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((4, mftLcn))));
        // Structurally identical to a valid $Bitmap record (non-resident $DATA, big enough) except its
        // $FILE_NAME says it is some OTHER file.
        var record6 = BuildFileRecord(recordSize,
            BuildDataAttr(EncodeDataRuns((1, bitmapLcn)), realSize: 8), BuildFileNameAttr("$Volume"));

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6),
            (bitmapLcn * bytesPerCluster, new byte[bytesPerCluster]));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.False(map.Recognised);
        Assert.Contains("$Bitmap", map.Reason);
    }

    /// <summary>BLOCKING B2, second half: even a record that correctly identifies as $Bitmap can still be
    /// wrong — cross-check the derived map itself against fixed, always-allocated volume metadata. Every
    /// bit in this bitmap is zero, so cluster 0 (the boot sector) reads as free, which is impossible on any
    /// real NTFS volume.</summary>
    [Fact]
    public void Ntfs_bitmap_claiming_cluster_zero_is_free_fails_open()
    {
        const int bytesPerCluster = 4096;
        const int recordSize = 1024;
        const long mftLcn = 1, bitmapLcn = 10, totalClusters = 64;

        var record0 = BuildFileRecord(recordSize, BuildDataAttr(EncodeDataRuns((4, mftLcn))));
        var record6 = BuildFileRecord(recordSize,
            BuildDataAttr(EncodeDataRuns((1, bitmapLcn)), realSize: 8), BuildFileNameAttr("$Bitmap"));

        var bitmap = new byte[bytesPerCluster]; // all zero: every cluster, including 0 and $MFT's own LCN, reads free

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6),
            (bitmapLcn * bytesPerCluster, bitmap));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.False(map.Recognised);
        Assert.Contains("cluster 0", map.Reason);
    }

    /// <summary>The boot sector's OWN declared volume size is image-controlled too (docs/PLAN-ALLOCATION-MAP-
    /// NTFS-EXT4.md §4.7) — a declared size bigger than the actual surface is a truncated image, refused the
    /// same way ext4's blocksCount (E1) and APFS's container block count (A13) are, never silently clipped.</summary>
    [Fact]
    public void Ntfs_boot_sector_declaring_more_bytes_than_the_surface_fails_open()
    {
        const int bytesPerCluster = 4096;
        const long mftLcn = 1, totalClusters = 64;

        // Declares ~512 MB (1,000,000 sectors x 512 B); the actual surface is only 256 KiB.
        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(512, 8, mftLcn, 0xF6, totalSectors: 1_000_000)));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.False(map.Recognised);
        Assert.Contains("truncated image", map.Reason);
    }

    /// <summary>The inverse direction: a volume declared SMALLER than the surface (a logical volume sitting
    /// inside a bigger container/image) means $Bitmap covers only the declared clusters. N2: the trailing
    /// bytes past that boundary are volume slack — unaccounted for anywhere else, so CarvingModule would
    /// silently never scan them while the map still reports Recognised — and are reported as an additional
    /// free extent, EXCEPT for the one sector immediately at the declared end, which is where NTFS keeps its
    /// backup boot sector (fixed metadata, never actually free).</summary>
    [Fact]
    public void Ntfs_boot_sector_declaring_fewer_clusters_than_the_surface_reports_the_tail_as_volume_slack()
    {
        const int bytesPerCluster = 4096;
        const int bytesPerSector = 512;
        const int recordSize = 1024;
        const long mftLcn = 1, bitmapLcn = 10, totalClusters = 64, declaredClusters = 40;
        const long declaredSectors = declaredClusters * bytesPerCluster / bytesPerSector; // 320

        var mftRuns = EncodeDataRuns((4, mftLcn));
        var record0 = BuildFileRecord(recordSize, BuildDataAttr(mftRuns));
        var bitmapRuns = EncodeDataRuns((1, bitmapLcn));
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(bitmapRuns, realSize: 5), BuildFileNameAttr("$Bitmap"));

        var bitmap = new byte[bytesPerCluster];
        bitmap[0] = 0xFF;  // clusters 0..7 allocated
        bitmap[1] = 0x03;  // clusters 8..9 allocated; 10.. onward all read as free if not bounded by the declared size

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(bytesPerSector, 8, mftLcn, 0xF6, totalSectors: declaredSectors)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6),
            (bitmapLcn * bytesPerCluster, bitmap));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("(40 clusters", map.Reason); // sized from the DECLARED 40 clusters, not the surface's 64
        Assert.Contains("volume slack", map.Reason);
        Assert.Contains("backup boot sector", map.Reason);
        // Free is 10..39 (30 clusters, up to fsEnd = 40*4096 = 163,840) PLUS the volume slack from fsEnd to the
        // surface's end (262,144), minus the one 512-byte sector at fsEnd itself (the backup boot sector):
        // slack = [164,352, 262,144) = 97,792 bytes.
        Assert.Equal(new (long, long)[] { (10L * bytesPerCluster, 30L * bytesPerCluster), (164_352L, 97_792L) }, map.Extents);
    }

    /// <summary>BLOCKING security re-audit finding: the previous fix located the backup boot sector at
    /// fsEnd (the cluster-rounded end of $Bitmap's own coverage), but the backup is actually at
    /// <c>declaredBytes</c> (TotalSectors*BytesPerSector) exactly — the two coincide only when
    /// declaredBytes happens to be cluster-aligned. A REAL volume's TotalSectors is usually NOT
    /// cluster-aligned: the last physical sector is reserved for the backup, so TotalSectors is one
    /// sector short of a cluster boundary. Here TotalSectors = 8*40-1 = 319 (one sector short of the
    /// 40-cluster boundary the previous test used) — declaredBytes=163,328, fsEnd=floor(163,328/4096)*
    /// 4096=159,744, backup=163,328. The gap [fsEnd, backup) = 3,584 bytes must ALSO be free (it sits
    /// BEFORE the backup, not after it), and the backup sector itself [163,328, 163,840) must still be
    /// excluded.</summary>
    [Fact]
    public void Ntfs_backup_boot_sector_excluded_when_total_sectors_is_not_cluster_aligned()
    {
        const int bytesPerCluster = 4096;
        const int bytesPerSector = 512;
        const int recordSize = 1024;
        const long mftLcn = 1, bitmapLcn = 10, totalClusters = 64;
        const long totalSectors = 8 * 40 - 1; // 319: one sector short of a 40-cluster boundary

        var mftRuns = EncodeDataRuns((4, mftLcn));
        var record0 = BuildFileRecord(recordSize, BuildDataAttr(mftRuns));
        var bitmapRuns = EncodeDataRuns((1, bitmapLcn));
        var record6 = BuildFileRecord(recordSize, BuildDataAttr(bitmapRuns, realSize: 5), BuildFileNameAttr("$Bitmap"));

        var bitmap = new byte[bytesPerCluster];
        bitmap[0] = 0xFF;  // clusters 0..7 allocated
        bitmap[1] = 0x03;  // clusters 8..9 allocated; 10..38 (clusterCount=39) free

        var volume = BuildVolume(totalClusters * bytesPerCluster,
            (0, BuildNtfsBoot(bytesPerSector, 8, mftLcn, 0xF6, totalSectors: totalSectors)),
            (mftLcn * bytesPerCluster, record0),
            (2 * bytesPerCluster + 2048, record6),
            (bitmapLcn * bytesPerCluster, bitmap));

        var map = AllocationMap.Read(new MemoryStream(volume), volume.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("(39 clusters", map.Reason); // floor(163,328 / 4,096) = 39, not 40
        Assert.Contains("volume slack", map.Reason);
        Assert.Contains("backup boot sector", map.Reason);
        // Bitmap free run 10..38 (29 clusters, offset 40,960, ending at fsEnd=159,744) merges with the
        // BEFORE-backup gap [159,744, 163,328) into one extent, then the backup sector [163,328, 163,840)
        // is excluded, then the AFTER-backup slack [163,840, 262,144) is a separate extent.
        Assert.Equal(new (long, long)[] { (40_960L, 122_368L), (163_840L, 98_304L) }, map.Extents);
    }

    // ---- fixture helpers (mirror MftBulkReadTests' proven synthetic-record shape) --------------------

    /// <summary><paramref name="totalSectors"/> defaults to 0 (unset) — every fixture above that doesn't
    /// pass it exercises the pre-existing "unknown, use the surface's own length" path unchanged.</summary>
    private static byte[] BuildNtfsBoot(int bytesPerSector, int sectorsPerCluster, long mftLcn, byte clustersPerRecordByte,
        long totalSectors = 0)
    {
        var boot = new byte[512];
        "NTFS    "u8.CopyTo(boot.AsSpan(0x03));
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0B), (ushort)bytesPerSector);
        boot[0x0D] = (byte)sectorsPerCluster;
        BinaryPrimitives.WriteInt64LittleEndian(boot.AsSpan(0x28), totalSectors);
        BinaryPrimitives.WriteInt64LittleEndian(boot.AsSpan(0x30), mftLcn);
        boot[0x40] = clustersPerRecordByte;
        return boot;
    }

    /// <summary>A minimal FILE record: header + fixup + the given attributes, terminated with the
    /// 0xFFFFFFFF end marker. Every attribute built below stays well clear of byte 510/1022 (the
    /// USA-protected sector-end bytes for a 1024-byte record), so the fixup sentinel never clobbers
    /// real attribute content — the same constraint MftBulkReadTests' fixtures rely on.</summary>
    private static byte[] BuildFileRecord(int recordSize, params byte[][] attributes)
    {
        var rec = new byte[recordSize];
        "FILE"u8.CopyTo(rec);
        const int usaOffset = 0x30;
        int usaCount = recordSize / 512 + 1;
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), usaOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), (ushort)usaCount);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), 0x01); // in use

        int pos = 0x38;
        foreach (var attr in attributes)
        {
            attr.CopyTo(rec, pos);
            pos += attr.Length;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(pos), 0xFFFFFFFF);

        const ushort usn = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(usaOffset), usn);
        for (int s = 0; s < usaCount - 1; s++)
            BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan((s + 1) * 512 - 2), usn);
        return rec;
    }

    /// <summary><paramref name="realSize"/> defaults to 0 — fine for record 0 ($MFT's own $DATA, never
    /// identity-checked) but record 6 ($Bitmap) fixtures must pass a real value: <c>ReadData</c> writes
    /// $DATA's own real-size field into <c>MftRecord.RealSize</c> UNCONDITIONALLY (it is the authoritative
    /// source — see ReadFileName's comment — so a $FILE_NAME real-size field would just be overwritten).</summary>
    private static byte[] BuildDataAttr(byte[] runBytes, long realSize = 0)
    {
        const int headerLen = 64;
        int padded = (headerLen + runBytes.Length + 7) & ~7;
        var attr = new byte[padded];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)padded);
        attr[8] = 1;  // non-resident
        attr[9] = 0;  // name length 0 -> unnamed stream
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x20), headerLen);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(0x30), realSize);
        runBytes.CopyTo(attr.AsSpan(headerLen));
        return attr;
    }

    private static byte[] BuildAttributeListAttr()
    {
        var attr = new byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x20);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), 16);
        return attr;
    }

    /// <summary>A minimal resident $FILE_NAME attribute carrying only what <c>ReadFileName</c> reads: the
    /// parent reference and the name itself. Used so record 6 fixtures identify themselves as $Bitmap for
    /// the identity check in <c>AllocationMap.Ntfs.cs</c>.</summary>
    private static byte[] BuildFileNameAttr(string name)
    {
        const int contentOffset = 0x18;
        var nameBytes = System.Text.Encoding.Unicode.GetBytes(name);
        int contentLen = 66 + nameBytes.Length;
        int padded = (contentOffset + contentLen + 7) & ~7;
        var attr = new byte[padded];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)padded);
        attr[8] = 0;  // resident
        attr[9] = 0;  // name length 0 -> unnamed attribute instance
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), contentOffset);

        var content = attr.AsSpan(contentOffset, contentLen);
        BinaryPrimitives.WriteInt64LittleEndian(content.Slice(0), 5); // parent = root dir, sequence 0
        content[64] = (byte)name.Length;
        content[65] = 1; // Win32 namespace
        nameBytes.CopyTo(content.Slice(66));
        return attr;
    }

    private static byte[] EncodeDataRun(ulong length, long offsetDelta)
    {
        var lenBytes = new List<byte>();
        var v = length;
        if (v == 0) lenBytes.Add(0);
        while (v != 0) { lenBytes.Add((byte)(v & 0xFF)); v >>= 8; }
        var offBytes = new List<byte>();
        if (offsetDelta != 0)
        {
            var d = offsetDelta;
            do { offBytes.Add((byte)(d & 0xFF)); d >>= 8; } while (d != 0 && d != -1);
            var last = offBytes[^1];
            if (d == 0 && (last & 0x80) != 0) offBytes.Add(0);
            else if (d == -1 && (last & 0x80) == 0) offBytes.Add(0xFF);
        }
        var result = new byte[1 + lenBytes.Count + offBytes.Count];
        result[0] = (byte)((offBytes.Count << 4) | lenBytes.Count);
        lenBytes.CopyTo(result, 1);
        offBytes.CopyTo(result, 1 + lenBytes.Count);
        return result;
    }

    private static byte[] EncodeDataRuns(params (long Length, long OffsetDelta)[] runs)
    {
        using var ms = new MemoryStream();
        foreach (var (len, delta) in runs)
            ms.Write(EncodeDataRun((ulong)len, delta));
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private static byte[] BuildVolume(long length, params (long Offset, byte[] Data)[] placements)
    {
        var vol = new byte[length];
        foreach (var (offset, data) in placements)
            data.CopyTo(vol, offset);
        return vol;
    }
}
