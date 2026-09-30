using System.Buffers.Binary;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// ext4 (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md §4, ext4 section). Every fixture is a synthetic byte array
/// built directly against the on-disk offsets §4.7 documents — no mkfs.ext4 available on this (macOS) dev
/// host, so the real-host gate (BLOCK_UNINIT on a multi-GB `mkfs.ext4 -b 4096` image, counts checked against
/// `dumpe2fs -h`) is unverified here and remains for the Linux VM pass (see the handoff report).
/// </summary>
public sealed class AllocationMapExt4Tests
{
    private const int BlockSize = 1024;
    private const uint FirstDataBlock = 1;
    private const long GdtBlock = FirstDataBlock + 1; // block 2

    [Fact]
    public void Ext4_reads_free_clusters_from_group_bitmaps()
    {
        var img = NewImage(140);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 2 * 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64, incompat: 0, descSize: 32);

        // Group 0: bits 0..9 allocated, 10..63 free (54 free) — bitmap block 3.
        WriteBitmap(img, blockNum: 3, allocated: i => i < 10, unitCount: 64);
        WriteDescriptor(img, descSize: 32, index: 0, bitmapLo: 3, bitmapHi: 0, freeLo: 54, freeHi: 0, flags: 0);

        // Group 1: bits 0..19 allocated, 20..63 free (44 free) — bitmap block 4.
        WriteBitmap(img, blockNum: 4, allocated: i => i < 20, unitCount: 64);
        WriteDescriptor(img, descSize: 32, index: 1, bitmapLo: 4, bitmapHi: 0, freeLo: 44, freeHi: 0, flags: 0);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("ext4", map.Reason);
        Assert.Equal(1024, map.ClusterBytes);
        // NewImage(140) is 11,264 B larger than the declared 129-block filesystem (blocksCount*blockSize =
        // 132,096) — that trailing volume slack is reported free too (N2) and, being flush against group 1's
        // own free run, merges into it: 45,056 + 11,264 = 56,320.
        Assert.Equal(new (long, long)[] { (11264, 55296), (87040, 56320) }, map.Extents);
    }

    [Fact]
    public void Ext4_block_uninit_group_is_wholly_free()
    {
        var img = NewImage(140);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 2 * 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64, incompat: 0, descSize: 32);

        // Bit 63 also allocated so group 0's free run stops short of the group boundary — otherwise it
        // would sit flush against group 1's wholly-free run below and the two would merge into one extent.
        WriteBitmap(img, blockNum: 3, allocated: i => i < 10 || i == 63, unitCount: 64); // group 0: 53 free
        WriteDescriptor(img, descSize: 32, index: 0, bitmapLo: 3, bitmapHi: 0, freeLo: 53, freeHi: 0, flags: 0);

        // Group 1 is BLOCK_UNINIT — its on-disk bitmap is meaningless garbage (all bits set = "fully
        // allocated" if trusted) and must be synthesised as wholly free instead of read.
        WriteBitmap(img, blockNum: 4, allocated: _ => true, unitCount: 64);
        WriteDescriptor(img, descSize: 32, index: 1, bitmapLo: 4, bitmapHi: 0, freeLo: 0, freeHi: 0, flags: 0x2);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("1 uninitialised", map.Reason);
        // NewImage(140) vs. the declared 129-block filesystem: 11,264 B of volume slack (N2), flush against
        // and merged into group 1's wholly-free run: 65,536 + 11,264 = 76,800.
        Assert.Equal(new (long, long)[] { (11264, 54272), (66560, 76800) }, map.Extents);
    }

    /// <summary>
    /// A genuine non-zero bg_block_bitmap_hi needs a block number &gt;= 2^32, i.e. a multi-terabyte image —
    /// infeasible as a committed fixture. What a wrong descriptor STRIDE actually breaks in practice is every
    /// group after the first: this pins the 64-byte stride (s_desc_size, 64BIT incompat) by placing group 1's
    /// real descriptor at +64 and relying on group 0's own (legitimate, zeroed) hi-fields at +32 to act as a
    /// trap — misread as a stride-32 "group 1", they parse as bitmap address 0, which this reader refuses.
    /// Recognising the volume with the correct two extents proves the 64-byte stride, not the 32-byte one, was used.
    /// </summary>
    [Fact]
    public void Ext4_64bit_descriptor_reads_the_high_bitmap_address()
    {
        var img = NewImage(140);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 2 * 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64,
            incompat: 0x80 /* 64BIT */, descSize: 64);

        WriteBitmap(img, blockNum: 3, allocated: i => i < 10, unitCount: 64);
        WriteDescriptor(img, descSize: 64, index: 0, bitmapLo: 3, bitmapHi: 0, freeLo: 54, freeHi: 0, flags: 0);

        WriteBitmap(img, blockNum: 4, allocated: i => i < 20, unitCount: 64);
        WriteDescriptor(img, descSize: 64, index: 1, bitmapLo: 4, bitmapHi: 0, freeLo: 44, freeHi: 0, flags: 0);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.True(map.Recognised, map.Reason);
        // NewImage(140) vs. the declared 129-block filesystem: 11,264 B of volume slack (N2), merged into
        // group 1's free run: 45,056 + 11,264 = 56,320.
        Assert.Equal(new (long, long)[] { (11264, 55296), (87040, 56320) }, map.Extents);
    }

    [Fact]
    public void Ext4_bigalloc_bitmap_units_are_clusters()
    {
        // Cluster = 4 blocks (4096 B); one bitmap bit is a CLUSTER, so free-run byte math must step by
        // clusterBytes, not blockBytes — a blockBytes bug would compute offset 4096 instead of 13312.
        var img = NewImage(80);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 2 /* 4096 B clusters */, blocksPerGroup: 64, clustersPerGroup: 16,
            incompat: 0, descSize: 32);

        WriteBitmap(img, blockNum: 3, allocated: i => i < 3, unitCount: 16); // 3 clusters allocated, 13 free
        WriteDescriptor(img, descSize: 32, index: 0, bitmapLo: 3, bitmapHi: 0, freeLo: 13, freeHi: 0, flags: 0);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Equal(4096, map.ClusterBytes);
        // NewImage(80) is 15,360 B larger than the declared 64-block (=16-cluster-group) filesystem
        // (blocksCount*blockSize = 65*1024 = 66,560) — that volume slack (N2) merges into the one free run:
        // 53,248 + 15,360 = 68,608.
        Assert.Equal(new (long, long)[] { (13312, 68608) }, map.Extents);
    }

    [Fact]
    public void Ext4_meta_bg_fails_open()
    {
        var img = NewImage(140);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64,
            incompat: 0x10 /* META_BG */, descSize: 32);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.False(map.Recognised);
        Assert.Contains("META_BG", map.Reason);
        Assert.Empty(map.Extents);
    }

    [Fact]
    public void Ext4_group_count_mismatch_widens_the_group()
    {
        var img = NewImage(140);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 2 * 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64, incompat: 0, descSize: 32);

        // Group 0: bits 0..9 AND 63 allocated (11 allocated, 53 free) — matches its own descriptor, normal.
        WriteBitmap(img, blockNum: 3, allocated: i => i < 10 || i == 63, unitCount: 64);
        WriteDescriptor(img, descSize: 32, index: 0, bitmapLo: 3, bitmapHi: 0, freeLo: 53, freeHi: 0, flags: 0);

        // Group 1: bitmap says 30 free (34 allocated), but the descriptor claims 44 — a live-host bitmap/
        // descriptor disagreement (INCOMPAT_RECOVER lag). Must widen to wholly free, not refuse.
        WriteBitmap(img, blockNum: 4, allocated: i => i < 34, unitCount: 64);
        WriteDescriptor(img, descSize: 32, index: 1, bitmapLo: 4, bitmapHi: 0, freeLo: 44, freeHi: 0, flags: 0);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("0 uninitialised", map.Reason);
        Assert.Contains("1 group(s) whose on-disk bitmap disagreed", map.Reason);
        // NewImage(140) vs. the declared 129-block filesystem: 11,264 B of volume slack (N2), merged into
        // the widened group's free run: 65,536 + 11,264 = 76,800.
        Assert.Equal(new (long, long)[] { (11264, 54272), (66560, 76800) }, map.Extents);
    }

    [Fact]
    public void Ext4_bitmap_outside_the_filesystem_fails_open()
    {
        var img = NewImage(140);
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64, incompat: 0, descSize: 32);

        // A bitmap block address past the volume — hostile/corrupt input, must refuse, never read garbage.
        WriteDescriptor(img, descSize: 32, index: 0, bitmapLo: 100_000, bitmapHi: 0, freeLo: 10, freeHi: 0, flags: 0);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.False(map.Recognised);
        Assert.Contains("lies outside the filesystem", map.Reason);
    }

    /// <summary>N2: a filesystem smaller than its volume (resize2fs-shrunk, or a hostile superblock declaring
    /// 1% of a much bigger surface) leaves the tail past blocksCount*blockSize in neither the group free list
    /// nor any partition-gap accounting upstream — must be reported free (over-inclusion), not silently
    /// dropped out of scope while the map still reports Recognised.</summary>
    [Fact]
    public void Ext4_volume_slack_past_the_filesystem_end_is_reported_free()
    {
        var img = NewImage(100); // 102,400 B — the filesystem below declares only 66,560 B of that
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 64, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 64, clustersPerGroup: 64, incompat: 0, descSize: 32);

        // Bit 63 also allocated so the group's own free run stops short of the group/filesystem boundary —
        // the volume-slack extent below is then its OWN separate extent, not merged into the group's.
        WriteBitmap(img, blockNum: 3, allocated: i => i < 10 || i == 63, unitCount: 64); // 53 free
        WriteDescriptor(img, descSize: 32, index: 0, bitmapLo: 3, bitmapHi: 0, freeLo: 53, freeHi: 0, flags: 0);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("volume slack", map.Reason);
        // fsEnd = 65 blocks * 1,024 B = 66,560; the image is 102,400 B -> 35,840 B of slack past it.
        Assert.Equal(new (long, long)[] { (11264, 54272), (66560, 35840) }, map.Extents);
    }

    /// <summary>N3: one group's bitmap is read as exactly one block (blockSize*8 bits). A clustersPerGroup
    /// bigger than that isn't a layout ext4 ever produces, and must be refused rather than silently letting
    /// BitRuns's own "short read = allocated" rule swallow the units past the block's bit capacity.</summary>
    [Fact]
    public void Ext4_clusters_per_group_exceeding_the_bitmap_capacity_fails_open()
    {
        var img = NewImage(100);
        // blockSize 1,024 B -> one bitmap block holds 1,024*8 = 8,192 bits; 8,193 clusters per group needs
        // one more bit than that block can ever hold.
        WriteSuperblock(img, blocksCountLo: FirstDataBlock + 50, firstDataBlock: FirstDataBlock,
            logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 8193, clustersPerGroup: 8193, incompat: 0, descSize: 32);

        var map = AllocationMap.Read(new MemoryStream(img), img.Length);

        Assert.False(map.Recognised);
        Assert.Contains("out of range", map.Reason);
    }

    /// <summary>A seized ext4 image's superblock is hostile input — every field feeds a multiplication or
    /// a loop bound (group count, GDT byte size, bitmap block address). None of these combinations may
    /// throw or hang; mirrors <c>ApfsAllocationMapTests.Hostile_counts_and_addresses_never_throw_or_overflow</c>
    /// for this filesystem.</summary>
    [Fact]
    public void Ext4_hostile_geometry_never_throws_or_hangs()
    {
        var variants = new Action<byte[]>[]
        {
            // Declares far more blocks than the backing image could possibly hold.
            img => WriteSuperblock(img, blocksCountLo: 0xFFFFFFFF, firstDataBlock: 1,
                logBlockSize: 6, logClusterSize: 6, blocksPerGroup: 0xFFFFFFFF, clustersPerGroup: 0xFFFFFFFF,
                incompat: 0x80, descSize: 0xFFFF),
            // blocksCount still wildly out of range relative to the image, blocksPerGroup at its smallest.
            img => WriteSuperblock(img, blocksCountLo: 2_000_000, firstDataBlock: 1,
                logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 1, clustersPerGroup: 1, incompat: 0, descSize: 32),
            // Cluster shift at its allowed maximum (16, i.e. 64 MiB clusters) with a 1-block group.
            img => WriteSuperblock(img, blocksCountLo: 4096, firstDataBlock: 1,
                logBlockSize: 0, logClusterSize: 16, blocksPerGroup: 1, clustersPerGroup: 1, incompat: 0, descSize: 32),
            // is64 with a descriptor stride at the top of its 16-bit field — gdtBytes = groupCount*descSize
            // must be bounds-checked before it sizes a read, not sized straight off this field.
            img => WriteSuperblock(img, blocksCountLo: 140, firstDataBlock: 1,
                logBlockSize: 0, logClusterSize: 0, blocksPerGroup: 1, clustersPerGroup: 1,
                incompat: 0x80, descSize: 0xFFFF),
        };

        foreach (var variant in variants)
        {
            var img = NewImage(200); // small, real backing image regardless of what the superblock claims
            variant(img);

            AllocationMap.FreeSpace? map = null;
            var ex = Record.Exception(() => map = AllocationMap.Read(new MemoryStream(img), img.Length));

            Assert.Null(ex);
            Assert.NotNull(map);
            Assert.False(map!.Recognised); // every variant here is geometrically impossible on a 200-block image
        }
    }

    // ---- fixture helpers ------------------------------------------------------------------------------

    private static byte[] NewImage(long totalBlocks) => new byte[totalBlocks * BlockSize];

    private static void WriteSuperblock(byte[] img, uint blocksCountLo, uint firstDataBlock,
        uint logBlockSize, uint logClusterSize, uint blocksPerGroup, uint clustersPerGroup, uint incompat, ushort descSize)
    {
        var sb = img.AsSpan(1024, 1024);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x04), blocksCountLo);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x14), firstDataBlock);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x18), logBlockSize);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x1C), logClusterSize);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x20), blocksPerGroup);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x24), clustersPerGroup);
        BinaryPrimitives.WriteUInt16LittleEndian(sb.Slice(0x38), 0xEF53);
        BinaryPrimitives.WriteUInt32LittleEndian(sb.Slice(0x60), incompat);
        BinaryPrimitives.WriteUInt16LittleEndian(sb.Slice(0xFE), descSize);
    }

    private static void WriteDescriptor(byte[] img, int descSize, int index,
        uint bitmapLo, uint bitmapHi, ushort freeLo, ushort freeHi, ushort flags)
    {
        var d = img.AsSpan((int)(GdtBlock * BlockSize + index * descSize), descSize);
        BinaryPrimitives.WriteUInt32LittleEndian(d.Slice(0x00), bitmapLo);
        BinaryPrimitives.WriteUInt16LittleEndian(d.Slice(0x0C), freeLo);
        BinaryPrimitives.WriteUInt16LittleEndian(d.Slice(0x12), flags);
        if (descSize >= 0x24) BinaryPrimitives.WriteUInt32LittleEndian(d.Slice(0x20), bitmapHi);
        if (descSize >= 0x2E) BinaryPrimitives.WriteUInt16LittleEndian(d.Slice(0x2C), freeHi);
    }

    private static void WriteBitmap(byte[] img, long blockNum, Func<int, bool> allocated, int unitCount)
    {
        var bm = img.AsSpan((int)(blockNum * BlockSize), BlockSize);
        for (int i = 0; i < unitCount; i++)
            if (allocated(i)) bm[i / 8] |= (byte)(1 << (i % 8));
    }
}
