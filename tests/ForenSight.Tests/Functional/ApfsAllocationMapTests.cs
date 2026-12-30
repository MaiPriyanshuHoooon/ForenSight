using System.Buffers.Binary;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// APFS free-space map (Gateway #12 Option D).
/// Every fixture here is synthetic, built by <see cref="ApfsContainerBuilder"/> — a small, deliberately
/// minimal container (100 blocks, a 4-block checkpoint descriptor ring, a 10-block checkpoint data ring)
/// with just enough real structure to exercise one behaviour per test. Every offset the builder writes to
/// was checked against a REAL <c>hdiutil create -fs APFS -layout NONE</c> container on this host before
/// being used here (see <see cref="Fletcher64_matches_a_block_from_a_real_hdiutil_container"/>, whose
/// 4096-byte vector is that container's own block 0) — so the builder cannot silently agree with a wrong
/// offset the way a fixture derived from the same misreading as the parser would (the exFAT 0x6C/0x68
/// lesson this codebase already learned once).
/// </summary>
public sealed class ApfsAllocationMapTests
{
    // ---- Fletcher-64 ---------------------------------------------------------------------------------

    /// <summary>Base64 of byte 0..4095 of a real `hdiutil create -size 24m -fs APFS -layout NONE` bare
    /// container's block 0 (NXSB), captured on this host. Independently cross-checked against a Python
    /// re-implementation of the same Fletcher-64 formula before being pinned here — see the plan §4.3.</summary>
    private const string RealBlock0Base64 = """
        q/fnasYT9WcBAAAAAAAAAAIAAAAAAAAAAQAAgAAAAABOWFNCABAAAAAYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAlIWH
        K8eZTQ+rj9jLsOPU0QYEAAAAAAAAAwAAAAAAAAAIAAAAfAAAAAEAAAAAAAAACQAAAAAAAAAEAAAABgAAAAIAAAACAAAAAgAAAAQA
        AAAABAAAAAAAAKMAAAAAAAAAAQQAAAAAAAAAAAAAAQAAAAIEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAGAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEABAADAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEB2P5LTWQkAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
        """;

    [Fact]
    public void Fletcher64_matches_a_block_from_a_real_hdiutil_container()
    {
        var block0 = Convert.FromBase64String(RealBlock0Base64);
        Assert.Equal(4096, block0.Length);
        Assert.True(AllocationMap.ChecksumValid(block0));
        Assert.Equal(0x67f513c66ae7f7abUL, AllocationMap.Fletcher64(block0));
        // Sanity: this really is the container superblock the rest of this file assumes the offsets for.
        Assert.Equal("NXSB", System.Text.Encoding.ASCII.GetString(block0, 0x20, 4));
        Assert.Equal(4096u, BinaryPrimitives.ReadUInt32LittleEndian(block0.AsSpan(0x24)));
    }

    // ---- shared happy-path fixture ---------------------------------------------------------------------
    // 100 blocks; checkpoint descriptor ring blocks 1-4 (a decoy xid=6 NXSB at block 1, the real xid=9
    // checkpoint at blocks 3 (map) + 4 (NXSB)); checkpoint data ring blocks 5-14 (spaceman at block 8).
    // One CIB (block 30) with a bitmap-backed chunk (blocks 50-59, 3 allocated/7 free) and a bitmapless
    // wholly-free chunk (blocks 70-74). Free queue (block 25) has one ghost entry (block 90, length 1)
    // and one real run (blocks 95-97, length 3) — total free-queue blocks = 4, matching sm_fq[MAIN].count.

    private const long HappyBlockCount = 100;

    private static ApfsContainerBuilder HappyPath()
    {
        var b = new ApfsContainerBuilder();
        b.WriteNxsb(0, xid: 3, blockCount: HappyBlockCount, descBase: 1, descBlocks: 4, dataBase: 5, dataBlocks: 10);
        // Decoy checkpoint (xid 6, between block 0's stale xid 3 and the real xid 9): its own valid cpm at
        // ring index 0 (block 1) maps spaceman oid 9999 to block 999 — outside the image, so a scan that
        // ever falls through to this decoy fails cleanly at "space manager", never at "no checkpoint at all".
        b.WriteCheckpointMap(1, xid: 6, last: true, (9999, 999, 4096));
        b.WriteNxsb(2, xid: 6, blockCount: HappyBlockCount, descBase: 1, descBlocks: 4, dataBase: 5, dataBlocks: 10,
            descIndex: 0, descLen: 2, spacemanOid: 9999);
        b.WriteCheckpointMap(3, xid: 9, last: true, (2000, 8, 4096), (3000, 25, 4096));
        b.WriteNxsb(4, xid: 9, blockCount: HappyBlockCount, descBase: 1, descBlocks: 4, dataBase: 5, dataBlocks: 10,
            descIndex: 2, descLen: 2, spacemanOid: 2000);
        b.WriteSpaceman(8, blockCount: HappyBlockCount, cibCount: 1, cabCount: 0, freeCount: 12, addrOffset: 400,
            addrs: new long[] { 30 }, sfqMainCount: 4, sfqMainTreeOid: 3000);
        b.WriteCib(30, index: 0, (50, 10, 7, 40), (70, 5, 5, 0));
        b.WriteBitmap(40, allocatedCount: 3, totalBits: 10); // blocks 50-52 allocated, 53-59 free
        b.WriteFreeQueueLeaf(25, (90, null), (95, 3));
        return b;
    }

    private static AllocationMap.FreeSpace ReadImage(byte[] image, long? lengthOverride = null) =>
        AllocationMap.Read(new MemoryStream(image), lengthOverride ?? image.Length);

    [Fact]
    public void Reads_free_blocks_from_the_spaceman_bitmap()
    {
        var map = ReadImage(HappyPath().ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains((53L * 4096, 7L * 4096), map.Extents);
        Assert.Contains((70L * 4096, 5L * 4096), map.Extents);
    }

    [Fact]
    public void A_bitmapless_chunk_is_wholly_free_only_when_its_free_count_says_so()
    {
        var b = HappyPath();
        b.WriteCib(30, index: 0, (50, 10, 7, 40), (70, 5, 4, 0)); // free_count(4) != block_count(5)

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.False(map.Recognised);
        Assert.Contains("no bitmap but is not recorded as wholly free", map.Reason);
    }

    [Fact]
    public void Latest_checkpoint_is_the_highest_valid_xid_not_block_zero()
    {
        // Block 0 is xid 3, the decoy at block 1 is xid 6, and the real checkpoint is xid 9 — three
        // distinct valid-checksum NXSB candidates, so picking the highest is the only way to reach xid 9.
        var map = ReadImage(HappyPath().ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("checkpoint xid 9", map.Reason);
    }

    [Fact]
    public void A_checkpoint_with_a_bad_checksum_is_skipped()
    {
        var b = HappyPath();
        var image = b.ToImage(HappyBlockCount);
        // Flip a payload byte of the real (xid 9) NXSB at block 4, well past its checksum field, so ONLY
        // it fails ChecksumValid. The decoy at block 2 (xid 6, spaceman oid 9999, resolving to a
        // block outside the image) is the only remaining valid candidate — if it is genuinely "skipped,
        // not fatal", the scan falls through to the decoy and fails for THAT candidate's own reason (its
        // spaceman is unreachable), not "no checkpoint at all". That distinguishes "skipped" from "any
        // bad checksum aborts the whole scan".
        image[4 * 4096 + 0x200] ^= 0xFF;

        var map = ReadImage(image);

        Assert.False(map.Recognised);
        Assert.Contains("space manager", map.Reason);
    }

    [Fact]
    public void Spaceman_read_wraps_around_the_checkpoint_data_ring()
    {
        // A tiny 4-block data ring (blocks 5-8) and a 2-block spaceman whose declared paddr (8) is the
        // ring's LAST block — its second block must wrap to the ring's FIRST block (5), not fall through
        // to block 9. Reading the wrong second block corrupts the Fletcher-64 over the whole object, so a
        // wrong wrap formula fails this test via a plain "space manager fails its checksum" refusal.
        var b = new ApfsContainerBuilder();
        const long blockCount = 60;
        b.WriteNxsb(0, xid: 1, blockCount: blockCount, descBase: 1, descBlocks: 4, dataBase: 5, dataBlocks: 4);
        b.WriteCheckpointMap(3, xid: 9, last: true, (2000, 8, 8192)); // 2 blocks: 8, then wrap to 5
        b.WriteNxsb(4, xid: 9, blockCount: blockCount, descBase: 1, descBlocks: 4, dataBase: 5, dataBlocks: 4,
            descIndex: 2, descLen: 2, spacemanOid: 2000);

        var sm = new byte[8192];
        BinaryPrimitives.WriteUInt32LittleEndian(sm.AsSpan(0x18), 0x80000005);
        BinaryPrimitives.WriteUInt32LittleEndian(sm.AsSpan(0x20), 4096);
        BinaryPrimitives.WriteUInt32LittleEndian(sm.AsSpan(0x24), 4096 * 8);
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(0x30), (ulong)blockCount); // dev0.block_count
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(0x38), 1);                 // dev0.chunk_count
        BinaryPrimitives.WriteUInt32LittleEndian(sm.AsSpan(0x40), 1);                 // dev0.cib_count
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(0x48), 5);                 // dev0.free_count
        BinaryPrimitives.WriteUInt32LittleEndian(sm.AsSpan(0x50), 400);               // dev0.addr_offset
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(400), 20);                 // cib addr
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(0xC8), 0);                 // sm_fq[SFQ_IP].count = 0 -> no free queue needed
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(0xC8 + 40), 0);            // sm_fq[SFQ_MAIN].count = 0
        BinaryPrimitives.WriteUInt64LittleEndian(sm.AsSpan(0), ApfsContainerBuilder.Fletcher64(sm)); // checksum over the WHOLE 8192 bytes
        sm.AsSpan(0, 4096).CopyTo(b.Block(8));
        sm.AsSpan(4096, 4096).CopyTo(b.Block(5));

        b.WriteCib(20, index: 0, (30, 5, 5, 0)); // wholly free, matches dev0.free_count

        var map = ReadImage(b.ToImage(blockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains((30L * 4096, 5L * 4096), map.Extents);
    }

    [Fact]
    public void Free_queue_runs_are_unioned_and_a_ghost_entry_is_one_block()
    {
        var map = ReadImage(HappyPath().ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains((90L * 4096, 1L * 4096), map.Extents);   // the ghost entry — one block, no stored value
        Assert.Contains((95L * 4096, 3L * 4096), map.Extents);   // the regular run
        Assert.Contains("recently-freed", map.Reason);
    }

    [Fact]
    public void Free_queue_shorter_than_sfq_count_fails_open()
    {
        var b = HappyPath();
        b.WriteSpaceman(8, blockCount: HappyBlockCount, cibCount: 1, cabCount: 0, freeCount: 12, addrOffset: 400,
            addrs: new long[] { 30 }, sfqMainCount: 5, sfqMainTreeOid: 3000); // declares 5, tree only holds 4

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.False(map.Recognised);
        Assert.Contains("free queue could not be walked in full", map.Reason);
        Assert.Contains("4", map.Reason);
        Assert.Contains("5", map.Reason);
    }

    /// <summary>B1, security audit 2026-09-29: a crafted free-queue tree where index nodes share a child
    /// (root's ~140 entries all point at ONE mid node; mid's ~140 entries all point at ONE leaf) walks
    /// that leaf ~140x140 times without a visited set — and 140^8 at the real depth cap. Must refuse in
    /// O(1) on the SECOND visit to any repeated oid, not enumerate the blowup.</summary>
    [Fact]
    public void Shared_child_free_queue_nodes_refuse_fast_not_exponentially()
    {
        var b = HappyPath();
        const long rootOid = 4000, midOid = 4001, leafOid = 4002;
        const long rootPaddr = 80, midPaddr = 81, leafPaddr = 82;
        // Replaces block 3's checkpoint map wholesale (WriteCheckpointMap writes the whole block) — the
        // original spaceman mapping (2000->8) plus the crafted tree's three oids.
        b.WriteCheckpointMap(3, xid: 9, last: true,
            (2000, 8, 4096), (rootOid, rootPaddr, 4096), (midOid, midPaddr, 4096), (leafOid, leafPaddr, 4096));
        b.WriteSpaceman(8, blockCount: HappyBlockCount, cibCount: 1, cabCount: 0, freeCount: 12, addrOffset: 400,
            addrs: new long[] { 30 }, sfqMainCount: 1, sfqMainTreeOid: rootOid);

        const int fanOut = 140;
        var rootEntries = new (long, long)[fanOut];
        var midEntries = new (long, long)[fanOut];
        for (int i = 0; i < fanOut; i++) { rootEntries[i] = (i, midOid); midEntries[i] = (i, leafOid); }
        b.WriteFreeQueueIndex(rootPaddr, isRoot: true, rootEntries);
        b.WriteFreeQueueIndex(midPaddr, isRoot: false, midEntries);
        b.WriteFreeQueueLeaf(leafPaddr, (90, null));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var map = ReadImage(b.ToImage(HappyBlockCount));
        sw.Stop();

        Assert.False(map.Recognised);
        Assert.True(sw.ElapsedMilliseconds < 1000,
            $"a shared-child free-queue tree took {sw.ElapsedMilliseconds} ms — the visited-oid guard should refuse in O(1) on the repeat, not walk the blowup");
    }

    [Fact]
    public void Bitmap_disagreeing_with_sm_free_count_fails_open()
    {
        var b = HappyPath();
        b.WriteSpaceman(8, blockCount: HappyBlockCount, cibCount: 1, cabCount: 0, freeCount: 99, addrOffset: 400,
            addrs: new long[] { 30 }, sfqMainCount: 4, sfqMainTreeOid: 3000); // bitmaps still sum to 12

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.False(map.Recognised);
        Assert.Contains("the bitmap cannot be trusted", map.Reason);
    }

    [Fact]
    public void Free_extent_overlapping_checkpoint_or_internal_pool_fails_open()
    {
        // The lone "free" chunk IS block 0 itself — the container's own fixed superblock location.
        var b = new ApfsContainerBuilder();
        const long blockCount = 20;
        b.WriteNxsb(0, xid: 1, blockCount: blockCount, descBase: 1, descBlocks: 2, dataBase: 3, dataBlocks: 2);
        b.WriteCheckpointMap(1, xid: 1, last: true, (2000, 3, 4096));
        b.WriteNxsb(2, xid: 1, blockCount: blockCount, descBase: 1, descBlocks: 2, dataBase: 3, dataBlocks: 2,
            descIndex: 0, descLen: 2, spacemanOid: 2000);
        b.WriteSpaceman(3, blockCount: blockCount, cibCount: 1, cabCount: 0, freeCount: 1, addrOffset: 400,
            addrs: new long[] { 10 }, sfqMainCount: 0, sfqMainTreeOid: 0);
        b.WriteCib(10, index: 0, (0, 1, 1, 0)); // addr=0, wholly free — overlaps block 0

        var map = ReadImage(b.ToImage(blockCount));

        Assert.False(map.Recognised);
        Assert.Contains("overlaps the container's own fixed metadata", map.Reason);
    }

    [Theory]
    [InlineData(false)] // incompat flag 0x100 on the checkpoint itself
    [InlineData(true)]  // a populated second (tier-2) device in the space manager
    public void Fusion_container_fails_open(bool viaDev1)
    {
        var b = new ApfsContainerBuilder();
        const long blockCount = 20;
        b.WriteNxsb(0, xid: 1, blockCount: blockCount, descBase: 1, descBlocks: 2, dataBase: 3, dataBlocks: 2);
        b.WriteCheckpointMap(1, xid: 1, last: true, (2000, 3, 4096));
        b.WriteNxsb(2, xid: 1, blockCount: blockCount, descBase: 1, descBlocks: 2, dataBase: 3, dataBlocks: 2,
            descIndex: 0, descLen: 2, spacemanOid: 2000, incompat: viaDev1 ? 0UL : 0x100UL);

        if (viaDev1)
            b.WriteSpaceman(3, blockCount: blockCount, cibCount: 0, cabCount: 0, freeCount: 0, addrOffset: 400,
                addrs: Array.Empty<long>(), sfqMainCount: 0, sfqMainTreeOid: 0, fusionDev1: true);

        var map = ReadImage(b.ToImage(blockCount));

        Assert.False(map.Recognised);
        Assert.Contains("Fusion", map.Reason);
    }

    [Fact]
    public void Noncontiguous_checkpoint_area_fails_open()
    {
        var b = new ApfsContainerBuilder();
        b.WriteNxsb(0, xid: 1, blockCount: 1, descBase: 1, descBlocks: 0x8000_0004L, dataBase: 0, dataBlocks: 1);

        var map = ReadImage(b.ToImage(1));

        Assert.False(map.Recognised);
        Assert.Contains("non-contiguous", map.Reason);
    }

    [Fact]
    public void Cab_indirection_is_followed_when_cab_count_is_nonzero()
    {
        var b = HappyPath();
        b.WriteSpaceman(8, blockCount: HappyBlockCount, cibCount: 0, cabCount: 1, freeCount: 12, addrOffset: 400,
            addrs: new long[] { 31 }, sfqMainCount: 4, sfqMainTreeOid: 3000);
        b.WriteCab(31, index: 0, 30); // the CAB's own cib list points at the same CIB the happy path used

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains((53L * 4096, 7L * 4096), map.Extents);
        Assert.Contains((70L * 4096, 5L * 4096), map.Extents);
    }

    [Fact]
    public void Truncated_image_fails_open()
    {
        var image = HappyPath().ToImage(HappyBlockCount);

        var map = ReadImage(image, lengthOverride: 50 * 4096); // container declares 100 blocks, surface ends at 50

        Assert.False(map.Recognised);
        Assert.Contains("truncated image", map.Reason);
    }

    [Fact]
    public void Hostile_counts_and_addresses_never_throw_or_overflow()
    {
        // Each variant declares a wildly out-of-range count or address in an otherwise checksum-valid
        // block 0. None of these may throw, hang, or attempt an allocation sized off the hostile field —
        // every one must come back as a clean, named refusal.
        var variants = new Action<ApfsContainerBuilder>[]
        {
            b => b.WriteNxsb(0, xid: 1, blockCount: 10, descBase: 1, descBlocks: 2_000_000_000, dataBase: 0, dataBlocks: 1),
            b => b.WriteNxsb(0, xid: 1, blockCount: 10, descBase: 1, descBlocks: 2, dataBase: 0, dataBlocks: 2_000_000_000),
            b => b.WriteNxsb(0, xid: 1, blockCount: long.MaxValue / 4096, descBase: 1, descBlocks: 2, dataBase: 3, dataBlocks: 2),
        };

        foreach (var variant in variants)
        {
            var b = new ApfsContainerBuilder();
            variant(b);
            var image = b.ToImage(20);

            AllocationMap.FreeSpace? map = null;
            var ex = Record.Exception(() => map = ReadImage(image));

            Assert.Null(ex);
            Assert.False(map!.Recognised); // fail-open is the contract — a hostile field must never be trusted
        }
    }

    // ---- §4.5 encryption caveat + §4.6 snapshot disclosure ---------------------------------------------

    private static ApfsContainerBuilder HappyPathWithVolumes(params (long Oid, long Paddr, string Name, bool Unencrypted, long Snapshots)[] volumes)
    {
        var b = HappyPath();
        // Rewrite the real NXSB (block 4) with omap_oid + fs_oid[] pointing at an object map this method builds.
        b.WriteNxsb(4, xid: 9, blockCount: HappyBlockCount, descBase: 1, descBlocks: 4, dataBase: 5, dataBlocks: 10,
            descIndex: 2, descLen: 2, spacemanOid: 2000, omapOid: 60, maxFs: volumes.Length,
            fsOids: volumes.Select(v => v.Oid).ToArray());
        b.WriteOmap(60, treeBlockNum: 61);
        b.WriteOmapLeaf(61, volumes.Select(v => (v.Oid, v.Paddr)).ToArray());
        foreach (var v in volumes)
            b.WriteVolumeSuperblock(v.Paddr, v.Name, v.Unencrypted, v.Snapshots, role: (ushort)(v.Name == "Preboot" ? 0x10 : 0));
        return b;
    }

    [Fact]
    public void All_volumes_encrypted_yields_the_no_plaintext_caveat()
    {
        var b = HappyPathWithVolumes((1026, 80, "Macintosh HD", Unencrypted: false, Snapshots: 0));

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.NotNull(map.Caveat);
        Assert.Contains("every volume in this container", map.Caveat);
        Assert.Contains("cannot recover plaintext", map.Caveat);
    }

    [Fact]
    public void Mixed_encryption_yields_the_pooled_free_space_caveat()
    {
        var b = HappyPathWithVolumes(
            (1026, 80, "Macintosh HD", Unencrypted: false, Snapshots: 0),
            (1027, 81, "External", Unencrypted: true, Snapshots: 0));

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.NotNull(map.Caveat);
        Assert.Contains("are encrypted", map.Caveat);
        Assert.Contains("pooled at container level", map.Caveat);
        Assert.False(map.OnlySystemReadable);   // a readable volume without a system role can hold user files
        Assert.True(ReadImage(HappyPathWithVolumes((1026, 80, "Data", Unencrypted: false, Snapshots: 0), (1027, 81, "Preboot", Unencrypted: true, Snapshots: 0)).ToImage(HappyBlockCount)).OnlySystemReadable);
    }

    [Fact]
    public void Unencrypted_container_carries_no_caveat()
    {
        var b = HappyPathWithVolumes((1026, 80, "External", Unencrypted: true, Snapshots: 0));

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.Null(map.Caveat);
    }

    [Fact]
    public void Snapshot_disclosure_is_appended_when_any_volume_has_snapshots()
    {
        var b = HappyPathWithVolumes((1026, 80, "External", Unencrypted: true, Snapshots: 3));

        var map = ReadImage(b.ToImage(HappyBlockCount));

        Assert.True(map.Recognised, map.Reason);
        Assert.NotNull(map.Caveat);
        Assert.Contains("held only by APFS snapshots", map.Caveat);
        Assert.Contains("3 snapshot", map.Caveat);
    }

    [Fact]
    public async Task Carve_footprint_records_the_caveat_in_full_surface_mode_too()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var targetFile = Path.Combine(target.Path, "container.img");
        var image = HappyPathWithVolumes((1026, 80, "Macintosh HD", Unencrypted: false, Snapshots: 0)).ToImage(HappyBlockCount);
        await File.WriteAllBytesAsync(targetFile, image);

        var ctx = new ForenSight.Core.CollectionContext
        {
            TargetPath = targetFile,
            OutputDirectory = output.Path,
            Progress = new ForenSight.Core.ProgressBroadcaster(),
            Footprint = new ForenSight.Core.FootprintLog(),
            HostOs = ForenSight.Core.HostOs.Linux,
            LabMode = true,
            CarveUnallocatedOptIn = true,
            // Full surface is now opt-in; this test proves the caveat still reaches the footprint there (§4.5).
            CarveWholeDisk = true,
        };

        await new ForenSight.Modules.Crossplatform.CarvingModule().CollectAsync(ctx, CancellationToken.None);

        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("every volume in this container"));
    }

    // ---- test-side APFS container builder --------------------------------------------------------------

    /// <summary>Builds a minimal but structurally real APFS container image, block by block. Every offset
    /// mirrors <c>AllocationMap.Apfs.cs</c> and <c>MacDeletedCollector</c>'s parsers exactly (cross-checked
    /// against a real <c>hdiutil</c> container — see the class doc), and every object's checksum is real
    /// Fletcher-64, computed by <see cref="Fletcher64"/> — a deliberately separate implementation from the
    /// product code's, so this fixture cannot silently agree with a broken formula there.</summary>
    private sealed class ApfsContainerBuilder
    {
        public const int Bs = 4096;
        private readonly Dictionary<long, byte[]> _blocks = new();

        public byte[] Block(long n) => _blocks.TryGetValue(n, out var b) ? b : (_blocks[n] = new byte[Bs]);

        public static ulong Fletcher64(ReadOnlySpan<byte> obj)
        {
            ulong s1 = 0, s2 = 0;
            const ulong mod = 0xFFFFFFFF;
            for (int i = 8; i + 4 <= obj.Length; i += 4)
            {
                ulong w = BinaryPrimitives.ReadUInt32LittleEndian(obj.Slice(i, 4));
                s1 = (s1 + w) % mod;
                s2 = (s2 + s1) % mod;
            }
            ulong c1 = mod - ((s1 + s2) % mod);
            ulong c2 = mod - ((s1 + c1) % mod);
            return (c2 << 32) | c1;
        }

        private static void WriteObjPhys(byte[] b, long oid, long xid, uint type, uint subtype = 0)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x08), (ulong)oid);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x10), (ulong)xid);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x18), type);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x1C), subtype);
        }

        private static void Checksum(byte[] b) =>
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0), Fletcher64(b));

        public void WriteNxsb(long blockNum, long xid, long blockCount, long descBase, long descBlocks,
            long dataBase, long dataBlocks, long descIndex = 0, long descLen = 0, long spacemanOid = 0,
            ulong incompat = 0, long omapOid = 0, int maxFs = 0, long[]? fsOids = null)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: xid, type: 1); // NX_SUPERBLOCK
            "NXSB"u8.CopyTo(b.AsSpan(0x20));
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), Bs);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x28), (ulong)blockCount);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x40), incompat);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x68), unchecked((uint)descBlocks));
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x6C), unchecked((uint)dataBlocks));
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x70), (ulong)descBase);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x78), (ulong)dataBase);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x88), (uint)descIndex);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x8C), (uint)descLen);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x98), (ulong)spacemanOid);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xA0), (ulong)omapOid);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0xB4), (uint)maxFs);
            if (fsOids is not null)
                for (int i = 0; i < fsOids.Length; i++)
                    BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB8 + i * 8), (ulong)fsOids[i]);
            Checksum(b);
        }

        public void WriteCheckpointMap(long blockNum, long xid, bool last, params (long Oid, long Paddr, long Size)[] mappings)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: xid, type: 0x4000000C);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), last ? 1u : 0u);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), (uint)mappings.Length);
            for (int i = 0; i < mappings.Length; i++)
            {
                int e = 0x28 + i * 40;
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(e + 8), (uint)mappings[i].Size);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(e + 24), (ulong)mappings[i].Oid);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(e + 32), (ulong)mappings[i].Paddr);
            }
            Checksum(b);
        }

        public void WriteSpaceman(long blockNum, long blockCount, int cibCount, int cabCount, long freeCount,
            long addrOffset, long[] addrs, long sfqMainCount, long sfqMainTreeOid,
            long ipBlockCount = 0, long ipBase = 0, bool fusionDev1 = false)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 0x80000005);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), Bs);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), Bs * 8);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x30), (ulong)blockCount); // dev0.block_count
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x38), 1);                 // dev0.chunk_count
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x40), (uint)cibCount);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x44), (uint)cabCount);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x48), (ulong)freeCount);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x50), (uint)addrOffset);
            if (fusionDev1)
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x60), (ulong)blockCount); // dev1.block_count > 0
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x98), (ulong)ipBlockCount);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB0), (ulong)ipBase);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xC8 + 40), (ulong)sfqMainCount);      // sm_fq[SFQ_MAIN].count
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xC8 + 40 + 8), (ulong)sfqMainTreeOid); // sm_fq[SFQ_MAIN].tree_oid
            for (int i = 0; i < addrs.Length; i++)
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan((int)addrOffset + i * 8), (ulong)addrs[i]);
            Checksum(b);
        }

        public void WriteCib(long blockNum, int index, params (long Addr, long BlockCount, long FreeCount, long BitmapAddr)[] chunks)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 0x40000007);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), (uint)index);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), (uint)chunks.Length);
            for (int i = 0; i < chunks.Length; i++)
            {
                int e = 0x28 + i * 32;
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(e + 8), (ulong)chunks[i].Addr);
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(e + 16), (uint)chunks[i].BlockCount);
                BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(e + 20), (uint)chunks[i].FreeCount);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(e + 24), (ulong)chunks[i].BitmapAddr);
            }
            Checksum(b);
        }

        public void WriteCab(long blockNum, int index, params long[] cibAddrs)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 0x40000006);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), (uint)index);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), (uint)cibAddrs.Length);
            for (int i = 0; i < cibAddrs.Length; i++)
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x28 + i * 8), (ulong)cibAddrs[i]);
            Checksum(b);
        }

        /// <summary>Raw bitmap block — no obj_phys header, no checksum (§4.3's offsets table). Bit n = block
        /// firstBlock+n; the first <paramref name="allocatedCount"/> bits are set (allocated), the rest of
        /// <paramref name="totalBits"/> are clear (free).</summary>
        public void WriteBitmap(long blockNum, int allocatedCount, int totalBits)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            for (int i = 0; i < allocatedCount && i < totalBits; i++)
                b[i >> 3] |= (byte)(1 << (i & 7));
        }

        /// <summary>A free-queue B-tree LEAF node (fixed-KV: key {xid,paddr}, value = length; null length =
        /// a ghost entry, per §4.3's <c>kvoff.v = 0xFFFF</c> sentinel).</summary>
        public void WriteFreeQueueLeaf(long blockNum, params (long Paddr, long? Length)[] entries)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 0x80000002, subtype: 0x9);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x20), 0x7); // ROOT|LEAF|FIXED_KV_SIZE
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), (uint)entries.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x28), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x2A), (ushort)(entries.Length * 4));
            int tocStart = 0x38, keyAreaStart = tocStart + entries.Length * 4;
            int valAreaEnd = Bs - 40; // ROOT
            int valCursor = 0;
            for (int i = 0; i < entries.Length; i++)
            {
                int keyOff = i * 16;
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4), (ushort)keyOff);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(keyAreaStart + keyOff + 8), (ulong)entries[i].Paddr);
                if (entries[i].Length is { } len)
                {
                    valCursor += 8;
                    BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4 + 2), (ushort)valCursor);
                    BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(valAreaEnd - valCursor), (ulong)len);
                }
                else
                {
                    BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4 + 2), 0xFFFF); // ghost
                }
            }
            Checksum(b);
        }

        /// <summary>A free-queue B-tree INDEX node (fixed-KV: key {xid,paddr} — irrelevant to this reader,
        /// value = child ephemeral oid). No LEAF bit; ROOT bit only when <paramref name="isRoot"/>.</summary>
        public void WriteFreeQueueIndex(long blockNum, bool isRoot, params (long Paddr, long ChildOid)[] entries)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 0x80000002, subtype: 0x9);
            ushort flags = (ushort)(0x4 | (isRoot ? 0x1 : 0)); // FIXED_KV_SIZE (+ ROOT)
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x20), flags);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), (uint)entries.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x28), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x2A), (ushort)(entries.Length * 4));
            int tocStart = 0x38, keyAreaStart = tocStart + entries.Length * 4;
            int valAreaEnd = Bs - (isRoot ? 40 : 0);
            int valCursor = 0;
            for (int i = 0; i < entries.Length; i++)
            {
                int keyOff = i * 16;
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4), (ushort)keyOff);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(keyAreaStart + keyOff + 8), (ulong)entries[i].Paddr);
                valCursor += 8;
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4 + 2), (ushort)valCursor);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(valAreaEnd - valCursor), (ulong)entries[i].ChildOid);
            }
            Checksum(b);
        }

        /// <summary>A container object-map B-tree LEAF (fixed-KV: key {oid,xid}, 16-byte omap_val {flags,
        /// size, paddr} — paddr at value offset +8, matching <c>MacDeletedCollector.ResolveViaOmap</c>).</summary>
        public void WriteOmapLeaf(long blockNum, params (long Oid, long Paddr)[] entries)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 0x80000002);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x20), 0x7); // ROOT|LEAF|FIXED_KV_SIZE
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), (uint)entries.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x28), 0);
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x2A), (ushort)(entries.Length * 4));
            int tocStart = 0x38, keyAreaStart = tocStart + entries.Length * 4;
            int valAreaEnd = Bs - 40;
            for (int i = 0; i < entries.Length; i++)
            {
                int keyOff = i * 16;
                int valCursor = 16 * (i + 1);
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4), (ushort)keyOff);
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(tocStart + i * 4 + 2), (ushort)valCursor);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(keyAreaStart + keyOff), (ulong)entries[i].Oid);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(valAreaEnd - valCursor + 8), (ulong)entries[i].Paddr);
            }
            Checksum(b);
        }

        /// <summary>The container object map object itself — a PHYSICAL object, so its own "oid" (per APFS
        /// convention) is its block number, addressed directly with no further indirection.</summary>
        public void WriteOmap(long omapBlockNum, long treeBlockNum)
        {
            var b = Block(omapBlockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: omapBlockNum, xid: 1, type: 0x80000002);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x30), (ulong)treeBlockNum); // om_tree_oid
            Checksum(b);
        }

        public void WriteVolumeSuperblock(long blockNum, string name, bool unencrypted, long numSnapshots, ushort role = 0)
        {
            var b = Block(blockNum);
            Array.Clear(b);
            WriteObjPhys(b, oid: 1, xid: 1, type: 2);
            "APSB"u8.CopyTo(b.AsSpan(0x20));
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xD8), (ulong)numSnapshots);
            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x108), unencrypted ? 1UL : 0UL); // APFS_FS_UNENCRYPTED
            System.Text.Encoding.UTF8.GetBytes(name).CopyTo(b.AsSpan(0x2C0));
            BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x3C4), role);
            Checksum(b);
        }

        public byte[] ToImage(long blockCount)
        {
            var image = new byte[blockCount * Bs];
            foreach (var (n, bytes) in _blocks)
                bytes.CopyTo(image.AsSpan((int)(n * Bs)));
            return image;
        }
    }
}
