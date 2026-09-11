using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Linux ext4 deleted-file recovery (docs/gateways/deleted-file-recovery.md §6, the jbd2-journal tier).
/// Exercises the pure byte-parsers against synthetic ext4/jbd2 structures — the tested core, since no
/// ext4 volume exists on the macOS/Windows dev hosts (same posture as the NTFS $MFT tier). Covers the
/// superblock, the deleted inode + extent decode, directory-entry name recovery, the big-endian jbd2
/// descriptor tag walk, and the runtime-OS gate.
/// </summary>
public sealed class LinuxDeletedRecoveryTests
{
    [Fact]
    public void Parses_ext4_superblock_geometry()
    {
        var sb = new byte[1024];
        BinaryPrimitives.WriteUInt16LittleEndian(sb.AsSpan(0x38), 0xEF53);   // magic
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x60), 0x40);     // incompat: extents
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x18), 2);        // log block size → 4096
        BinaryPrimitives.WriteUInt16LittleEndian(sb.AsSpan(0x58), 256);      // inode size
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x28), 8192);     // inodes per group
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x20), 32768);    // blocks per group
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0xE0), 8);        // journal inum
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x00), 16384);    // inodes count

        var geo = LinuxDeletedCollector.ParseSuperblock(sb);
        Assert.NotNull(geo);
        Assert.Equal(4096, geo!.Value.BlockSize);
        Assert.Equal(256, geo.Value.InodeSize);
        Assert.Equal(8192u, geo.Value.InodesPerGroup);
        Assert.Equal(8u, geo.Value.JournalInum);
        Assert.Equal(32, geo.Value.DescSize); // non-64bit
    }

    [Theory]
    [InlineData(7, 256)]   // log block size > 6 → 1024<<7 would exceed the ext4 max; also guards int overflow on huge shifts
    [InlineData(32, 256)]  // shift of 32 would wrap the block size negative → hostile/corrupt superblock
    [InlineData(2, 8192)]  // inode size > block size (4096) → inodesPerBlock would be 0 (divide-by-zero downstream)
    [InlineData(2, 64)]    // inode size < 128 → impossible ext4 geometry
    public void Rejects_hostile_superblock_geometry(uint logBlockSize, ushort inodeSize)
    {
        var sb = new byte[1024];
        BinaryPrimitives.WriteUInt16LittleEndian(sb.AsSpan(0x38), 0xEF53);         // valid magic
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x60), 0x40);           // extents feature present
        BinaryPrimitives.WriteUInt32LittleEndian(sb.AsSpan(0x18), logBlockSize);
        BinaryPrimitives.WriteUInt16LittleEndian(sb.AsSpan(0x58), inodeSize);
        Assert.Null(LinuxDeletedCollector.ParseSuperblock(sb));                    // rejected, no exception / no huge alloc
    }

    [Fact]
    public void Rejects_superblock_without_extents_feature()
    {
        var sb = new byte[1024];
        BinaryPrimitives.WriteUInt16LittleEndian(sb.AsSpan(0x38), 0xEF53);
        // incompat flags left 0 → no extents → legacy block map, unsupported in v1
        Assert.Null(LinuxDeletedCollector.ParseSuperblock(sb));
    }

    [Fact]
    public void Superblock_failure_on_a_named_non_ext4_filesystem_discloses_the_fstype_as_a_capability_limit()
    {
        var msg = LinuxDeletedCollector.DescribeSuperblockFailure(sb: null, fsType: "xfs");
        Assert.Contains("'xfs'", msg);
        Assert.Contains("jbd2 journal recovery tier covers ext4 only", msg);
        Assert.Contains("not a finding of", msg); // capability limit, not "no deleted files"
    }

    [Fact]
    public void Superblock_failure_with_unknown_fstype_says_so_rather_than_asserting_one()
    {
        var msg = LinuxDeletedCollector.DescribeSuperblockFailure(sb: null, fsType: null);
        Assert.Contains("could not be determined", msg);
        Assert.DoesNotContain("'", msg); // no fabricated fstype name
    }

    [Fact]
    public void Superblock_failure_distinguishes_ext4_without_extents_from_not_ext4_at_all()
    {
        var ext4NoExtents = new byte[1024];
        BinaryPrimitives.WriteUInt16LittleEndian(ext4NoExtents.AsSpan(0x38), 0xEF53); // magic present, incompat left 0
        var msg = LinuxDeletedCollector.DescribeSuperblockFailure(ext4NoExtents, fsType: "ext4");
        Assert.Contains("extents feature is absent", msg);

        var notExt4 = new byte[1024]; // magic absent entirely
        var msg2 = LinuxDeletedCollector.DescribeSuperblockFailure(notExt4, fsType: "btrfs");
        Assert.Contains("no ext4 superblock found", msg2);
    }

    [Fact]
    public void Parses_deleted_inode_with_inline_extent()
    {
        var deletion = DateTimeOffset.UtcNow.AddMinutes(-5).ToUnixTimeSeconds();
        var b = new byte[256];
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x00), 0x81A4);        // regular file, 0644
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x04), 1000);          // size lo
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x10), 1_600_000_000); // mtime
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x14), (uint)deletion);// dtime → deleted
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x1A), 0);             // links_count 0
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), 0x80000);       // extents flag
        WriteInlineExtent(b.AsSpan(0x28), logical: 0, physical: 500, len: 1);

        var inode = LinuxDeletedCollector.ParseInode(b);
        Assert.NotNull(inode);
        Assert.True(inode!.IsDeleted);
        Assert.False(inode.IsDirectory);
        Assert.Equal(1000, inode.Size);
        Assert.Equal((uint)deletion, inode.Dtime);
        Assert.Equal(new (uint, long, int)[] { (0, 500, 1) }, inode.Extents);
    }

    [Fact]
    public void Never_used_inode_slot_is_not_deleted()
    {
        var inode = LinuxDeletedCollector.ParseInode(new byte[256]); // all zero: no mode, no dtime
        Assert.NotNull(inode);
        Assert.False(inode!.IsDeleted);
    }

    /// <summary>Measured on the real Ubuntu 26.04 host 2026-08-17: an all-0xFF journaled inode-table
    /// block passed the old "dtime != 0 &amp;&amp; (mode &amp; 0xF000) != 0" test and produced 2,414 of
    /// 3,820 reported deleted files that never existed — S_IFMT 0xF000 is NOT a POSIX file type.</summary>
    [Fact]
    public void All_ones_fill_block_is_not_a_deleted_inode()
    {
        var b = new byte[256];
        Array.Fill(b, (byte)0xFF);
        var inode = LinuxDeletedCollector.ParseInode(b);
        Assert.NotNull(inode);
        Assert.False(inode!.IsDeleted);
    }

    [Theory]
    // (S_IFMT, links_count, i_size_high, should be accepted) — one structural field wrong is enough.
    [InlineData(0x8000, 0, 0u, true)]           // regular file, unlinked — the real thing
    [InlineData(0x4000, 0, 0u, true)]           // directory
    [InlineData(0xA000, 0, 0u, true)]           // symlink
    [InlineData(0xF000, 0, 0u, false)]          // not a file type — fill
    [InlineData(0x0000, 0, 0u, false)]          // never-used slot
    [InlineData(0x3000, 0, 0u, false)]          // no such POSIX type
    [InlineData(0x8000, 7, 0u, false)]          // still linked → not deleted
    [InlineData(0x8000, 0, 0x80000000u, false)] // i_size_high top bit → negative size, impossible
    [InlineData(0x8000, 0, 0x00000FFFu, true)]  // just under ext4's 16 TiB ceiling — a legal, if huge, file
    [InlineData(0x8000, 0, 0x00001000u, false)] // 16 TiB + 1000 bytes → past what ext4 can address
    [InlineData(0x8000, 0, 0x006C6C6Cu, false)] // the ~30-quadrillion-byte shape measured on the real host
    public void Only_structurally_legal_slots_count_as_deleted(int mode, int links, uint sizeHigh, bool deleted)
    {
        var b = new byte[256];
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x00), (ushort)(mode | 0x1A4));
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x04), 1000);            // size lo
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x14), 1_700_000_000);   // dtime
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x1A), (ushort)links);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x6C), sizeHigh);

        Assert.Equal(deleted, LinuxDeletedCollector.ParseInode(b)!.IsDeleted);
    }

    [Fact]
    public void Dtime_of_all_ones_is_rejected_even_with_a_legal_mode()
    {
        var b = new byte[256];
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(0x00), 0x81A4);          // regular file, 0644
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x14), uint.MaxValue);   // dtime = 0xFFFFFFFF
        Assert.False(LinuxDeletedCollector.ParseInode(b)!.IsDeleted);
    }

    /// <summary>The freedesktop Trash spec records DeletionDate in the deleting machine's LOCAL time
    /// with no zone. It was being copied verbatim into a field named deletion_time_utc — on the
    /// Asia/Kolkata test host that mis-stated every deletion by 5h30m (00:37:05 IST reported as
    /// 00:37:05Z instead of 2026-08-16T19:07:05Z), and the error's sign flips with the host's zone.</summary>
    [Fact]
    public void Trashinfo_deletion_date_is_local_time_and_is_converted_to_utc()
    {
        var utc = RecycleTrashCollector.TrashInfoUtc("2026-08-17T00:37:05");
        var expected = DateTime.SpecifyKind(new DateTime(2026, 8, 17, 0, 37, 5), DateTimeKind.Local)
            .ToUniversalTime();

        Assert.Equal(expected, DateTime.Parse(utc!, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind));
        // Guards the regression directly: on any host that is not UTC the two must differ.
        if (TimeZoneInfo.Local.GetUtcOffset(expected) != TimeSpan.Zero)
            Assert.NotEqual("2026-08-17T00:37:05", utc![..19]);
    }

    [Theory]
    [InlineData("2026-08-17T00:37:05Z", "2026-08-17T00:37:05")]      // explicit Z → already absolute
    [InlineData("2026-08-17T06:07:05+05:30", "2026-08-17T00:37:05")] // explicit offset → honoured
    public void Trashinfo_deletion_date_with_an_explicit_zone_is_not_shifted_again(string recorded, string expectedUtc)
        => Assert.Equal(expectedUtc, RecycleTrashCollector.TrashInfoUtc(recorded)![..19]);

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-date")]
    public void Trashinfo_unparseable_deletion_date_yields_null_rather_than_a_guess(string? recorded)
        => Assert.Null(RecycleTrashCollector.TrashInfoUtc(recorded));

    [Fact]
    public void Parses_directory_block_names()
    {
        var block = new byte[64];
        WriteDirEntry(block.AsSpan(0), inode: 11, recLen: 16, fileType: 2, name: "test");
        WriteDirEntry(block.AsSpan(16), inode: 12, recLen: 16, fileType: 1, name: "hello");

        var entries = LinuxDeletedCollector.ParseDirBlock(block, 64);
        Assert.Equal(2, entries.Count);
        Assert.Equal((11L, "test", (byte)2), entries[0]);
        Assert.Equal((12L, "hello", (byte)1), entries[1]);
    }

    [Fact]
    public void Parses_directory_block_dot_and_dotdot_for_parent_chain_evidence()
    {
        var block = new byte[64];
        WriteDirEntry(block.AsSpan(0), inode: 50, recLen: 12, fileType: 2, name: ".");
        WriteDirEntry(block.AsSpan(12), inode: 2, recLen: 12, fileType: 2, name: "..");
        WriteDirEntry(block.AsSpan(24), inode: 60, recLen: 16, fileType: 1, name: "leaf.txt");

        var entries = LinuxDeletedCollector.ParseDirBlock(block, 64);
        Assert.Contains((50L, ".", (byte)2), entries);
        Assert.Contains((2L, "..", (byte)2), entries);
        Assert.Contains((60L, "leaf.txt", (byte)1), entries);
    }

    [Fact]
    public void Chain_walk_assembles_a_multi_level_path_to_root()
    {
        // dir 4 ("home") -> dir 3 ("priyanshu") -> dir 2 (root, ext4 inode 2)
        var childLinks = new Dictionary<long, (string Name, long? Parent)>
        {
            [4] = ("home", 2),
            [3] = ("priyanshu", 4),
        };
        var dirParent = new Dictionary<long, long>();

        var result = LinuxDeletedCollector.WalkJournalChain(2, 3, "note.txt", dirParent, childLinks);
        Assert.True(result.Complete);
        Assert.Equal(new[] { "home", "priyanshu", "note.txt" }, result.Parts);
    }

    [Fact]
    public void Chain_walk_terminates_on_a_cycle_in_the_dotdot_chain()
    {
        // dir 10's parent is dir 11, and dir 11's parent loops back to dir 10 — hostile/corrupt.
        var childLinks = new Dictionary<long, (string Name, long? Parent)>
        {
            [10] = ("a", 11),
            [11] = ("b", 10),
        };
        var dirParent = new Dictionary<long, long>();

        var result = LinuxDeletedCollector.WalkJournalChain(2, 10, "leaf.txt", dirParent, childLinks);
        Assert.False(result.Complete);
        Assert.Contains("cycle", result.Reason);
        Assert.Equal("?", result.Parts[0]); // unresolved prefix marked, never fabricated
    }

    [Fact]
    public void Chain_walk_is_partial_not_complete_when_the_chain_breaks()
    {
        // dir 7's parent (dir 8) is referenced but never itself journaled — no entry for 8 anywhere.
        var childLinks = new Dictionary<long, (string Name, long? Parent)>
        {
            [7] = ("Downloads", 8),
        };
        var dirParent = new Dictionary<long, long>();

        var result = LinuxDeletedCollector.WalkJournalChain(2, 7, "file.txt", dirParent, childLinks);
        Assert.False(result.Complete);
        Assert.Equal(8, result.StuckAt);
        Assert.Equal(new[] { "?", "Downloads", "file.txt" }, result.Parts);
    }

    [Fact]
    public void Chain_walk_respects_the_depth_cap_and_never_infinite_loops()
    {
        // A long but non-cyclic chain of 100 distinct directories, each pointing further up — deeper
        // than the depth cap, so the walk must stop and disclose rather than exhaust the journal.
        var childLinks = new Dictionary<long, (string Name, long? Parent)>();
        for (long i = 100; i < 200; i++)
            childLinks[i] = ($"d{i}", i + 1); // never reaches root inode 2
        var dirParent = new Dictionary<long, long>();

        var result = LinuxDeletedCollector.WalkJournalChain(2, 100, "leaf.txt", dirParent, childLinks);
        Assert.False(result.Complete);
        Assert.Contains("depth cap", result.Reason);
        Assert.Equal("?", result.Parts[0]);
    }

    [Fact]
    public void Impossible_intermediate_component_is_detected_when_a_live_file_occupies_a_directory_slot()
    {
        // Real-host bug: a live-tree match by inode number can splice in a suffix where one "directory"
        // component is actually a live FILE — that chain is structurally impossible, never "complete".
        var tmp = Path.GetTempPath();
        var fileName = "forensight-impossible-test-" + Guid.NewGuid().ToString("N");
        var filePath = Path.Combine(tmp, fileName);
        File.WriteAllText(filePath, "not a directory");
        try
        {
            Assert.True(LinuxDeletedCollector.HasImpossibleIntermediate(tmp, new[] { fileName, "leaf.txt" }));
        }
        finally { File.Delete(filePath); }
    }

    [Fact]
    public void Possible_chain_with_only_nonexistent_or_unknown_components_is_not_flagged_impossible()
    {
        var tmp = Path.GetTempPath();
        // "does-not-exist-..." is absent (not provably wrong); "?" is an unresolved marker (unprovable either way).
        Assert.False(LinuxDeletedCollector.HasImpossibleIntermediate(tmp, new[] { "does-not-exist-" + Guid.NewGuid().ToString("N"), "leaf.txt" }));
        Assert.False(LinuxDeletedCollector.HasImpossibleIntermediate("", new[] { "?", "somedir", "leaf.txt" }));
    }

    [Fact]
    public void Parses_jbd2_descriptor_tags_big_endian()
    {
        var block = new byte[4096];
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(0), 0xC03B3998); // jbd2 magic
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(4), 1);          // descriptor block type
        // tag1 @12: blocknr 100, flags 0 (→ 16-byte UUID follows)
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(12), 100);
        BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(18), 0);
        // tag2 @36 (12+8+16): blocknr 200, flags SAME_UUID|LAST_TAG (0xA → no UUID, stop)
        BinaryPrimitives.WriteUInt32BigEndian(block.AsSpan(36), 200);
        BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(42), 0x000A);

        var tags = LinuxDeletedCollector.ParseDescriptorTags(block, 4096, is64: false, csumV3: false);
        Assert.Equal(2, tags.Count);
        Assert.Equal(100, tags[0].FsBlock);
        Assert.Equal(200, tags[1].FsBlock);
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
        var facts = LinuxDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a Linux host"));
    }

    /// <summary>
    /// The elevation gate (as opposed to the OS gate above) was previously untested — only "wrong
    /// OS" was pinned, never "right OS but unprivileged". Runs the real gate on whichever host
    /// actually executes this (skips cleanly elsewhere, and if the runner happens to be root), so a
    /// real Linux CI leg exercises the genuine branch: no raw block-device handle is ever opened
    /// without elevation.
    /// </summary>
    [Fact]
    public void Ext4_tier_discloses_elevation_gate_when_unprivileged_on_real_linux_host()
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
        var facts = LinuxDeletedCollector.Collect("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(),
            e => e.Kind == FootprintKind.Elevation && e.Detail.Contains("needs root"));
    }

    // ---- synthetic-structure builders -----------------------------------------------------------

    private static void WriteInlineExtent(Span<byte> iblock, uint logical, long physical, int len)
    {
        BinaryPrimitives.WriteUInt16LittleEndian(iblock, 0xF30A);          // eh_magic
        BinaryPrimitives.WriteUInt16LittleEndian(iblock[0x02..], 1);       // eh_entries
        BinaryPrimitives.WriteUInt16LittleEndian(iblock[0x06..], 0);       // eh_depth 0
        var e = iblock[12..];
        BinaryPrimitives.WriteUInt32LittleEndian(e, logical);             // ee_block
        BinaryPrimitives.WriteUInt16LittleEndian(e[0x04..], (ushort)len);  // ee_len
        BinaryPrimitives.WriteUInt16LittleEndian(e[0x06..], (ushort)(physical >> 32)); // ee_start_hi
        BinaryPrimitives.WriteUInt32LittleEndian(e[0x08..], (uint)physical);           // ee_start_lo
    }

    private static void WriteDirEntry(Span<byte> dst, uint inode, int recLen, byte fileType, string name)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name);
        BinaryPrimitives.WriteUInt32LittleEndian(dst, inode);
        BinaryPrimitives.WriteUInt16LittleEndian(dst[4..], (ushort)recLen);
        dst[6] = (byte)nameBytes.Length;
        dst[7] = fileType;
        nameBytes.CopyTo(dst[8..]);
    }
}
