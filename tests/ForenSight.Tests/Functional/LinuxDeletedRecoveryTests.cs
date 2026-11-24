using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Linux ext4 deleted-file recovery (docs/decisions/deleted-file-recovery.md §6, the jbd2-journal tier).
/// Exercises the pure byte-parsers against synthetic ext4/jbd2 structures — the tested core, since no
/// ext4 volume exists on the macOS/Windows dev hosts (same posture as the NTFS $MFT tier). Covers the
/// superblock, the deleted inode + extent decode, directory-entry name recovery, the big-endian jbd2
/// descriptor tag walk, and the runtime-OS gate.
/// </summary>
public sealed class LinuxDeletedRecoveryTests
{
    private const string NoiseSidecar = "/nonexistent-sidecar";  // rules come from the embedded resource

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
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a Linux computer"));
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

    /// <summary>Root-cause case (plan §1, Phase 2 test 1): ext4 unlink splices a dirent out by
    /// extending the PREVIOUS entry's rec_len over it rather than zeroing it — the chain walk
    /// (ParseDirBlock) steps straight over the swallowed slot by design; the slack scan must find it.</summary>
    [Fact]
    public void Slack_scan_finds_a_dirent_the_rec_len_chain_walk_steps_over()
    {
        var block = new byte[64];
        // "live.txt" (inode 100) has rec_len=48 — stretched to swallow the freed slot after it.
        WriteDirEntry(block.AsSpan(0), inode: 100, recLen: 48, fileType: 1, name: "live.txt");
        // The unlinked entry's old bytes survive as slack inside that stretched span.
        WriteDirEntry(block.AsSpan(24), inode: 200, recLen: 16, fileType: 1, name: "secret.txt");

        var chainWalked = LinuxDeletedCollector.ParseDirBlock(block, 64);
        Assert.DoesNotContain(chainWalked, e => e.Inode == 200); // proves the chain walk misses it

        var slack = LinuxDeletedCollector.ParseDirBlockSlack(block, inodesCount: 100_000);
        Assert.Contains(slack, e => e.Inode == 200 && e.Name == "secret.txt");
    }

    [Theory]
    // (dirent file_type, recovered inode's mode, corroborates?)
    [InlineData((byte)2, (ushort)0x81A4, false)] // FT_DIR dirent for an S_IFREG inode — contradicted
    [InlineData((byte)1, (ushort)0x81A4, true)]  // FT_REG dirent for an S_IFREG inode — agrees
    [InlineData((byte)0, (ushort)0x81A4, true)]  // file_type unset — neither confirms nor rejects
    [InlineData((byte)7, (ushort)0xA1FF, true)]  // FT_SYMLINK dirent for an S_IFLNK inode — agrees
    [InlineData((byte)9, (ushort)0x81A4, false)] // not a legal EXT4_FT_* value — cannot agree with anything
    public void FileTypeCorroborates_rejects_only_a_mechanical_disagreement(byte fileType, ushort mode, bool expected)
        => Assert.Equal(expected, LinuxDeletedCollector.FileTypeCorroborates(fileType, mode));

    /// <summary>Phase 2 test 2: a candidate whose file_type says FT_DIR but the target inode is
    /// S_IFREG is rejected by the resolution step and never surfaces as a name.</summary>
    [Fact]
    public void Contradicted_slack_candidate_is_rejected_and_does_not_surface_as_a_name()
    {
        var candidates = new List<LinuxDeletedCollector.NameSighting> { new("old-dir-name", 2, null, 10u, Live: true) };
        var result = LinuxDeletedCollector.ResolveSlackCandidates(candidates, mode: 0x81A4, deleteSeq: 10u); // S_IFREG
        Assert.Equal(LinuxDeletedCollector.SlackResolution.None, result.Kind);
        Assert.Null(result.Name);
        Assert.Equal(1, result.RejectedByType);
    }

    /// <summary>Phase 2 test 3: two distinct names survive corroboration for one inode — the
    /// collision is reported, never silently resolved by picking one (plan §3.3).</summary>
    [Fact]
    public void Two_uncontradicted_slack_candidates_are_reported_ambiguous_never_picked()
    {
        // Same transaction on purpose: ambiguity is a genuine TIE at the newest sighting. Two names from
        // DIFFERENT transactions is not a collision — the newer one wins (see the inode-reuse test below).
        var candidates = new List<LinuxDeletedCollector.NameSighting>
        {
            new("first-name.txt", 1, null, 42u, Live: true),
            new("second-name.txt", 1, null, 42u, Live: true),
        };
        var result = LinuxDeletedCollector.ResolveSlackCandidates(candidates, mode: 0x81A4, deleteSeq: 42u); // both FT_REG, agrees
        Assert.Equal(LinuxDeletedCollector.SlackResolution.Ambiguous, result.Kind);
        Assert.Null(result.Name);
        Assert.Equal(new[] { "first-name.txt", "second-name.txt" }, result.Candidates);
    }

    /// <summary>The defect the 5-inode real-host ground truth caught, 2026-09-11. jbd2 is a circular log
    /// and the walk reads it in PHYSICAL order, so a stale dirent from an earlier tenant of a reused inode
    /// number can be encountered before the correct recent one. With first-wins and no transaction
    /// ordering, all five seeded files were reported as the dpkg temp files that had previously held their
    /// inode numbers — at complete_live_matched confidence. file_type cannot separate these: both tenants
    /// are regular files. Only the transaction sequence can.</summary>
    [Fact]
    public void Stale_name_from_an_earlier_tenant_of_a_reused_inode_loses_to_the_newer_sighting()
    {
        var candidates = new List<LinuxDeletedCollector.NameSighting>
        {
            new("sssd-shadowutils.dpkg-new", 1, 100L, 500u, Live: true),   // previous tenant, older transaction
            new("FORENSIGHT-PATH-DEL-L1.txt", 1, 200L, 900u, Live: true),  // the real file, newer transaction
        };
        var result = LinuxDeletedCollector.ResolveSlackCandidates(candidates, mode: 0x81A4, deleteSeq: 900u);
        Assert.Equal(LinuxDeletedCollector.SlackResolution.Single, result.Kind);
        Assert.Equal("FORENSIGHT-PATH-DEL-L1.txt", result.Name);
        Assert.Equal(200L, result.Parent);
    }

    /// <summary>The other half of the same gate: a dirent committed AFTER the transaction that recorded
    /// this inode as deleted describes the inode number's NEXT tenant, so it can never be this file's
    /// name. Rejected outright rather than reported.</summary>
    [Fact]
    public void Name_written_after_the_delete_transaction_belongs_to_the_next_tenant_and_is_rejected()
    {
        var candidates = new List<LinuxDeletedCollector.NameSighting>
        {
            new("next-tenant.txt", 1, null, 1200u, Live: true), // committed after the delete — not this file
        };
        var result = LinuxDeletedCollector.ResolveSlackCandidates(candidates, mode: 0x81A4, deleteSeq: 900u);
        Assert.Equal(LinuxDeletedCollector.SlackResolution.None, result.Kind);
        Assert.Null(result.Name);
        Assert.Equal(1, result.RejectedByType);
    }

    /// <summary>Phase 2 test 4 / plan §3.4: a fast, deterministic proxy for the real-host htree check —
    /// after real "."/".." entries (".." rec_len stretched to hide the index region, as real htree
    /// does), the rest of the block holds binary dx_root_info + (hash, block) pairs, not dirents. Every
    /// byte in that region is a control character (&lt;0x20), so ANY reinterpretation of it as a name
    /// fails IsPlausibleName — proving the slack scan does not fabricate a name out of index bytes.
    /// This does not replace the real-host run (§3.4); it is the fast half of the two-part proof.</summary>
    [Fact]
    public void Htree_root_shaped_block_does_not_fabricate_a_name_from_index_bytes()
    {
        var block = new byte[256];
        WriteDirEntry(block.AsSpan(0), inode: 50, recLen: 12, fileType: 2, name: ".");
        WriteDirEntry(block.AsSpan(12), inode: 2, recLen: (ushort)(block.Length - 12), fileType: 2, name: "..");
        for (int i = 24; i < block.Length; i++)
            block[i] = (byte)(i % 8); // dx_root_info + (hash, block) pairs: all bytes < 0x20

        var entries = LinuxDeletedCollector.ParseDirBlockSlack(block, inodesCount: 100_000);
        Assert.DoesNotContain(entries, e => e.Name != "." && e.Name != "..");
    }

    /// <summary>The directory-COMPONENT half of the inode-reuse gate. Directory inode 30 held "work" when
    /// our file was deleted (seq 900), was itself deleted, and its inode number was reused for "tmp-build"
    /// at seq 1200. Resolving components from the journal's FINAL state asserts /tmp-build/... — a wrong
    /// location at complete_journal confidence, and one HasImpossibleIntermediate cannot catch, because
    /// "tmp-build" is a perfectly real live directory. Resolved AT the delete transaction, it is "work".</summary>
    [Fact]
    public void Directory_component_is_resolved_at_the_delete_transaction_not_the_journals_final_state()
    {
        var dirCandidates = new Dictionary<long, List<LinuxDeletedCollector.NameSighting>>
        {
            [30L] = new()
            {
                new("work", 2, 2L, 900u, Live: true),        // the tenant that held inode 30 when our file was deleted
                new("tmp-build", 2, 2L, 1200u, Live: true),  // the NEXT tenant, after the delete
            },
        };
        var dirParentHistory = new Dictionary<long, List<(long Parent, uint Seq)>>
        {
            [30L] = new() { (2L, 900u), (2L, 1200u) },
        };

        var atDelete = LinuxDeletedCollector.ResolveDirectoryLinksAt(900u, dirCandidates, dirParentHistory);
        Assert.Equal("work", atDelete.Links[30L].Name);

        var atFinal = LinuxDeletedCollector.ResolveDirectoryLinksAt(1200u, dirCandidates, dirParentHistory);
        Assert.Equal("tmp-build", atFinal.Links[30L].Name);

        // End to end: the assembled path uses the component that was true at deletion time.
        var chain = LinuxDeletedCollector.WalkJournalChain(2L, 30L, "secret.txt", atDelete.Parents, atDelete.Links);
        Assert.True(chain.Complete);
        Assert.Equal(new[] { "work", "secret.txt" }, chain.Parts);
    }

    /// <summary>A component dirent that says "regular file" cannot be a path directory — mechanical inode
    /// reuse, rejected, and the walk marks the component '?' rather than asserting the name.</summary>
    [Fact]
    public void Non_directory_dirent_is_never_used_as_a_path_component()
    {
        var dirCandidates = new Dictionary<long, List<LinuxDeletedCollector.NameSighting>>
        {
            [30L] = new() { new("notes.txt", 1, 2L, 900u, Live: true) }, // FT_REG where a directory was required
        };
        var empty = new Dictionary<long, List<(long Parent, uint Seq)>>();

        var view = LinuxDeletedCollector.ResolveDirectoryLinksAt(900u, dirCandidates, empty);
        Assert.Empty(view.Links);

        var chain = LinuxDeletedCollector.WalkJournalChain(2L, 30L, "secret.txt", view.Parents, view.Links);
        Assert.False(chain.Complete);
        Assert.Equal(new[] { "?", "secret.txt" }, chain.Parts);
    }

    /// <summary>The real-host defect of 2026-09-12, reduced. Directory inode 2362245 is genuinely
    /// /home/priyanshu/fsrecov/alpha, live and journaled. A podman overlay directory that held the same
    /// inode number BEFORE it was reused left a dead 'l2' dirent in freed space, and that slack was
    /// carved out of a block podman had journaled seconds ago — so by sequence alone the stale carve
    /// looked NEWER than the truth, and the collector asserted /home/priyanshu/fsrecov/l2/... at
    /// complete confidence. A live sighting must outrank a slack one regardless of sequence.</summary>
    [Fact]
    public void Live_dirent_outranks_a_stale_slack_carve_that_sits_in_a_newer_block()
    {
        var candidates = new List<LinuxDeletedCollector.NameSighting>
        {
            new("l2", 2, 900L, 5000u, Live: false),    // dead dirent, carved from a recently journaled block
            new("alpha", 2, 2362091L, 4200u, Live: true), // the truth, linked in its directory, older block
        };
        var r = LinuxDeletedCollector.ResolveSlackCandidates(candidates, mode: 0x41ED, deleteSeq: 5000u);
        Assert.Equal(LinuxDeletedCollector.SlackResolution.Single, r.Kind);
        Assert.Equal("alpha", r.Name);
        Assert.Equal(2362091L, r.Parent);
    }

    /// <summary>The other side of that asymmetry: the post-delete sequence gate is sound for a LIVE
    /// sighting (the name was still chained after our file died, so it is the next tenant's) but NOT for
    /// slack, whose sequence only bounds the dead dirent's age from above. Applying it to slack would
    /// discard exactly the post-delete carve of the correct name that Phase 2 exists to recover.</summary>
    [Fact]
    public void Post_delete_sequence_gate_applies_to_live_sightings_only()
    {
        var live = new List<LinuxDeletedCollector.NameSighting> { new("next-tenant.txt", 1, null, 1200u, Live: true) };
        Assert.Equal(LinuxDeletedCollector.SlackResolution.None,
            LinuxDeletedCollector.ResolveSlackCandidates(live, 0x81A4, deleteSeq: 900u).Kind);

        var slack = new List<LinuxDeletedCollector.NameSighting> { new("secret.txt", 1, 50L, 1200u, Live: false) };
        var r = LinuxDeletedCollector.ResolveSlackCandidates(slack, 0x81A4, deleteSeq: 900u);
        Assert.Equal(LinuxDeletedCollector.SlackResolution.Single, r.Kind);
        Assert.Equal("secret.txt", r.Name);
    }

    /// <summary>Phase 3: the ext4 deleted-file noise rules classify OS churn and leave user files
    /// alone. Classified — never hard-excluded at collection — so a row an analyzer scores still
    /// survives DropSystemNoise, which a collection-time exclude could never permit (CLAUDE.md §2a).
    /// /usr/lib is in the list precisely because it is where an attacker plants a binary, so a
    /// deleted one must stay in facts.json rather than vanish before any analyzer sees it.</summary>
    [Theory]
    [InlineData("/var/lib/dpkg/tmp.ci/postinst", true)]
    [InlineData("/usr/share/doc/libc6/changelog.gz", true)]
    [InlineData("/usr/lib/aarch64-linux-gnu/libfoo.so.1", true)]
    [InlineData("/usr/libexec/sssd/sssd_be", true)]
    [InlineData("/var/snap/chromium/1234/cache.db", true)]
    [InlineData("/var/lib/NetworkManager/dhcp-lease", true)]
    [InlineData("/home/priyanshu/.dotnet/TelemetryStorageService/x.trn", true)]
    [InlineData("/home/priyanshu/.cache/gstreamer-1.0/registry.bin", true)]
    // The whole point of the artifact — these must never be classified away.
    [InlineData("/home/alice/Documents/report.docx", false)]
    [InlineData("/home/alice/Downloads/payload.sh", false)]
    [InlineData("/tmp/staged-exfil.tar", false)]
    [InlineData("/usr/bin/sudo", false)]
    [InlineData("/opt/custom-app/run.sh", false)]
    [InlineData("/var/lib/docker/overlay2/abc/diff/root/webshell.php", false)]
    public void Ext4_deleted_noise_rules_classify_os_churn_and_spare_user_files(string fullPath, bool expectNoise)
    {
        var fact = new Fact("crossplatform.deletedfiles", "ext4 Journal (Deleted)",
            FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["full_path"] = fullPath }, null);

        var classified = NoiseClassifier.Classify(new[] { fact }, HostOs.Linux, null, NoiseSidecar, new FootprintLog()).Single();
        bool tagged = classified.Fields.TryGetValue("noise_class", out var v) && !string.IsNullOrWhiteSpace(v);
        Assert.Equal(expectNoise, tagged);
    }

    /// <summary>The rules are scoped to this sub-artifact, so they cannot thin another module's view
    /// of the same directory — /usr/share means something different to a hash sweep than to a
    /// deleted-record walk.</summary>
    [Fact]
    public void Ext4_deleted_noise_rules_do_not_leak_into_other_sub_artifacts()
    {
        var other = new Fact("crossplatform.contentextraction", "Document Content",
            FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["full_path"] = "/usr/share/doc/libc6/changelog.gz" }, null);

        var classified = NoiseClassifier.Classify(new[] { other }, HostOs.Linux, null, NoiseSidecar, new FootprintLog()).Single();
        Assert.False(classified.Fields.ContainsKey("noise_class")
            && !string.IsNullOrWhiteSpace(classified.Fields["noise_class"]));
    }

    // ---- L5-R1: path_confidence=none is hard-excluded and folded into one summary fact -----------
    // RecoverFromJournal (the orchestration loop that decides this) is private and needs a real raw
    // block device, so these test the exact PURE functions that loop calls to categorize a dropped
    // inode and to build the one consolidated fact — the enforcement site, not a re-implementation.

    [Theory]
    [InlineData(0x4000, "directory")]  // S_IFDIR
    [InlineData(0xA000, "symlink")]    // S_IFLNK
    [InlineData(0x8000, "file")]       // S_IFREG
    [InlineData(0x1000, "file")]       // FIFO — neither directory nor symlink, buckets as "file"
    public void CategorizeForUnnamedDeletionSummary_buckets_by_the_recovered_inodes_own_mode(int modeBits, string expected)
    {
        var inode = new LinuxDeletedCollector.Ext4Inode { Mode = (ushort)modeBits };
        Assert.Equal(expected, LinuxDeletedCollector.CategorizeForUnnamedDeletionSummary(inode));
    }

    [Fact]
    public void BuildUnnamedDeletionSummaryFact_carries_the_dropped_counts_and_deletion_window()
    {
        var earliest = (uint)DateTimeOffset.Parse("2026-09-01T00:00:00Z").ToUnixTimeSeconds();
        var latest = (uint)DateTimeOffset.Parse("2026-09-10T00:00:00Z").ToUnixTimeSeconds();

        var fact = LinuxDeletedCollector.BuildUnnamedDeletionSummaryFact(
            "crossplatform.deletedfiles", droppedInodeCount: 4189, earliestDtime: earliest, latestDtime: latest,
            directoriesDeleted: 100, filesDeleted: 3136, symlinksDeleted: 953);

        Assert.Equal("crossplatform.deletedfiles", fact.ModuleId);
        Assert.Equal("ext4 Journal (Deleted)", fact.SubArtifact);
        Assert.Equal(FactClassification.SystemContextMetric, fact.Classification);
        Assert.Null(fact.Severity); // collectors never score (CLAUDE.md §4C)
        Assert.Equal("bulk_deletion_unnamed", fact.Fields["summary_type"]);
        Assert.Equal("4189", fact.Fields["dropped_inode_count"]);
        Assert.Equal("100", fact.Fields["directories_deleted"]);
        Assert.Equal("3136", fact.Fields["files_deleted"]);
        Assert.Equal("953", fact.Fields["symlinks_deleted"]);
        Assert.StartsWith("2026-09-01", fact.Fields["earliest_deleted_time_utc"]);
        Assert.StartsWith("2026-09-10", fact.Fields["latest_deleted_time_utc"]);
    }

    [Fact]
    public void BuildUnnamedDeletionSummaryFact_reports_no_deletion_window_when_no_dtime_was_ever_seen()
    {
        var fact = LinuxDeletedCollector.BuildUnnamedDeletionSummaryFact(
            "crossplatform.deletedfiles", droppedInodeCount: 3, earliestDtime: null, latestDtime: null,
            directoriesDeleted: 0, filesDeleted: 3, symlinksDeleted: 0);

        Assert.Null(fact.Fields["earliest_deleted_time_utc"]);
        Assert.Null(fact.Fields["latest_deleted_time_utc"]);
    }

    // ---- L-DPKG-STAGING: dpkg atomic-write staging/control name + nearby transaction ---------------

    [Theory]
    [InlineData("pam.dpkg-tmp", true)]
    [InlineData("libgcrypt.so.20.7.0.dpkg-new", true)]
    [InlineData("postinst", false)] // no leading dot -- not dpkg-deb's own control-member NAME shape
    [InlineData("pam.postinst", true)]
    [InlineData("pam.md5sums", true)]
    [InlineData("secret.txt", false)]
    [InlineData(null, false)]
    public void IsDpkgStagingOrControlName_recognizes_dpkgs_own_naming(string? name, bool expected)
    {
        Assert.Equal(expected, LinuxDeletedCollector.IsDpkgStagingOrControlName(name));
    }

    [Fact]
    public void HasNearbyDpkgTransaction_true_within_120s_false_outside_it()
    {
        var txn = new[] { DateTimeOffset.Parse("2026-09-06T08:31:00Z") };
        var dtimeInside = (uint)DateTimeOffset.Parse("2026-09-06T08:32:30Z").ToUnixTimeSeconds();  // 90s away
        var dtimeOutside = (uint)DateTimeOffset.Parse("2026-09-06T08:35:00Z").ToUnixTimeSeconds();  // 240s away

        Assert.True(LinuxDeletedCollector.HasNearbyDpkgTransaction(txn, dtimeInside));
        Assert.False(LinuxDeletedCollector.HasNearbyDpkgTransaction(txn, dtimeOutside));
    }

    [Fact]
    public void HasNearbyDpkgTransaction_false_when_no_transactions_or_no_dtime()
    {
        Assert.False(LinuxDeletedCollector.HasNearbyDpkgTransaction(Array.Empty<DateTimeOffset>(), 123));
        Assert.False(LinuxDeletedCollector.HasNearbyDpkgTransaction(new[] { DateTimeOffset.UtcNow }, 0));
    }

    // ---- L-DEL-BURST: a chain of >=20 name_only rows with gaps <=5s collapses; a shorter run does not

    private static Fact NameOnlyFact(string name, DateTimeOffset deletedUtc, bool isDirectory = false) =>
        new("crossplatform.deletedfiles", "ext4 Journal (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = name,
                ["path_confidence"] = "name_only",
                ["deleted_time_utc"] = deletedUtc.ToString("O"),
                ["is_directory"] = isDirectory ? "true" : "false",
            });

    [Fact]
    public void AggregateDeletionBursts_collapses_a_chain_of_20_or_more_into_one_row()
    {
        var start = DateTimeOffset.Parse("2026-09-11T22:47:00Z");
        var facts = new List<Fact>();
        for (var i = 0; i < 20; i++)
            facts.Add(NameOnlyFact($"h{i}.txt", start.AddSeconds(i * 2))); // 2s gaps, well under the 5s cap

        var result = LinuxDeletedCollector.AggregateDeletionBursts(facts, "crossplatform.deletedfiles", out var absorbed, out var rows);

        Assert.Equal(20, absorbed);
        Assert.Equal(1, rows);
        var summary = Assert.Single(result);
        Assert.Equal("deletion_burst", summary.Fields["summary_type"]);
        Assert.Equal("20", summary.Fields["count"]);
        Assert.Equal(20, summary.Fields["names"]!.Split("; ").Length);
    }

    [Fact]
    public void AggregateDeletionBursts_leaves_a_run_shorter_than_20_untouched()
    {
        var start = DateTimeOffset.Parse("2026-09-11T22:47:00Z");
        var facts = new List<Fact>();
        for (var i = 0; i < 5; i++)
            facts.Add(NameOnlyFact($"f{i}.txt", start.AddSeconds(i)));

        var result = LinuxDeletedCollector.AggregateDeletionBursts(facts, "crossplatform.deletedfiles", out var absorbed, out var rows);

        Assert.Equal(0, absorbed);
        Assert.Equal(0, rows);
        Assert.Same(facts, result);
    }

    [Fact]
    public void AggregateDeletionBursts_does_not_chain_across_a_gap_over_5_seconds()
    {
        var start = DateTimeOffset.Parse("2026-09-11T22:47:00Z");
        var facts = new List<Fact>();
        for (var i = 0; i < 20; i++)
            facts.Add(NameOnlyFact($"g{i}.txt", start.AddSeconds(i * 2)));
        // A 21st name arriving 60s after the last one starts a NEW (too-short) chain, not an extension.
        facts.Add(NameOnlyFact("gz.txt", start.AddSeconds(19 * 2 + 60)));

        var result = LinuxDeletedCollector.AggregateDeletionBursts(facts, "crossplatform.deletedfiles", out var absorbed, out var rows);

        Assert.Equal(20, absorbed);
        Assert.Equal(1, rows);
        Assert.Contains(result, f => f.Fields.GetValueOrDefault("file_name") == "gz.txt"); // the singleton survives on its own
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
