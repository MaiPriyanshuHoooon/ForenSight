using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// macOS APFS deleted-file recovery (docs/gateways/deleted-file-recovery.md §6, the snapshot tier).
/// Pure-parser tests against synthetic APFS structures — the tested core, since raw-reading the live
/// encrypted APFS system disk on the dev host isn't safe/possible (same posture as the $MFT and ext4
/// tiers). Offsets pinned to Apple's apfs layout. Covers the container superblock, volume superblock
/// (name/counts/tree oids), the B-tree leaf-entry iterator, snapshot-metadata decode, and the OS gate.
/// </summary>
public sealed class MacDeletedRecoveryTests
{
    [Fact]
    public void Parses_apfs_container_superblock()
    {
        var b = new byte[4096];
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), 0x4253584E); // 'NXSB'
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x24), 4096);       // block size
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x60), 42);         // next xid
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xA0), 300);        // omap oid
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB8), 1026);       // fs oid[0]

        var nx = MacDeletedCollector.ParseContainerSuperblock(b);
        Assert.NotNull(nx);
        Assert.Equal(4096, nx!.Value.BlockSize);
        Assert.Equal(300, nx.Value.OmapOid);
        Assert.Equal(1026, nx.Value.FsOid0);
        Assert.Equal(42, nx.Value.NextXid);
    }

    [Fact]
    public void Rejects_non_apfs_container() =>
        Assert.Null(MacDeletedCollector.ParseContainerSuperblock(new byte[4096]));

    [Fact]
    public void Parses_apfs_volume_superblock_name_and_counts()
    {
        var b = new byte[4096];
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(0x20), 0x42535041); // 'APSB'
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x88), 555);        // root tree oid
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0x98), 777);        // snap meta tree oid
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xB8), 1234);       // num files
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xC0), 56);         // num directories
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(0xD8), 3);          // num snapshots
        Encoding.UTF8.GetBytes("Macintosh HD\0").CopyTo(b.AsSpan(0x2C0));     // volname

        var v = MacDeletedCollector.ParseVolumeSuperblock(b);
        Assert.NotNull(v);
        Assert.Equal("Macintosh HD", v!.Value.Name);
        Assert.Equal(1234, v.Value.NumFiles);
        Assert.Equal(56, v.Value.NumDirectories);
        Assert.Equal(3, v.Value.NumSnapshots);
        Assert.Equal(777, v.Value.SnapMetaTreeOid);
        Assert.Equal(555, v.Value.RootTreeOid);
    }

    [Fact]
    public void Iterates_btree_leaf_entries()
    {
        const int blockSize = 4096;
        var node = new byte[blockSize];
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x20), 0x3);  // flags: ROOT|LEAF
        BinaryPrimitives.WriteUInt32LittleEndian(node.AsSpan(0x24), 1);    // nkeys
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x28), 0);    // table_space.off
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x2A), 8);    // table_space.len (one kvloc)

        // TOC kvloc @0x38: key at keyArea+0 (len 16), value at (end-40)-16 (len 16).
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x38), 0);    // k.off
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x3A), 16);   // k.len
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x3C), 16);   // v.off (from value-area end)
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x3E), 16);   // v.len

        int keyAreaStart = 0x38 + 0 + 8; // 0x40
        BinaryPrimitives.WriteUInt64LittleEndian(node.AsSpan(keyAreaStart), 1026);      // omap key oid
        int valAreaEnd = blockSize - 40;
        int valPos = valAreaEnd - 16;
        BinaryPrimitives.WriteUInt64LittleEndian(node.AsSpan(valPos + 8), 9001);        // omap_val.paddr

        var entries = MacDeletedCollector.ParseBTreeLeafEntries(node, blockSize);
        Assert.Single(entries);
        Assert.Equal(1026UL, BinaryPrimitives.ReadUInt64LittleEndian(entries[0].Key));
        Assert.Equal(9001UL, BinaryPrimitives.ReadUInt64LittleEndian(entries[0].Val.AsSpan(8)));
    }

    [Fact]
    public void Non_leaf_node_yields_nothing()
    {
        var node = new byte[4096];
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x20), 0x1); // ROOT only, not LEAF
        BinaryPrimitives.WriteUInt32LittleEndian(node.AsSpan(0x24), 5);
        Assert.Empty(MacDeletedCollector.ParseBTreeLeafEntries(node, 4096));
    }

    [Fact]
    public void Parses_snapshot_metadata_name()
    {
        var val = new byte[0x2E + 8];
        BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x08), 9001);                       // sblock_oid
        BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x10), 1_700_000_000_000_000_000); // create ns
        BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x18), 1_700_000_100_000_000_000); // change ns
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x2C), 4);                          // name_len
        Encoding.UTF8.GetBytes("snap").CopyTo(val.AsSpan(0x2E));

        var snap = MacDeletedCollector.ParseSnapMetadata(val);
        Assert.NotNull(snap);
        Assert.Equal("snap", snap!.Value.Name);
        Assert.Equal(9001, snap.Value.SblockOid);
        Assert.True(snap.Value.Create!.Value.Year >= 2023);
    }

    /// <summary>
    /// KNOWN CEILING (docs/RESUME-HERE.md; class doc "single-LEAF trees ... multi-LEVEL B-tree
    /// descent ... is the next refinement"): <see cref="MacDeletedCollector.ResolveViaOmap"/>
    /// resolves an object id by reading the omap's root node straight as a leaf via
    /// <see cref="MacDeletedCollector.ParseFixedKvLeaf"/> — there is no index-node descent. On a
    /// multi-level (non-leaf) object map this must yield nothing (→ ResolveViaOmap returns 0,
    /// disclosed, not a crash or garbage read), the same posture already pinned for the
    /// variable-KV FS-tree leaf reader by <see cref="Non_leaf_node_yields_nothing"/>.
    /// </summary>
    [Fact]
    public void Non_leaf_fixed_kv_omap_node_yields_nothing()
    {
        var node = new byte[4096];
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x20), 0x1); // ROOT only, not LEAF/FIXED
        BinaryPrimitives.WriteUInt32LittleEndian(node.AsSpan(0x24), 5);
        Assert.Empty(MacDeletedCollector.ParseFixedKvLeaf(node, 4096, 16, 16));
    }

    [Fact]
    public void Iterates_fixed_kv_omap_leaf()
    {
        // Object maps use FIXED_KV_SIZE nodes (flags 0x7 = ROOT|LEAF|FIXED): 4-byte TOC, 16-byte key
        // (oid+xid), 16-byte value (flags+size+paddr). This is the layout confirmed on a real image.
        const int bs = 4096;
        var node = new byte[bs];
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x20), 0x7);
        BinaryPrimitives.WriteUInt32LittleEndian(node.AsSpan(0x24), 1);   // nkeys
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x28), 0);   // toc off
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x2A), 4);   // toc len (one kvoff)
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x38), 0);   // kvoff.k
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x3A), 16);  // kvoff.v (from value-area end)
        int keyAreaStart = 0x38 + 4;
        BinaryPrimitives.WriteUInt64LittleEndian(node.AsSpan(keyAreaStart), 1026); // omap key oid
        int valPos = (bs - 40) - 16;
        BinaryPrimitives.WriteUInt64LittleEndian(node.AsSpan(valPos + 8), 175);    // omap_val.paddr

        var entries = MacDeletedCollector.ParseFixedKvLeaf(node, bs, 16, 16);
        Assert.Single(entries);
        Assert.Equal(1026UL, BinaryPrimitives.ReadUInt64LittleEndian(entries[0].Key));
        Assert.Equal(175UL, BinaryPrimitives.ReadUInt64LittleEndian(entries[0].Val.AsSpan(8)));
    }

    [Fact]
    public void Builds_files_from_fs_leaf_with_dir_rec_and_inode()
    {
        // Mirrors the real hdiutil-image layout: INODE(root=2,dir) + DIR_REC(parent=2,"alpha.txt"→16)
        // + INODE(16,file). The walker must reconstruct "/alpha.txt".
        var rootInode = new byte[0x40]; BinaryPrimitives.WriteUInt16LittleEndian(rootInode.AsSpan(0x30), 0x4000); // dir
        var fileInode = new byte[0x40]; BinaryPrimitives.WriteUInt16LittleEndian(fileInode.AsSpan(0x30), 0x8000); // file

        var node = BuildVariableLeaf(new[]
        {
            (JKey(3, 2), rootInode),                        // INODE root dir (inode 2)
            (DirRecKey(2, "alpha.txt"), DrecVal(16)),       // DIR_REC parent=2 name=alpha.txt child=16
            (JKey(3, 16), fileInode),                       // INODE file (inode 16)
        }, 4096);

        var files = MacDeletedCollector.BuildFilesFromLeaf(node, 4096);
        Assert.True(files.ContainsKey("/alpha.txt"), "expected /alpha.txt reconstructed from DIR_REC + INODE");
        Assert.Equal("alpha.txt", files["/alpha.txt"].Name);
        Assert.False(files["/alpha.txt"].IsDir);
    }

    [Fact]
    public async Task Returns_empty_off_macos()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "/dev/disk-irrelevant",
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
        };
        var facts = await MacDeletedCollector.CollectAsync("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a macOS host"));
    }

    /// <summary>Priority 3: the OS gate is unconditional — opting in to the FileVault mount tier
    /// must not bypass it. Runs on every host (the gate fires identically regardless of platform).</summary>
    [Fact]
    public async Task Recover_filevault_snapshots_optin_does_not_bypass_the_non_macos_gate()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "/dev/disk-irrelevant",
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Linux,
            RecoverFileVaultSnapshotsOptIn = true,
        };
        var facts = await MacDeletedCollector.CollectAsync("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("not a macOS host"));
    }

    /// <summary>
    /// The elevation gate (as opposed to the OS gate above) was previously untested — only "wrong
    /// OS" was pinned, never "right OS but unprivileged". This dev/CI host actually runs macOS
    /// unprivileged, so unlike the Windows/Linux siblings' guarded counterparts, this one is
    /// expected to genuinely execute here (not just on some other runner): no raw APFS device
    /// handle is ever opened without elevation.
    /// </summary>
    [Fact]
    public async Task Apfs_tier_discloses_elevation_gate_when_unprivileged_on_real_macos_host()
    {
        if (!OperatingSystem.IsMacOS() || Environment.IsPrivilegedProcess)
            return;

        var ctx = new CollectionContext
        {
            TargetPath = "/dev/disk-irrelevant",
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };
        var facts = await MacDeletedCollector.CollectAsync("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(),
            e => e.Kind == FootprintKind.Elevation && e.Detail.Contains("needs root"));
    }

    /// <summary>Priority 3: same elevation gate, with the mount opt-in flag ON — proves the flag
    /// cannot bypass elevation either. Skips cleanly off real-macOS/when-privileged, same as its sibling.</summary>
    [Fact]
    public async Task Recover_filevault_snapshots_optin_does_not_bypass_the_elevation_gate_when_unprivileged_on_real_macos_host()
    {
        if (!OperatingSystem.IsMacOS() || Environment.IsPrivilegedProcess)
            return;

        var ctx = new CollectionContext
        {
            TargetPath = "/dev/disk-irrelevant",
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
            RecoverFileVaultSnapshotsOptIn = true,
        };
        var facts = await MacDeletedCollector.CollectAsync("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(),
            e => e.Kind == FootprintKind.Elevation && e.Detail.Contains("needs root"));
    }

    /// <summary>Real-host check for Q1's folder→device resolve: `diskutil info` needs no elevation,
    /// so this runs against the actual dev volume regardless of privilege — a genuine end-to-end
    /// verification of the diskutil parse/walk-up, not just the synthetic ParseDiskutilInfo unit.</summary>
    [Fact]
    public async Task ResolveTargetAsync_resolves_a_real_directory_target_on_real_macos_host()
    {
        if (!OperatingSystem.IsMacOS())
            return;

        var ctx = new CollectionContext
        {
            TargetPath = System.IO.Path.GetTempPath(),
            OutputDirectory = System.IO.Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };
        var resolved = await MacDeletedCollector.ResolveTargetAsync("crossplatform.deletedfiles", ctx, CancellationToken.None);
        Assert.NotNull(resolved);
        Assert.StartsWith("/dev/", resolved!.Value.RawDevice);
        Assert.NotNull(resolved.Value.MountPoint);
    }

    // §11 amendment: the FDA probe's one non-negotiable contract is "never throws, regardless of
    // host/grant state" — a probe that can blow up would take the whole mount tier down with it.
    [Fact]
    public void ProbeFullDiskAccess_never_throws()
    {
        var result = Record.Exception(() => MacDeletedCollector.ProbeFullDiskAccess());
        Assert.Null(result);
    }

    [Fact]
    public void ProbeFullDiskAccess_is_null_off_macos()
    {
        if (OperatingSystem.IsMacOS())
            return;
        Assert.Null(MacDeletedCollector.ProbeFullDiskAccess());
    }

    // ---- Gateway #11 amendment: pure parsers for the folder-resolve + mount tier ------------------

    [Fact]
    public void ParseDiskutilInfo_reads_container_volname_and_mountpoint()
    {
        const string output = """
           Device Node:               /dev/disk3s5
           Part of Whole:             disk3

           Volume Name:               Data
           Mounted:                   Yes
           Mount Point:               /System/Volumes/Data

           APFS Container:            disk3
        """;

        var info = MacDeletedCollector.ParseDiskutilInfo(output);
        Assert.Equal("disk3", info.ContainerRef);
        Assert.Equal("Data", info.VolumeName);
        Assert.Equal("/System/Volumes/Data", info.MountPoint);
    }

    [Fact]
    public void ParseDiskutilInfo_treats_not_mounted_as_no_mountpoint()
    {
        const string output = """
           Part of Whole:             disk3
           Mount Point:               Not Mounted
        """;

        Assert.Null(MacDeletedCollector.ParseDiskutilInfo(output).MountPoint);
    }

    [Fact]
    public void ParseTmutilListLocalSnapshots_strips_header_line()
    {
        const string output = "Snapshots for disk /:\ncom.apple.TimeMachine.2026-08-05-120000.local\n";
        var snaps = MacDeletedCollector.ParseTmutilListLocalSnapshots(output);
        Assert.Single(snaps);
        Assert.Equal("com.apple.TimeMachine.2026-08-05-120000.local", snaps[0]);
    }

    [Fact]
    public void ParseTmutilListLocalSnapshots_empty_when_no_snapshots()
    {
        Assert.Empty(MacDeletedCollector.ParseTmutilListLocalSnapshots("Snapshots for disk /:\n"));
    }

    [Fact]
    public void ParseTmutilListLocalSnapshots_empty_input_yields_empty()
    {
        Assert.Empty(MacDeletedCollector.ParseTmutilListLocalSnapshots(""));
    }

    [Fact]
    public void ParseTmutilListLocalSnapshots_ignores_blank_lines_and_keeps_multiple_entries()
    {
        // Malformed/noisy real-world shape: stray blank lines, trailing whitespace, no final
        // newline consistency — every non-header, non-empty line must still surface as a snapshot.
        const string output = "Snapshots for disk /:\n\ncom.apple.TimeMachine.2026-08-01-000000.local\n   \n" +
                               "com.apple.TimeMachine.2026-08-05-120000.local  \n";
        var snaps = MacDeletedCollector.ParseTmutilListLocalSnapshots(output);
        Assert.Equal(new[]
        {
            "com.apple.TimeMachine.2026-08-01-000000.local",
            "com.apple.TimeMachine.2026-08-05-120000.local",
        }, snaps);
    }

    [Fact]
    public void ParseTmutilListLocalSnapshots_garbage_input_never_throws()
    {
        // The parser has no obligation to filter binary noise — only "never throw, never treat the
        // header line as a snapshot name" — so a NUL-laden line legitimately still counts as a name.
        var snaps = MacDeletedCollector.ParseTmutilListLocalSnapshots("\0\0\0garbage\r\r\nnot-a-header-line\n");
        Assert.Equal(new[] { "\0\0\0garbage", "not-a-header-line" }, snaps);
    }

    [Fact]
    public void ParseDiskutilInfo_empty_input_yields_all_null()
    {
        var info = MacDeletedCollector.ParseDiskutilInfo("");
        Assert.Null(info.ContainerRef);
        Assert.Null(info.VolumeName);
        Assert.Null(info.MountPoint);
    }

    [Fact]
    public void ParseDiskutilInfo_malformed_lines_without_colons_are_ignored_not_thrown()
    {
        const string output = "this is not a field at all\n===\nrandom garbage: : :\nDevice Node               /dev/disk3s5 (no colon)\n";
        var info = MacDeletedCollector.ParseDiskutilInfo(output);
        Assert.Null(info.ContainerRef);
        Assert.Null(info.VolumeName);
        Assert.Null(info.MountPoint);
    }

    [Fact]
    public void ParseDiskutilInfo_falls_back_to_part_of_whole_when_container_reference_absent()
    {
        // A volume disk's `diskutil info` shows "Part of Whole", not "APFS Container Reference"
        // (that label is specific to the container device's own `diskutil info`) — the parser
        // must still resolve a usable container id from whichever field is present.
        const string output = """
           Part of Whole:             disk3
           Volume Name:               (null)
        """;
        var info = MacDeletedCollector.ParseDiskutilInfo(output);
        Assert.Equal("disk3", info.ContainerRef);
    }

    [Fact]
    public void ParseDiskutilInfo_missing_mount_point_field_entirely_yields_null_mountpoint()
    {
        const string output = """
           Part of Whole:             disk3
           Volume Name:               Data
        """;
        Assert.Null(MacDeletedCollector.ParseDiskutilInfo(output).MountPoint);
    }

    // ---- Priority 1: the evidence-integrity property — StillLive must never fabricate a deletion ---

    [Fact]
    public void StillLive_true_when_a_live_file_exists_at_the_path()
    {
        var dir = Path.Combine(Path.GetTempPath(), "forensight-stilllive-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var file = Path.Combine(dir, "still-here.txt");
        File.WriteAllText(file, "x");
        try { Assert.True(MacDeletedCollector.StillLive(file)); }
        finally { Directory.Delete(dir, recursive: true); }
    }

    [Fact]
    public void StillLive_false_when_nothing_exists_at_the_path_the_genuinely_deleted_case()
    {
        var dir = Path.Combine(Path.GetTempPath(), "forensight-stilllive-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try { Assert.False(MacDeletedCollector.StillLive(Path.Combine(dir, "never-existed.txt"))); }
        finally { Directory.Delete(dir, recursive: true); }
    }

    /// <summary>
    /// Pins the type-change case called out in the amendment fix: a snapshot can hold a FILE at a
    /// path that the live tree now has as a DIRECTORY (the name was reused). StillLive must say
    /// "still live" either way — it asks "does ANYTHING live here", not "is the ORIGINAL type still
    /// here" — so this can never be misreported as a recoverable deleted FILE.
    /// </summary>
    [Fact]
    public void StillLive_true_when_live_path_is_now_a_directory_the_type_change_case()
    {
        var dir = Path.Combine(Path.GetTempPath(), "forensight-stilllive-" + Guid.NewGuid().ToString("N"));
        var reusedPath = Path.Combine(dir, "reused-name");
        Directory.CreateDirectory(reusedPath); // live: a DIRECTORY now occupies this path
        try { Assert.True(MacDeletedCollector.StillLive(reusedPath)); }
        finally { Directory.Delete(dir, recursive: true); }
    }

    /// <summary>
    /// THE headline evidence-integrity regression test (docs/gateways/deleted-file-recovery-
    /// filevault-amendment.md's approved fix): the OLD implementation materialized the entire live
    /// tree into a <c>HashSet</c> via <c>Directory.EnumerateFileSystemEntries(..., AllDirectories)</c>,
    /// whose default <c>IgnoreInaccessible = true</c> silently SKIPS an unenumerable subtree rather
    /// than throwing — so a file that genuinely still exists under a permission-blocked directory
    /// (the same shape as a macOS TCC-protected folder blocking directory *listing* while still
    /// allowing a direct stat-by-exact-path) never made it into that set, and was reported as a
    /// fabricated "deleted file". <see cref="MacDeletedCollector.StillLive"/> asks about the EXACT
    /// path directly instead of consulting a pre-built set, so it must say "still live" here.
    /// Skipped on Windows: its ACL model doesn't reproduce the POSIX "execute without read"
    /// directory-permission asymmetry this test exploits.
    /// </summary>
    [Fact]
    public void StillLive_never_fabricates_a_deletion_for_a_file_under_an_unenumerable_subtree()
    {
        if (OperatingSystem.IsWindows())
            return; // Windows ACLs don't reproduce this POSIX permission asymmetry — nothing to assert there.
        if (TestElevation.IsRoot)
            return; // root's CAP_DAC_READ_SEARCH lists the execute-only dir anyway — premise gone, not a failure.

        var root = Path.Combine(Path.GetTempPath(), "forensight-stilllive-" + Guid.NewGuid().ToString("N"));
        var blocked = Path.Combine(root, "blocked");
        Directory.CreateDirectory(blocked);
        var securedFile = Path.Combine(blocked, "secret.txt");
        File.WriteAllText(securedFile, "still here, just not listable");

        try
        {
            // Execute-only: permission to TRAVERSE into a known child path, but NOT to list
            // (readdir) the directory's contents — the exact asymmetry a TCC-style block exhibits.
            File.SetUnixFileMode(blocked, UnixFileMode.UserExecute);

            // Confirm the premise this test relies on: a recursive enumeration from an ancestor
            // genuinely cannot see the file — on this real host it aborts the walk outright with
            // UnauthorizedAccessException (rather than silently skipping just that subtree), which
            // is exactly why the OLD production code wrapped its whole walk in a catch-and-keep-
            // partial-results block. Either way (silent skip or caught abort) the file never makes
            // it into a materialized "live" set — that shared failure mode is the bug StillLive fixes.
            var enumerated = new HashSet<string>(StringComparer.Ordinal);
            try
            {
                foreach (var entry in Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories))
                    enumerated.Add(entry);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* matches the old code's catch */ }
            Assert.DoesNotContain(securedFile, enumerated);

            // StillLive, asked directly about the exact path, must NOT be fooled the same way.
            Assert.True(MacDeletedCollector.StillLive(securedFile),
                "a file under an unenumerable-but-traversable directory must be reported as still live " +
                "(under-reporting is acceptable; a fabricated deletion is not).");
        }
        finally
        {
            File.SetUnixFileMode(blocked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(root, recursive: true);
        }
    }

    // ---- Priority 3: RunMountTierAsync gating/ordering (§10 Q3/Q6, LOCKED) --------------------------
    // Called directly (internal seam) rather than through CollectAsync: the elevation gate at the
    // top of CollectAsync makes RunMountTierAsync unreachable via the public entry point on any
    // unprivileged test host, but the gating/ordering rules under test here are unconditional pure
    // decisions that don't themselves need root — testing them in isolation is the honest option,
    // not a contortion around it.

    private static CollectionContext MountTierContext(string outputDir, bool optIn) => new()
    {
        TargetPath = "/irrelevant-for-these-gating-checks",
        OutputDirectory = outputDir,
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.MacOS,
        RecoverFileVaultSnapshotsOptIn = optIn,
    };

    [Fact]
    public async Task RunMountTierAsync_flag_off_never_attempts_anything()
    {
        var ctx = MountTierContext(Path.GetTempPath(), optIn: false);
        var resolved = new MacDeletedCollector.ResolvedTarget("/dev/disk-irrelevant", "/irrelevant-mountpoint", "Irrelevant");

        var facts = await MacDeletedCollector.RunMountTierAsync("crossplatform.deletedfiles", ctx, resolved, new List<Fact>(), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("NOT run") && e.Detail.Contains("--recover-filevault-snapshots"));
    }

    [Fact]
    public async Task RunMountTierAsync_skips_when_the_cheaper_raw_tier_already_recovered_something()
    {
        // LOCKED ordering (Q6): the mount tier only reaches for the more invasive mechanism once
        // the zero-footprint raw path has already proven insufficient.
        var ctx = MountTierContext(Path.GetTempPath(), optIn: true);
        var resolved = new MacDeletedCollector.ResolvedTarget("/dev/disk-irrelevant", "/irrelevant-mountpoint", "Irrelevant");
        var rawFacts = new List<Fact>
        {
            new("crossplatform.deletedfiles", "APFS Snapshot (Deleted)", FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = "/already/recovered.txt" }),
        };

        var facts = await MacDeletedCollector.RunMountTierAsync("crossplatform.deletedfiles", ctx, resolved, rawFacts, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("SKIPPED") && e.Detail.Contains("raw tier already recovered"));
    }

    [Fact]
    public async Task RunMountTierAsync_skips_when_no_live_mountpoint_is_known()
    {
        // A raw-device/image target (never resolved via a folder) has no live mount point to
        // mount a snapshot alongside — there is nothing to diff against.
        var ctx = MountTierContext(Path.GetTempPath(), optIn: true);
        var resolved = new MacDeletedCollector.ResolvedTarget("/dev/disk-irrelevant", MountPoint: null, VolumeName: null);

        var facts = await MacDeletedCollector.RunMountTierAsync("crossplatform.deletedfiles", ctx, resolved, new List<Fact>(), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("SKIPPED") && e.Detail.Contains("no live mount point is known"));
    }

    /// <summary>
    /// Q5's "unlocked but no local snapshots" message, reached via the NATURAL degrade of
    /// <c>fdesetup</c>/<c>tmutil</c> being absent at their hardcoded absolute paths — real,
    /// deterministic, zero-risk on any non-macOS host (no process is ever actually spawned; the
    /// binary-not-found guard in <c>SafeRunAsync</c> short-circuits first). Skipped on real macOS:
    /// this dev/CI host's own local-snapshot state is unknowable and, if any local snapshots DO
    /// exist, this call would proceed into the mount loop and invoke the REAL <c>mount_apfs</c> —
    /// which the test-engineering constraints for this gateway explicitly forbid regardless of
    /// elevation. The Locked and "ran against N snapshots" messages are the two Q5 outcomes this
    /// suite genuinely cannot reach without a real macOS host with a real FileVault-locked volume /
    /// real local Time Machine snapshots present — out of scope for a deterministic CI test given
    /// this module's current design (no seam to substitute canned diskutil/tmutil/fdesetup output).
    /// </summary>
    [Fact]
    public async Task RunMountTierAsync_reports_unlocked_no_snapshots_when_tmutil_and_fdesetup_are_absent()
    {
        if (OperatingSystem.IsMacOS())
            return; // see remarks: this host's real snapshot state is unknowable and mount_apfs must never be risked.

        var ctx = MountTierContext(Path.GetTempPath(), optIn: true);
        var resolved = new MacDeletedCollector.ResolvedTarget("/dev/disk-irrelevant", "/some/mountpoint", "SomeVolume");

        var facts = await MacDeletedCollector.RunMountTierAsync("crossplatform.deletedfiles", ctx, resolved, new List<Fact>(), CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("unlocked but has NO local Time Machine snapshots"));
    }

    // ---- F3/F10: DiffSnapshotsAgainstLive (raw-tier diff, pure — no device I/O) ---------------------

    [Fact]
    public void DiffSnapshotsAgainstLive_refuses_the_diff_when_the_live_set_is_empty()
    {
        // F3: an empty `live` set (e.g. a multi-level B-tree root this pass doesn't descend) must NOT
        // be read as "every snapshot path was deleted" — the diff must be skipped outright.
        var live = new Dictionary<string, MacDeletedCollector.FsFile>(StringComparer.Ordinal); // EMPTY
        var snapshotFiles = new Dictionary<string, MacDeletedCollector.FsFile>(StringComparer.Ordinal)
        {
            ["/Users/x/document.txt"] = new(16, "/Users/x/document.txt", "document.txt", 0x8000, 0, 0, 0, 0, new(), false),
        };

        var facts = MacDeletedCollector.DiffSnapshotsAgainstLive(
            "crossplatform.deletedfiles", live, new[] { ("snap-1", snapshotFiles) }, out var unresolved);

        Assert.Empty(facts);
        Assert.Equal(0, unresolved);
    }

    [Fact]
    public void DiffSnapshotsAgainstLive_deduplicates_a_path_across_snapshots_keeping_the_newest()
    {
        // F10: the raw tier has the same "N snapshots, N duplicate facts" shape as the mount tier —
        // the caller passes snapshots newest-first, and the first (newest) occurrence wins.
        var live = new Dictionary<string, MacDeletedCollector.FsFile>(StringComparer.Ordinal)
        {
            ["/Users/x/still-here.txt"] = new(1, "/Users/x/still-here.txt", "still-here.txt", 0x8000, 0, 0, 0, 0, new(), false),
        };
        var deletedFile = new MacDeletedCollector.FsFile(2, "/Users/x/deleted.txt", "deleted.txt", 0x8000, 0, 0, 0, 0, new(), false);
        var newer = new Dictionary<string, MacDeletedCollector.FsFile> { ["/Users/x/deleted.txt"] = deletedFile };
        var older = new Dictionary<string, MacDeletedCollector.FsFile> { ["/Users/x/deleted.txt"] = deletedFile };

        var facts = MacDeletedCollector.DiffSnapshotsAgainstLive(
            "crossplatform.deletedfiles", live, new[] { ("newer-snap", newer), ("older-snap", older) }, out _);

        var fact = Assert.Single(facts);
        Assert.Equal("newer-snap", fact.Fields["from_snapshot"]);
    }

    [Fact]
    public void DiffSnapshotsAgainstLive_skips_a_path_whose_parent_chain_never_reached_the_root()
    {
        // The BuildPath-truncation half of F3: a PathComplete=false entry is not comparable across
        // trees and must be skipped — counted in `unresolved`, never emitted as a deletion.
        var live = new Dictionary<string, MacDeletedCollector.FsFile>(StringComparer.Ordinal)
        {
            ["/Users/x/still-here.txt"] = new(1, "/Users/x/still-here.txt", "still-here.txt", 0x8000, 0, 0, 0, 0, new(), false),
        };
        var truncated = new MacDeletedCollector.FsFile(5, "/orphan.txt", "orphan.txt", 0x8000, 0, 0, 0, 0, new(), false, PathComplete: false);
        var snapshotFiles = new Dictionary<string, MacDeletedCollector.FsFile> { ["/orphan.txt"] = truncated };

        var facts = MacDeletedCollector.DiffSnapshotsAgainstLive(
            "crossplatform.deletedfiles", live, new[] { ("snap-1", snapshotFiles) }, out var unresolved);

        Assert.Empty(facts);
        Assert.Equal(1, unresolved);
    }

    // ---- F4: diskutil-output field validation (rejects a forged/newline-injected line) --------------

    [Theory]
    [InlineData("disk3", true)]
    [InlineData("disk0", true)]
    [InlineData("", false)]
    [InlineData("disk3s5", false)]           // a slice, not a container id — the container tier expects the whole-disk id
    [InlineData("disk3; rm -rf /", false)]   // shell metacharacters — must never reach an arg array unvalidated
    [InlineData("../../etc/passwd", false)]
    public void IsValidContainerRef_only_accepts_a_canonical_diskN_id(string? cref, bool expected) =>
        Assert.Equal(expected, MacDeletedCollector.IsValidContainerRef(cref));

    [Fact]
    public void ValidatedMountPoint_rejects_a_forged_nonexistent_path()
    {
        // F4: the exact scenario the audit named — a forged "Mount Point:" line (e.g. via an embedded
        // newline in a crafted volume name) pointing at a directory that doesn't exist.
        Assert.Null(MacDeletedCollector.ValidatedMountPoint("/definitely/does/not/exist/" + Guid.NewGuid()));
    }

    [Fact]
    public void ValidatedMountPoint_rejects_a_relative_path() =>
        Assert.Null(MacDeletedCollector.ValidatedMountPoint("relative/path"));

    [Fact]
    public void ValidatedMountPoint_accepts_a_real_existing_absolute_directory() =>
        Assert.Equal(Path.GetTempPath(), MacDeletedCollector.ValidatedMountPoint(Path.GetTempPath()));

    [Fact]
    public void ValidatedMountPoint_null_input_yields_null() =>
        Assert.Null(MacDeletedCollector.ValidatedMountPoint(null));

    // ---- F7: --output vs --target container collision (pure extraction half) ------------------------

    [Theory]
    [InlineData("/dev/disk3", "disk3")]
    [InlineData("/dev/disk0", "disk0")]
    [InlineData("not-a-dev-path", null)]
    [InlineData("/some/image.dd", null)]
    public void ContainerRefFromDevicePath_extracts_only_from_a_dev_prefixed_string(string rawDevice, string? expected) =>
        Assert.Equal(expected, MacDeletedCollector.ContainerRefFromDevicePath(rawDevice));

    // ---- §10.13: block device -> character device swap, open call site only -------------------------

    [Theory]
    [InlineData("/dev/disk3", "/dev/rdisk3")]
    [InlineData("/dev/disk0", "/dev/rdisk0")]
    public void ToCharacterDevice_inserts_r_for_a_valid_diskN_container_ref(string device, string expected) =>
        Assert.Equal(expected, MacDeletedCollector.ToCharacterDevice(device));

    [Theory]
    [InlineData("/some/image.dd")] // operator-typed raw image file — not a BSD disk device at all
    [InlineData("not-a-dev-path")]
    [InlineData("/dev/disk3s1")] // a slice, not the bare container id ContainerRefPattern validates
    public void ToCharacterDevice_leaves_anything_not_shaped_like_a_bare_diskN_container_unchanged(string device) =>
        Assert.Equal(device, MacDeletedCollector.ToCharacterDevice(device));

    [Fact]
    public void ToCharacterDevice_does_not_change_what_ContainerRefFromDevicePath_would_extract_from_the_original()
    {
        // The F7 output-vs-target container collision check compares
        // ContainerRefFromDevicePath(resolved.RawDevice) against an independently-resolved
        // container ref that never gains an "r" prefix. If the "r" swap ever leaked into
        // resolved.RawDevice itself (rather than staying a transform at the FileStream open call
        // site only), this comparison would silently break — "rdisk3" != "disk3" even though it's
        // the same container. This test pins that the two helpers stay decoupled.
        const string rawDevice = "/dev/disk3";
        var opened = MacDeletedCollector.ToCharacterDevice(rawDevice);
        Assert.Equal("disk3", MacDeletedCollector.ContainerRefFromDevicePath(rawDevice));
        Assert.Equal("/dev/rdisk3", opened);
    }

    // ---- F8: RelativeTargetSubPath validates BOTH branches, not just the firmlink one ----------------

    [Fact]
    public void RelativeTargetSubPath_rejects_a_relative_subpath_that_does_not_exist_under_the_mountpoint()
    {
        // Previously only the firmlink branch validated Directory.Exists — the "normal" relative
        // branch returned the computed string unchecked. A resolved subpath that doesn't actually
        // exist under the mountpoint must yield null, not a guess.
        var mountPoint = Path.GetTempPath();
        var bogusTarget = Path.Combine(mountPoint, "definitely-does-not-exist-" + Guid.NewGuid());
        Assert.Null(MacDeletedCollector.RelativeTargetSubPath(mountPoint, bogusTarget));
    }

    [Fact]
    public void RelativeTargetSubPath_accepts_a_relative_subpath_that_does_exist()
    {
        var mountPoint = Path.GetTempPath();
        var realSubdir = Path.Combine(mountPoint, "forensight-relsubpath-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(realSubdir);
        try
        {
            var sub = MacDeletedCollector.RelativeTargetSubPath(mountPoint, realSubdir);
            Assert.Equal(Path.GetFileName(realSubdir), sub);
        }
        finally { Directory.Delete(realSubdir); }
    }

    // ---- synthetic APFS record/node builders ----------------------------------------------------

    private static byte[] JKey(int type, long oid)
    {
        var k = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(k, ((ulong)type << 60) | (ulong)oid);
        return k;
    }

    private static byte[] DirRecKey(long parent, string name)
    {
        var nameBytes = Encoding.UTF8.GetBytes(name + "\0"); // APFS name_len includes the null terminator
        var k = new byte[12 + nameBytes.Length];
        BinaryPrimitives.WriteUInt64LittleEndian(k, (9UL << 60) | (ulong)parent);
        BinaryPrimitives.WriteUInt32LittleEndian(k.AsSpan(8), (uint)nameBytes.Length); // name_len (low 10 bits)
        nameBytes.CopyTo(k.AsSpan(12));
        return k;
    }

    private static byte[] DrecVal(long childInode)
    {
        var v = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(v, (ulong)childInode); // j_drec_val.file_id
        return v;
    }

    private static byte[] BuildVariableLeaf((byte[] Key, byte[] Val)[] entries, int blockSize)
    {
        var node = new byte[blockSize];
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x20), 0x3); // ROOT|LEAF (variable KV)
        BinaryPrimitives.WriteUInt32LittleEndian(node.AsSpan(0x24), (uint)entries.Length);
        int tocLen = entries.Length * 8;
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x28), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(0x2A), (ushort)tocLen);
        int tocStart = 0x38, keyAreaStart = tocStart + tocLen, valAreaEnd = blockSize - 40;
        int keyCursor = 0, valCursor = 0;
        for (int i = 0; i < entries.Length; i++)
        {
            var (k, v) = entries[i];
            int e = tocStart + i * 8;
            BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(e), (ushort)keyCursor);
            BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(e + 2), (ushort)k.Length);
            valCursor += v.Length;
            BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(e + 4), (ushort)valCursor);
            BinaryPrimitives.WriteUInt16LittleEndian(node.AsSpan(e + 6), (ushort)v.Length);
            k.CopyTo(node.AsSpan(keyAreaStart + keyCursor));
            v.CopyTo(node.AsSpan(valAreaEnd - valCursor));
            keyCursor += k.Length;
        }
        return node;
    }
}
