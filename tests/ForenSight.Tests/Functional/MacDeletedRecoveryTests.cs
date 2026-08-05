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
        BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x10), 1_700_000_000_000_000_000); // create ns
        BinaryPrimitives.WriteUInt64LittleEndian(val.AsSpan(0x18), 1_700_000_100_000_000_000); // change ns
        BinaryPrimitives.WriteUInt16LittleEndian(val.AsSpan(0x2C), 4);                          // name_len
        Encoding.UTF8.GetBytes("snap").CopyTo(val.AsSpan(0x2E));

        var snap = MacDeletedCollector.ParseSnapMetadata(val);
        Assert.NotNull(snap);
        Assert.Equal("snap", snap!.Value.Name);
        Assert.True(snap.Value.Create.Year >= 2023);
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
