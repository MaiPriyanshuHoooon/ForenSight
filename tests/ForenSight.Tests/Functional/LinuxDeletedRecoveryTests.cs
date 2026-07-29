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
