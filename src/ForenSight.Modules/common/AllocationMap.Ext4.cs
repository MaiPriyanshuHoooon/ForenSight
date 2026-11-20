using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

// ext4 (and ext2/ext3 — the bitmap format is identical) free-space reader (docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md
// §4, ext4 section). Deliberately NOT built on LinuxDeletedCollector.ParseSuperblock: that parser refuses any
// volume without the extents feature (ext2/ext3), which is irrelevant here — the block-bitmap format this file
// reads is the same on every ext2/3/4 volume. Unit is the CLUSTER (bigalloc-aware): without bigalloc, cluster
// size == block size and clusters-per-group == blocks-per-group, so a plain ext4 volume is handled by exactly
// the same code path, no special-casing needed.
internal static partial class AllocationMap
{
    private const ushort Ext4Magic = 0xEF53;
    private const uint Ext4IncompatMetaBg = 0x10;
    private const uint Ext4Incompat64Bit = 0x80;
    private const uint Ext4BlockUninit = 0x2; // bg_flags bit: on-disk bitmap is meaningless, group is (near-)empty

    /// <summary>Probes for an ext4/ext2/ext3 superblock at <paramref name="volumeOffset"/>+1024 and, if found,
    /// reads its free clusters. Called from <see cref="ReadVolume"/> before the FAT fallback.</summary>
    private static FreeSpace? TryExt4(Stream s, long volumeOffset, long volumeLength)
    {
        var sb = ReadExact(s, volumeOffset + 1024, 1024);
        if (sb is null || sb.Length < 0x152 || BinaryPrimitives.ReadUInt16LittleEndian(sb.AsSpan(0x38)) != Ext4Magic)
            return null; // not this filesystem — dispatch moves on, never a refusal

        return Ext4(volumeOffset, volumeLength, sb, s);
    }

    private static FreeSpace Ext4(long volumeOffset, long volumeLength, byte[] sb, Stream s)
    {
        uint logBlockSize = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x18));
        uint logClusterSize = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x1C));
        uint blocksPerGroup = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x20));
        uint clustersPerGroup = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x24));
        uint firstDataBlock = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x14));
        uint incompat = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x60));
        bool is64 = (incompat & Ext4Incompat64Bit) != 0;
        ulong blocksCount = BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x04));
        if (is64) blocksCount |= (ulong)BinaryPrimitives.ReadUInt32LittleEndian(sb.AsSpan(0x150)) << 32;

        // Every field above is attacker-controlled (a seized image is hostile input). Bound blockSize/blocksCount
        // against the stream's own length BEFORE any further arithmetic, so nothing downstream can overflow.
        if (logBlockSize > 6 || logClusterSize < logBlockSize || logClusterSize > 16 ||
            blocksPerGroup == 0 || clustersPerGroup == 0 || firstDataBlock > 1)
            return FreeSpace.Unrecognised(
                $"ext4: the superblock geometry is out of range (block/cluster shift {logBlockSize}, {blocksPerGroup} blocks per group)");

        // The per-group loop below steps by clustersPerGroup (the unit is the cluster), but groupCount is
        // computed from blocksPerGroup (block-space, matching how the on-disk group descriptor table is laid
        // out). The two must agree via the block/cluster ratio implied by the shifts, or groupCount describes
        // a different group size than the loop actually walks — bigalloc-safe: (long) cast BEFORE the shift,
        // since a bare uint<<16 truncates instead of the wide value this needs.
        long expectedBlocksPerGroup = (long)clustersPerGroup << (int)(logClusterSize - logBlockSize);
        if (blocksPerGroup != expectedBlocksPerGroup)
            return FreeSpace.Unrecognised(
                $"ext4: the superblock geometry is out of range (block/cluster shift {logBlockSize}, {blocksPerGroup} blocks per group)");

        int blockSize = 1024 << (int)logBlockSize;
        long clusterBytes = 1024L << (int)logClusterSize;
        long maxBlocks = volumeLength / blockSize;
        if (blocksCount <= firstDataBlock || blocksCount > (ulong)maxBlocks)
            return FreeSpace.Unrecognised(
                $"ext4: the superblock geometry is out of range (block/cluster shift {logBlockSize}, {blocksPerGroup} blocks per group)");

        // One group's bitmap is read as exactly ONE block (blockSize bytes = blockSize*8 bits below). A
        // clustersPerGroup bigger than that isn't a layout ext4 ever produces — real bitmaps fit their
        // group's clusters in one block by construction — and BitRuns's own "short read = allocated" rule
        // would otherwise silently treat every unit past the one block's bit capacity as allocated rather
        // than refusing the hostile geometry that put them there.
        if ((long)clustersPerGroup > (long)blockSize * 8)
            return FreeSpace.Unrecognised(
                $"ext4: the superblock geometry is out of range (block/cluster shift {logBlockSize}, {blocksPerGroup} blocks per group)");

        if ((incompat & Ext4IncompatMetaBg) != 0)
            return FreeSpace.Unrecognised(
                "ext4: META_BG layout — group descriptors are scattered across meta-groups, which this reader does not follow");

        long totalBlocks = (long)(blocksCount - firstDataBlock);         // safe: blocksCount bounded above
        long totalUnits = totalBlocks * blockSize / clusterBytes;        // exact: cluster size is a multiple of block size
        long groupCount = (totalBlocks + blocksPerGroup - 1) / blocksPerGroup;
        if (totalUnits <= 0 || groupCount <= 0)
            return FreeSpace.Unrecognised(
                $"ext4: the superblock geometry is out of range (block/cluster shift {logBlockSize}, {blocksPerGroup} blocks per group)");

        int descSize = is64 ? Math.Max((int)BinaryPrimitives.ReadUInt16LittleEndian(sb.AsSpan(0xFE)), 64) : 32;
        long gdtBytes = groupCount * descSize;
        long gdtOffset = volumeOffset + (firstDataBlock + 1) * (long)blockSize;
        if (gdtBytes <= 0 || gdtBytes > MaxTableBytes || gdtOffset + gdtBytes > volumeOffset + volumeLength)
            return FreeSpace.Unrecognised(
                $"ext4: the group descriptor table could not be read in full (0 of {groupCount:N0} groups)");

        var gdt = ReadExact(s, gdtOffset, (int)gdtBytes);
        if (gdt is null)
            return FreeSpace.Unrecognised(
                $"ext4: the group descriptor table could not be read in full (0 of {groupCount:N0} groups)");

        long dataOriginByte = volumeOffset + (long)firstDataBlock * blockSize;
        var builder = new FreeRunBuilder();
        long uninitGroups = 0, widenedGroups = 0;

        for (long g = 0; g < groupCount; g++)
        {
            long unitsInGroup = Math.Min(clustersPerGroup, totalUnits - g * clustersPerGroup);
            if (unitsInGroup <= 0) break;

            var desc = gdt.AsSpan((int)(g * descSize), descSize);
            uint bitmapLo = BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(0x00));
            uint bitmapHi = is64 ? BinaryPrimitives.ReadUInt32LittleEndian(desc.Slice(0x20)) : 0;
            ulong bitmapBlockU = ((ulong)bitmapHi << 32) | bitmapLo;
            ushort freeLo = BinaryPrimitives.ReadUInt16LittleEndian(desc.Slice(0x0C));
            ushort freeHi = is64 ? BinaryPrimitives.ReadUInt16LittleEndian(desc.Slice(0x2C)) : (ushort)0;
            long freeCount = ((long)freeHi << 16) | freeLo;
            ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(desc.Slice(0x12));

            long groupFirstUnit = g * clustersPerGroup;
            long groupByteStart = dataOriginByte + groupFirstUnit * clusterBytes;

            if ((flags & Ext4BlockUninit) != 0)
            {
                // The on-disk bitmap is meaningless for an uninitialised group — synthesising "wholly free" scans
                // a handful of real metadata blocks too, which is over-inclusion, never the omission this trap
                // usually causes (§1.5).
                builder.Add(groupByteStart, unitsInGroup * clusterBytes);
                uninitGroups++;
                continue;
            }

            // Bound against the filesystem's OWN declared blocksCount, not maxBlocks (the physical surface) —
            // maxBlocks can be larger than blocksCount (a filesystem occupying only part of a bigger image),
            // and a bitmap pointer landing in that gap would reference blocks that are not part of this
            // filesystem at all, even though they are physically present on the surface.
            if (bitmapBlockU == 0 || bitmapBlockU >= blocksCount)
                return FreeSpace.Unrecognised($"ext4: group {g}'s block bitmap address {bitmapBlockU} lies outside the filesystem");
            long bitmapBlock = (long)bitmapBlockU; // safe: bounded to maxBlocks just above

            var bitmap = ReadExact(s, volumeOffset + bitmapBlock * blockSize, blockSize);
            if (bitmap is null)
                return FreeSpace.Unrecognised($"ext4: group {g}'s block bitmap address {bitmapBlockU} lies outside the filesystem");

            long freeInBitmap = 0;
            var groupFree = new List<(long Unit, long Count)>();
            BitRuns(bitmap, groupFirstUnit, unitsInGroup, (u, n) => { groupFree.Add((u, n)); freeInBitmap += n; });

            if (freeInBitmap != freeCount)
            {
                // A mounted, live ext4 volume's on-disk bitmap routinely lags the page cache (INCOMPAT_RECOVER is
                // set on every mounted ext4), so disagreement is widened to wholly free rather than refused —
                // refusing would make free-space-only useless on any live host (§4.7).
                builder.Add(groupByteStart, unitsInGroup * clusterBytes);
                widenedGroups++;
            }
            else
            {
                foreach (var (u, n) in groupFree)
                    builder.Add(dataOriginByte + u * clusterBytes, n * clusterBytes);
            }
        }

        // N2: volume slack. A filesystem smaller than its volume (deliberately — resize2fs-shrunk — or a
        // hostile superblock declaring 1% of a much bigger surface) leaves the tail PAST blocksCount*blockSize
        // in neither the group free list above nor any partition-gap accounting upstream: CarvingModule would
        // silently never scan it while this map still reports Recognised. Add it as free — over-inclusion,
        // never omission, the same direction every other judgement call in this file already leans — appended
        // last so it stays in the ascending order FreeRunBuilder.Add requires (fsEnd is past every group byte
        // range added above).
        long fsEnd = volumeOffset + (long)blocksCount * blockSize;
        long volumeSlackBytes = volumeOffset + volumeLength - fsEnd;
        if (volumeSlackBytes > 0)
            builder.Add(fsEnd, volumeSlackBytes);

        var extents = builder.Finish();
        if (builder.Overflowed)
            return FreeSpace.Unrecognised($"ext4: over {MaxExtents:N0} free extents — too fragmented to map");
        if (extents.Count == 0)
            return FreeSpace.Unrecognised("ext4: the volume reports no free clusters at all");

        var label = $"ext4 ({groupCount:N0} groups, {clusterBytes:N0}-byte clusters; {uninitGroups:N0} " +
            $"uninitialised group(s) and {widenedGroups:N0} group{(widenedGroups == 1 ? "" : "s")} whose on-disk bitmap disagreed with its " +
            "descriptor were treated as wholly free — over-inclusion, never omission)" +
            (volumeSlackBytes > 0
                ? $" + {volumeSlackBytes:N0} byte{(volumeSlackBytes == 1 ? "" : "s")} of volume slack past the filesystem's own declared end " +
                  "(the filesystem is smaller than its volume — over-inclusion, never omission)"
                : "");
        return new FreeSpace(true, label, extents, clusterBytes);
    }
}
