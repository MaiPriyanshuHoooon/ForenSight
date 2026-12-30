using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// Filesystem allocation-map reader — resolves the FREE extents of a volume so the carver can scan only
/// unallocated space instead of the whole surface (Gateway #12, docs/decisions/unallocated-carving.md:
/// "reading it lets a carver skip allocated clusters and scan only genuine free space").
///
/// FAILS CLOSED, always. Every unrecognised layout, out-of-range field, short read or implausible result
/// returns <see cref="FreeSpace.Unrecognised"/> with a reason, and the caller MUST then scan the whole
/// surface. Scanning less than the whole surface is only ever done on a map we positively parsed —
/// because a misread bitmap silently skips the regions the evidence is in, and the run still reports
/// "N objects carved" with nothing to say it looked at 5% of the disk. That is this codebase's signature
/// failure mode and the reason there is no "assume it's probably fine" branch anywhere below.
///
/// Round scope: MBR- or GPT-partitioned, or bare, volumes carrying FAT16 / FAT32 / exFAT, ext4
/// (block-group bitmaps, <c>AllocationMap.Ext4.cs</c>), NTFS (<c>$Bitmap</c>, <c>AllocationMap.Ntfs.cs</c>)
/// or APFS (space-manager, <c>AllocationMap.Apfs.cs</c>)
/// </summary>
internal static partial class AllocationMap
{
    /// <summary>A parsed free-space map, or an explained refusal. <see cref="Extents"/> is empty when
    /// <see cref="Recognised"/> is false — the caller full-scans and quotes <see cref="Reason"/>.</summary>
    /// <param name="ClusterBytes">The volume's allocation unit, 0 when unknown. Useful even on an
    /// unrecognised map's sibling volume: fragment boundaries fall on cluster edges, so the carver's
    /// reassembly search steps by this.</param>
    /// <param name="Caveat">An additive statement about the SURFACE (not itself a refusal) that holds in
    /// both full-surface and free-only scope — e.g. the APFS per-volume encryption disclosure. Null when
    /// there is nothing to add. Independent of <see cref="Recognised"/>: a container-level caveat (e.g.
    /// "these volumes are encrypted") is known before the map itself succeeds or fails, so it can and
    /// should survive onto an <see cref="Unrecognised"/> result too — CarvingModule records it either way.</param>
    internal sealed record FreeSpace(
        bool Recognised,
        string Reason,
        IReadOnlyList<(long Offset, long Length)> Extents,
        long ClusterBytes = 0,
        string? Caveat = null,
        bool OnlySystemReadable = false)   // APFS: some volumes are encrypted and every readable one is a macOS system volume
    {
        public long TotalBytes => Extents.Sum(e => e.Length);

        public static FreeSpace Unrecognised(string reason, string? caveat = null) =>
            new(false, reason, Array.Empty<(long, long)>(), Caveat: caveat);
    }

    private const int SectorSize = 512;         // the sector the partition table itself is addressed in
    private const long MaxTableBytes = 64L << 20; // refuse absurd FAT/bitmap sizes rather than allocate them
    private const int MaxExtents = 2_000_000;   // a map this fragmented is not worth the bookkeeping
    private static readonly int[] GptProbeSectorSizes = { 512, 4096 }; // 4Kn disks put the header at byte 4096

    /// <summary>Resolve every free extent on <paramref name="s"/>. Tries a bare volume first, then each
    /// MBR or GPT partition. Byte offsets are absolute within the stream.</summary>
    public static FreeSpace Read(Stream s, long length)
    {
        if (length <= 0)
            return FreeSpace.Unrecognised("the target reports no length, so no allocation map can be located");

        // A bare volume (a dd of a partition, the common `--target /dev/disk2s1` case) parses directly.
        var bare = ReadVolume(s, 0, length);
        if (bare.Recognised)
            return bare;

        var mbr = ReadExact(s, 0, SectorSize);
        bool signed = mbr is not null && mbr[0x1FE] == 0x55 && mbr[0x1FF] == 0xAA;
        if (signed && !IsProtectiveMbr(mbr!))
        {
            var (mbrParts, hasExtended, badMbrEntry) = ParseMbrEntries(mbr!, length);
            // A USED entry whose own geometry runs past the image (e.g. a truncated acquisition) must
            // refuse, not be dropped — dropping it turns real, possibly-allocated space into a reported
            // "gap" that free-space-only carving then treats as free (N1, code review 2026-09-29).
            if (badMbrEntry is not null)
                return FreeSpace.Unrecognised(badMbrEntry);
            // An extended partition (0x05/0x0F/0x85) holds further LOGICAL partitions this reader does
            // not walk — treating its range as an unpartitioned "gap" (see ScanPartitionTable) would
            // report real, possibly-allocated data inside it as free. Refuse rather than guess.
            if (hasExtended)
                return FreeSpace.Unrecognised(
                    "the MBR contains an extended partition (type 0x05/0x0F/0x85) — logical partitions " +
                    "inside it are not walked, so this reader cannot account for that region");
            if (mbrParts.Count > 0)
                return ScanPartitionTable(s, mbrParts, "MBR", length);
            return bare; // a valid, non-protective MBR with no usable entries — keep the volume-level reason
        }

        // No MBR signature at all, or a protective one (the GPT convention) — either way, try GPT.
        var (gptParts, badGptEntry) = GptPartitions(s, length);
        if (badGptEntry is not null)
            return FreeSpace.Unrecognised(badGptEntry);
        if (gptParts is not null)
            return ScanPartitionTable(s, gptParts, "GPT", length);

        return bare; // keep the volume-level reason — it is the more specific of the two
    }

    private static bool IsProtectiveMbr(byte[] mbr)
    {
        for (int i = 0; i < 4; i++)
            if (mbr[0x1BE + i * 16 + 4] == 0xEE) return true;
        return false;
    }

    /// <summary>The four MBR primary partitions carrying real (non-empty, non-protective) entries, plus
    /// whether any slot is an extended partition (0x05/0x0F/0x85) — its logical partitions are not walked,
    /// so the caller must refuse rather than treat that range as free. <c>BadEntry</c> is set (Parts stops
    /// growing at that point) when a USED entry's own LBA+sectors run past <paramref name="length"/> — a
    /// truncated image must refuse, not silently drop that range into the "unpartitioned gap" free space.</summary>
    private static (List<(long Start, long Size)> Parts, bool HasExtended, string? BadEntry) ParseMbrEntries(byte[] mbr, long length)
    {
        var list = new List<(long, long)>();
        bool extended = false;
        for (int i = 0; i < 4; i++)
        {
            var e = mbr.AsSpan(0x1BE + i * 16, 16);
            byte type = e[4];
            if (type is 0x00 or 0xEE) continue; // empty slot, or the protective entry — GPT handles that case
            if (type is 0x05 or 0x0F or 0x85) { extended = true; continue; }

            long lba = BinaryPrimitives.ReadUInt32LittleEndian(e[8..]);
            long sectors = BinaryPrimitives.ReadUInt32LittleEndian(e[12..]);
            if (lba == 0 || sectors == 0) continue; // a used slot with zero geometry carries nothing to refuse over
            long start = lba * SectorSize, size = sectors * SectorSize;
            if (start >= length || start + size > length)
                return (list, extended, $"MBR entry #{i + 1} (type 0x{type:x2}) declares LBA {lba:N0} + {sectors:N0} " +
                    $"sectors, which runs past the {length:N0}-byte image");
            list.Add((start, size));
        }
        return (list, extended, null);
    }

    /// <summary>GPT partition entries, probed at LBA 1 with 512-byte sectors first, then 4,096-byte sectors.
    /// Header CRC32 is NOT checked — each partition's contents are validated by its own filesystem
    /// magic/checksum in <see cref="ReadVolume"/>, so a corrupt header only ever costs a wasted read, never
    /// a misread volume. Parts is null when neither probe finds "EFI PART" at LBA 1. Once a header's magic
    /// AND geometry both validate, that sector size is committed to: a USED entry (non-zero type GUID)
    /// whose own LBA range runs past <paramref name="length"/> sets <c>BadEntry</c> and stops rather than
    /// being dropped — a truncated image must refuse, not report that range as free (N1, code review
    /// 2026-09-29).</summary>
    private static (List<(long Start, long Size)>? Parts, string? BadEntry) GptPartitions(Stream s, long length)
    {
        foreach (int sectorSize in GptProbeSectorSizes)
        {
            var hdr = ReadExact(s, sectorSize, 512);
            if (hdr is null || !hdr.AsSpan(0, 8).SequenceEqual("EFI PART"u8))
                continue;

            long entryArrayLba = BinaryPrimitives.ReadInt64LittleEndian(hdr.AsSpan(0x48));
            uint entryCount = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(0x50));
            uint entrySize = BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(0x54));
            if (entryCount == 0 || entryCount > 256 || entrySize < 128 || entrySize > 4096)
                continue; // the magic matched but the geometry did not — try the other sector size, then refuse

            long tableStart = entryArrayLba * sectorSize;
            long tableBytes = (long)entryCount * entrySize;
            if (entryArrayLba <= 0 || tableBytes <= 0 || tableBytes > MaxTableBytes || tableStart + tableBytes > length)
                continue;

            var table = ReadExact(s, tableStart, (int)tableBytes);
            if (table is null) continue;

            var list = new List<(long, long)>();
            for (int i = 0; i < entryCount; i++)
            {
                var e = table.AsSpan(i * (int)entrySize, (int)entrySize);
                bool unused = true;
                for (int k = 0; k < 16 && unused; k++) unused = e[k] == 0; // all-zero type GUID = unused slot
                if (unused) continue;

                long firstLba = BinaryPrimitives.ReadInt64LittleEndian(e.Slice(0x20));
                long lastLba = BinaryPrimitives.ReadInt64LittleEndian(e.Slice(0x28)); // inclusive
                if (firstLba < 0 || lastLba < firstLba)
                    return (null, $"GPT entry #{i + 1} declares an invalid LBA range ({firstLba:N0}..{lastLba:N0})");
                long start = firstLba * sectorSize;
                long size = (lastLba - firstLba + 1) * sectorSize;
                if (start < 0 || size <= 0 || start >= length || start + size > length)
                    return (null, $"GPT entry #{i + 1} declares LBA {firstLba:N0}..{lastLba:N0}, which runs past the {length:N0}-byte image");
                list.Add((start, size));
            }
            return (list, null);
        }
        return (null, null);
    }

    /// <summary>Read EVERY partition's volume — one unrecognised partition refuses the WHOLE map (a FAT
    /// ESP next to a BitLocker/LUKS/refused-APFS main partition must not report "free space ONLY" while
    /// silently never looking at the partition that actually holds the evidence). Unpartitioned space
    /// (before the first partition, between, after the last) is free too, and is added as its own
    /// extent(s) — omitting it used to under-report free space on every partitioned disk. The article in
    /// the refusal message is the only reason MBR and GPT are not one string constant.</summary>
    private static FreeSpace ScanPartitionTable(
        Stream s, IReadOnlyList<(long Start, long Size)> parts, string kind, long surfaceLength)
    {
        string article = kind == "MBR" ? "an" : "a";
        if (parts.Count == 0)
            return FreeSpace.Unrecognised(
                $"{article} {kind} partition table was read (0 entries) but no partition carried an " +
                "allocation map this reader recognises (FAT16/FAT32/exFAT/ext4/NTFS/APFS)");

        var extents = new List<(long, long)>();
        var found = new List<string>();
        long cluster = 0;
        for (int i = 0; i < parts.Count; i++)
        {
            var (start, size) = parts[i];
            var vol = ReadVolume(s, start, size);
            // ANY partition this reader cannot read refuses the ENTIRE map — a partial map that skips the
            // one partition holding the evidence (BitLocker/LUKS/HFS+/an APFS case this round refuses)
            // is worse than none, per §1.6: it reports "free space ONLY" while never scanning it.
            if (!vol.Recognised)
                return FreeSpace.Unrecognised($"{kind} partition #{i + 1} @ 0x{start:x}: {vol.Reason}");
            extents.AddRange(vol.Extents);
            found.Add($"{vol.Reason} @ 0x{start:x}");
            if (cluster == 0) cluster = vol.ClusterBytes;
        }

        // Unpartitioned space is free space too: before the first partition, between, after the last.
        long cursor = 0, gapBytes = 0;
        foreach (var (start, size) in parts.OrderBy(p => p.Start))
        {
            if (start > cursor) { extents.Add((cursor, start - cursor)); gapBytes += start - cursor; }
            cursor = Math.Max(cursor, start + size);
        }
        if (cursor < surfaceLength) { extents.Add((cursor, surfaceLength - cursor)); gapBytes += surfaceLength - cursor; }

        extents.Sort((a, b) => a.Item1.CompareTo(b.Item1));
        string label = string.Join(" + ", found);
        if (gapBytes > 0) label += $" + {gapBytes:N0} unpartitioned gap byte{(gapBytes == 1 ? "" : "s")}";
        return new FreeSpace(true, label, extents, cluster);
    }

    /// <summary>Parse one volume whose boot sector sits at <paramref name="volumeOffset"/>.</summary>
    private static FreeSpace ReadVolume(Stream s, long volumeOffset, long volumeLength)
    {
        var boot = ReadExact(s, volumeOffset, SectorSize);
        if (boot is null)
            return FreeSpace.Unrecognised("the boot sector could not be read");

        if (boot.AsSpan(3, 8).SequenceEqual("EXFAT   "u8))
            return ExFat(s, volumeOffset, volumeLength, boot);
        var ntfs = TryNtfs(s, volumeOffset, volumeLength, boot);
        if (ntfs is not null)
            return ntfs;
        // APFS covers both its magics itself (NXSB = a container; APSB = a volume node, refused by name
        // as A15 rather than misread as ext4/FAT).
        if (boot.AsSpan(0x20, 4).SequenceEqual("NXSB"u8) || boot.AsSpan(0x20, 4).SequenceEqual("APSB"u8))
            return Apfs(s, volumeOffset, volumeLength, boot);
        var ext4 = TryExt4(s, volumeOffset, volumeLength);
        if (ext4 is not null)
            return ext4;
        return Fat(s, volumeOffset, volumeLength, boot);
    }

    // ---- shared plumbing (used by every filesystem's own AllocationMap.*.cs) ------------------------

    /// <summary>Accumulates free byte ranges into merged extents. <see cref="Add"/> is the streaming path,
    /// used while walking a bitmap in ascending order — it only ever needs to check the previous run.
    /// <see cref="Union"/> takes a batch that may arrive OUT of order (the APFS free queue) and is folded
    /// in, unsorted, until <see cref="Finish"/>. Peak memory is the extent list itself; the source bitmap
    /// is never held in full, only the block/window currently being scanned.</summary>
    internal sealed class FreeRunBuilder
    {
        private readonly List<(long Offset, long Length)> _runs = new();

        /// <summary>True once the merged extent list has passed <see cref="MaxExtents"/> — the caller
        /// should fail open rather than trust a map this fragmented.</summary>
        public bool Overflowed { get; private set; }

        public void Add(long byteOffset, long byteLength)
        {
            if (byteLength <= 0 || Overflowed) return;
            if (_runs.Count > 0)
            {
                var last = _runs[^1];
                if (byteOffset == last.Offset + last.Length)
                {
                    _runs[^1] = (last.Offset, last.Length + byteLength);
                    return;
                }
            }
            _runs.Add((byteOffset, byteLength));
            if (_runs.Count > MaxExtents) Overflowed = true; // stop growing — a map this fragmented is refused anyway
        }

        public void Union(IEnumerable<(long Offset, long Length)> runs)
        {
            foreach (var r in runs)
            {
                if (Overflowed) return;
                if (r.Length <= 0) continue;
                _runs.Add(r);
                if (_runs.Count > MaxExtents) Overflowed = true;
            }
        }

        /// <summary>Sort by offset and coalesce every adjacent/overlapping pair. Once <see cref="Overflowed"/>
        /// the caller is going to fail open regardless, so this returns empty rather than building a SECOND
        /// full-size list from a run count already known to be too fragmented to use.</summary>
        public IReadOnlyList<(long Offset, long Length)> Finish()
        {
            if (Overflowed) return Array.Empty<(long, long)>();
            _runs.Sort((a, b) => a.Offset.CompareTo(b.Offset));
            var result = new List<(long Offset, long Length)>(_runs.Count);
            foreach (var r in _runs)
            {
                if (result.Count > 0 && r.Offset <= result[^1].Offset + result[^1].Length)
                {
                    var last = result[^1];
                    result[^1] = (last.Offset, Math.Max(last.Offset + last.Length, r.Offset + r.Length) - last.Offset);
                }
                else
                {
                    result.Add(r);
                }
            }
            return result;
        }
    }

    /// <summary>Scan a bitmap where a SET bit means allocated (NTFS <c>$Bitmap</c>, ext4 block bitmap and
    /// APFS chunk bitmap all agree on this polarity) and report every run of CLEAR (free) bits via
    /// <paramref name="onFreeRun"/>, as (unit, count) in the SAME unit numbering as <paramref
    /// name="firstUnit"/> — the caller multiplies by its own allocation-unit size to get bytes. LSB-first
    /// within each byte (bit 0 of <c>bits[0]</c> is unit <paramref name="firstUnit"/>). A whole all-0 or
    /// all-1 64-bit word is recognised without a per-bit test, so a mostly-contiguous multi-megabyte
    /// bitmap costs microseconds, not a bit-by-bit walk. Bits past the end of <paramref name="bits"/> (a
    /// short read) are treated as allocated, never as free.</summary>
    internal static void BitRuns(ReadOnlySpan<byte> bits, long firstUnit, long unitCount, Action<long, long> onFreeRun)
    {
        long runStart = -1;
        long consumed = 0;

        while (consumed < unitCount)
        {
            long remaining = unitCount - consumed;
            int byteIndex = (int)(consumed >> 3);

            if ((consumed & 7) == 0 && remaining >= 64 && byteIndex + 8 <= bits.Length)
            {
                ulong word = BinaryPrimitives.ReadUInt64LittleEndian(bits.Slice(byteIndex, 8));
                if (word == 0)
                {
                    if (runStart < 0) runStart = firstUnit + consumed;
                }
                else if (word == ulong.MaxValue)
                {
                    if (runStart >= 0) { onFreeRun(runStart, firstUnit + consumed - runStart); runStart = -1; }
                }
                else
                {
                    for (int bit = 0; bit < 64; bit++)
                    {
                        bool allocated = ((word >> bit) & 1) != 0;
                        long u = firstUnit + consumed + bit;
                        if (allocated) { if (runStart >= 0) { onFreeRun(runStart, u - runStart); runStart = -1; } }
                        else if (runStart < 0) runStart = u;
                    }
                }
                consumed += 64;
                continue;
            }

            // The tail shorter than a word, or a byte-unaligned start — one bit at a time.
            int bi = (int)(consumed >> 3), off = (int)(consumed & 7);
            bool alloc = bi >= bits.Length || (bits[bi] & (1 << off)) != 0;
            long unit = firstUnit + consumed;
            if (alloc) { if (runStart >= 0) { onFreeRun(runStart, unit - runStart); runStart = -1; } }
            else if (runStart < 0) runStart = unit;
            consumed++;
        }

        if (runStart >= 0) onFreeRun(runStart, firstUnit + consumed - runStart);
    }

    // ---- FAT16 / FAT32 ------------------------------------------------------------------------------
    // Free is encoded in the FAT itself: the entry for cluster N is 0 exactly when N is unallocated.

    private static FreeSpace Fat(Stream s, long volumeOffset, long volumeLength, byte[] boot)
    {
        int bytesPerSector = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(0x0B));
        int sectorsPerCluster = boot[0x0D];
        int reservedSectors = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(0x0E));
        int numFats = boot[0x10];
        int rootEntries = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(0x11));
        long totalSectors = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(0x13));
        long fatSectors = BinaryPrimitives.ReadUInt16LittleEndian(boot.AsSpan(0x16));
        if (totalSectors == 0) totalSectors = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(0x20));
        if (fatSectors == 0) fatSectors = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(0x24));

        // Every one of these is attacker-controlled; reject rather than compute a garbage geometry.
        if (bytesPerSector is not (512 or 1024 or 2048 or 4096) ||
            sectorsPerCluster == 0 || (sectorsPerCluster & (sectorsPerCluster - 1)) != 0 ||
            reservedSectors == 0 || numFats is 0 or > 4 || fatSectors <= 0 || totalSectors <= 0)
            return FreeSpace.Unrecognised("no FAT/exFAT boot-sector geometry (target is not a bare FAT volume)");

        long rootDirSectors = (rootEntries * 32L + bytesPerSector - 1) / bytesPerSector;
        long firstDataSector = reservedSectors + numFats * fatSectors + rootDirSectors;
        long dataSectors = totalSectors - firstDataSector;
        if (dataSectors <= 0 || totalSectors * bytesPerSector > volumeLength)
            return FreeSpace.Unrecognised("the FAT geometry does not fit inside the target");

        long clusterCount = dataSectors / sectorsPerCluster;
        // FAT12 is floppy-era (<4085 clusters); its packed 12-bit entries are not worth supporting for a
        // volume too small for free-space carving to save any measurable time.
        if (clusterCount < 4085)
            return FreeSpace.Unrecognised("the volume is FAT12 (or too small to be worth a free-space pass)");
        bool fat32 = clusterCount >= 65525;
        int entryBytes = fat32 ? 4 : 2;

        long fatBytes = Math.Min(fatSectors * bytesPerSector, (clusterCount + 2) * entryBytes);
        if (fatBytes > MaxTableBytes)
            return FreeSpace.Unrecognised($"the FAT is {fatBytes:N0} bytes — beyond the {MaxTableBytes:N0}-byte read cap");

        var fat = ReadExact(s, volumeOffset + (long)reservedSectors * bytesPerSector, (int)fatBytes);
        if (fat is null)
            return FreeSpace.Unrecognised("the FAT could not be read in full");

        long bytesPerCluster = (long)sectorsPerCluster * bytesPerSector;
        long dataStart = volumeOffset + firstDataSector * bytesPerSector;
        long usable = Math.Min(clusterCount, (fatBytes / entryBytes) - 2);

        return Collect(usable, dataStart, bytesPerCluster, volumeOffset + volumeLength,
            fat32 ? $"FAT32 ({clusterCount:N0} clusters)" : $"FAT16 ({clusterCount:N0} clusters)",
            n => entryBytes == 4
                ? (BinaryPrimitives.ReadUInt32LittleEndian(fat.AsSpan((int)((n + 2) * 4))) & 0x0FFF_FFFF) == 0
                : BinaryPrimitives.ReadUInt16LittleEndian(fat.AsSpan((int)((n + 2) * 2))) == 0);
    }

    // ---- exFAT --------------------------------------------------------------------------------------
    // Free lives in a dedicated Allocation Bitmap file, located via a 0x81 entry in the root directory.

    private static FreeSpace ExFat(Stream s, long volumeOffset, long volumeLength, byte[] boot)
    {
        // Shifts live at 0x6C/0x6D, NOT 0x68/0x69 — 0x68 is FileSystemRevision and 0x6A is VolumeFlags.
        // Verified against a real newfs_exfat volume 2026-08-07; the wrong offsets read revision 0x0100
        // as a sector shift of 0 and refused every genuine exFAT volume.
        int bytesPerSectorShift = boot[0x6C];
        int sectorsPerClusterShift = boot[0x6D];
        long clusterHeapOffset = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(0x58));
        long clusterCount = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(0x5C));
        long rootCluster = BinaryPrimitives.ReadUInt32LittleEndian(boot.AsSpan(0x60));

        if (bytesPerSectorShift is < 9 or > 12 || sectorsPerClusterShift > 25 - bytesPerSectorShift ||
            clusterHeapOffset == 0 || clusterCount <= 0 || rootCluster < 2)
            return FreeSpace.Unrecognised("the exFAT boot sector carries an out-of-range geometry");

        int bytesPerSector = 1 << bytesPerSectorShift;
        int sectorsPerCluster = 1 << sectorsPerClusterShift;

        long bytesPerCluster = (long)sectorsPerCluster * bytesPerSector;
        long heapStart = volumeOffset + clusterHeapOffset * bytesPerSector;
        long ClusterAt(long n) => heapStart + (n - 2) * bytesPerCluster;

        // The Allocation Bitmap entry is a critical-primary entry, so it is in the root's FIRST cluster.
        var root = ReadExact(s, ClusterAt(rootCluster), (int)Math.Min(bytesPerCluster, MaxTableBytes));
        if (root is null)
            return FreeSpace.Unrecognised("the exFAT root directory could not be read");

        long bitmapCluster = 0, bitmapBytes = 0;
        for (int o = 0; o + 32 <= root.Length; o += 32)
        {
            if (root[o] == 0x00) break;               // end of directory
            if (root[o] != 0x81) continue;            // not the allocation bitmap
            if ((root[o + 1] & 1) != 0) continue;     // second-FAT bitmap (TexFAT) — we track the first
            bitmapCluster = BinaryPrimitives.ReadUInt32LittleEndian(root.AsSpan(o + 20));
            bitmapBytes = BinaryPrimitives.ReadInt64LittleEndian(root.AsSpan(o + 24));
            break;
        }
        if (bitmapCluster < 2 || bitmapBytes <= 0)
            return FreeSpace.Unrecognised("the exFAT root directory carries no readable allocation-bitmap entry");
        if (bitmapBytes > MaxTableBytes)
            return FreeSpace.Unrecognised($"the exFAT bitmap is {bitmapBytes:N0} bytes — beyond the read cap");

        var bitmap = ReadExact(s, ClusterAt(bitmapCluster), (int)bitmapBytes);
        if (bitmap is null)
            return FreeSpace.Unrecognised("the exFAT allocation bitmap could not be read in full");

        long usable = Math.Min(clusterCount, bitmapBytes * 8);
        return Collect(usable, heapStart, bytesPerCluster, volumeOffset + volumeLength,
            $"exFAT ({clusterCount:N0} clusters)",
            n => (bitmap[(int)(n >> 3)] & (1 << (int)(n & 7))) == 0); // bit clear = free
    }

    // ---- shared -------------------------------------------------------------------------------------

    /// <summary>Walk clusters 0..<paramref name="clusters"/>-1 (0-based from the data area) and merge every
    /// consecutive free run into one extent.</summary>
    private static FreeSpace Collect(
        long clusters, long dataStart, long bytesPerCluster, long hardEnd, string label, Func<long, bool> isFree)
    {
        var extents = new List<(long, long)>();
        long runStart = -1;
        for (long n = 0; n < clusters; n++)
        {
            bool free;
            try { free = isFree(n); }
            catch (ArgumentOutOfRangeException) { break; } // table shorter than the declared cluster count

            if (free)
            {
                if (runStart < 0) runStart = n;
                continue;
            }
            if (runStart >= 0)
            {
                Add(extents, runStart, n, dataStart, bytesPerCluster, hardEnd);
                runStart = -1;
            }
            if (extents.Count > MaxExtents)
                return FreeSpace.Unrecognised($"{label}: over {MaxExtents:N0} free extents — too fragmented to map");
        }
        if (runStart >= 0)
            Add(extents, runStart, clusters, dataStart, bytesPerCluster, hardEnd);

        if (extents.Count == 0)
            return FreeSpace.Unrecognised($"{label}: the volume reports no free clusters at all");
        return new FreeSpace(true, label, extents, bytesPerCluster);
    }

    private static void Add(
        List<(long, long)> extents, long from, long toExclusive, long dataStart, long bytesPerCluster, long hardEnd)
    {
        long off = dataStart + from * bytesPerCluster;
        long end = Math.Min(dataStart + toExclusive * bytesPerCluster, hardEnd);
        if (end > off) extents.Add((off, end - off));
    }

    /// <summary>Seek-then-read exactly <paramref name="count"/> bytes, or null. A short read is a refusal,
    /// never a zero-padded buffer — zero-padding a FAT would read as "all free" and quietly widen the scan.</summary>
    private static byte[]? ReadExact(Stream s, long offset, int count)
    {
        if (count <= 0 || offset < 0) return null;
        try
        {
            s.Seek(offset, SeekOrigin.Begin);
            var buf = new byte[count];
            int read = 0;
            while (read < count)
            {
                int n = s.Read(buf, read, count - read);
                if (n == 0) return null;
                read += n;
            }
            return buf;
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
