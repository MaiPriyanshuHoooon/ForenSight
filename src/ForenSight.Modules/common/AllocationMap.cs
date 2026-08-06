using System.Buffers.Binary;

namespace ForenSight.Modules.Common;

/// <summary>
/// Filesystem allocation-map reader — resolves the FREE extents of a volume so the carver can scan only
/// unallocated space instead of the whole surface (Gateway #12, docs/gateways/unallocated-carving.md:
/// "reading it lets a carver skip allocated clusters and scan only genuine free space").
///
/// FAILS CLOSED, always. Every unrecognised layout, out-of-range field, short read or implausible result
/// returns <see cref="FreeSpace.Unrecognised"/> with a reason, and the caller MUST then scan the whole
/// surface. Scanning less than the whole surface is only ever done on a map we positively parsed —
/// because a misread bitmap silently skips the regions the evidence is in, and the run still reports
/// "N objects carved" with nothing to say it looked at 5% of the disk. That is this codebase's signature
/// failure mode and the reason there is no "assume it's probably fine" branch anywhere below.
///
/// Round scope: MBR-partitioned or bare volumes carrying FAT16 / FAT32 / exFAT. Deferred and DISCLOSED
/// (never silently degraded): GPT, NTFS <c>$Bitmap</c>, ext4 block-group bitmaps, APFS space-manager.
/// </summary>
internal static class AllocationMap
{
    /// <summary>A parsed free-space map, or an explained refusal. <see cref="Extents"/> is empty when
    /// <see cref="Recognised"/> is false — the caller full-scans and quotes <see cref="Reason"/>.</summary>
    /// <param name="ClusterBytes">The volume's allocation unit, 0 when unknown. Useful even on an
    /// unrecognised map's sibling volume: fragment boundaries fall on cluster edges, so the carver's
    /// reassembly search steps by this.</param>
    internal sealed record FreeSpace(
        bool Recognised,
        string Reason,
        IReadOnlyList<(long Offset, long Length)> Extents,
        long ClusterBytes = 0)
    {
        public long TotalBytes => Extents.Sum(e => e.Length);

        public static FreeSpace Unrecognised(string reason) => new(false, reason, Array.Empty<(long, long)>());
    }

    private const int SectorSize = 512;         // the sector the partition table itself is addressed in
    private const long MaxTableBytes = 64L << 20; // refuse absurd FAT/bitmap sizes rather than allocate them
    private const int MaxExtents = 2_000_000;   // a map this fragmented is not worth the bookkeeping

    /// <summary>Resolve every free extent on <paramref name="s"/>. Tries a bare volume first, then each
    /// MBR partition. Byte offsets are absolute within the stream.</summary>
    public static FreeSpace Read(Stream s, long length)
    {
        if (length <= 0)
            return FreeSpace.Unrecognised("the target reports no length, so no allocation map can be located");

        // A bare volume (a dd of a partition, the common `--target /dev/disk2s1` case) parses directly.
        var bare = ReadVolume(s, 0, length);
        if (bare.Recognised)
            return bare;

        var parts = MbrPartitions(s, length);
        if (parts is null)
            return bare; // keep the volume-level reason — it is the more specific of the two

        var extents = new List<(long, long)>();
        var found = new List<string>();
        long cluster = 0;
        foreach (var (start, size) in parts)
        {
            var vol = ReadVolume(s, start, size);
            if (!vol.Recognised) continue;
            extents.AddRange(vol.Extents);
            found.Add($"{vol.Reason} @ 0x{start:x}");
            if (cluster == 0) cluster = vol.ClusterBytes;
        }
        if (extents.Count == 0)
            return FreeSpace.Unrecognised(
                $"an MBR partition table was read ({parts.Count} entries) but no partition carried a " +
                "FAT16/FAT32/exFAT allocation map this round recognises");

        extents.Sort((a, b) => a.Item1.CompareTo(b.Item1));
        return new FreeSpace(true, string.Join(" + ", found), extents, cluster);
    }

    /// <summary>The four MBR primary partitions, or null when sector 0 is not an MBR we accept.</summary>
    private static IReadOnlyList<(long Start, long Size)>? MbrPartitions(Stream s, long length)
    {
        var mbr = ReadExact(s, 0, SectorSize);
        if (mbr is null || mbr[0x1FE] != 0x55 || mbr[0x1FF] != 0xAA)
            return null;

        var list = new List<(long, long)>();
        for (int i = 0; i < 4; i++)
        {
            var e = mbr.AsSpan(0x1BE + i * 16, 16);
            byte type = e[4];
            if (type == 0x00) continue;
            if (type == 0xEE) return null; // protective MBR — the real table is GPT, which this round refuses

            long lba = BinaryPrimitives.ReadUInt32LittleEndian(e[8..]);
            long sectors = BinaryPrimitives.ReadUInt32LittleEndian(e[12..]);
            long start = lba * SectorSize, size = sectors * SectorSize;
            if (lba == 0 || sectors == 0 || start >= length || start + size > length) continue;
            list.Add((start, size));
        }
        return list.Count > 0 ? list : null;
    }

    /// <summary>Parse one volume whose boot sector sits at <paramref name="volumeOffset"/>.</summary>
    private static FreeSpace ReadVolume(Stream s, long volumeOffset, long volumeLength)
    {
        var boot = ReadExact(s, volumeOffset, SectorSize);
        if (boot is null)
            return FreeSpace.Unrecognised("the boot sector could not be read");

        if (boot.AsSpan(3, 8).SequenceEqual("EXFAT   "u8))
            return ExFat(s, volumeOffset, volumeLength, boot);
        return Fat(s, volumeOffset, volumeLength, boot);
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
            return FreeSpace.Unrecognised($"{label}: the volume reports NO free clusters at all");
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
