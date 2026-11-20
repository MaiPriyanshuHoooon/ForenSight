using System.Buffers.Binary;
using ForenSight.Modules.Common;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Filesystem allocation-map reader (Gateway #12 free-space-only carving). Covers the two things that
/// can go wrong, in both directions: reading a map WRONG (which silently skips the regions the evidence
/// is in) and refusing a map we should have read (which merely costs speed).
///
/// Every fixture is synthetic. The real-host counterpart — actual `newfs_msdos`/`newfs_exfat` volumes
/// with genuinely deleted files — cannot be committed (hundreds of MB) and is recorded in
/// docs/CAPABILITY-GAPS.md instead. Note that these synthetic tests could NOT have caught the exFAT
/// offset bug on their own: a fixture built from the same wrong constant as the parser agrees with it.
/// <see cref="ExFat_shift_fields_are_read_at_0x6C_not_0x68"/> exists to pin that specific lesson.
/// </summary>
public sealed class AllocationMapTests
{
    // ---- FAT ---------------------------------------------------------------------------------------

    [Theory]
    [InlineData(5_000, 2)]   // FAT16 — 2-byte entries
    [InlineData(70_000, 4)]  // FAT32 — 4-byte entries (>= 65525 clusters by definition)
    public void Reads_free_clusters_from_the_FAT(int clusters, int entryBytes)
    {
        using var dir = new TempDirectory();
        // Clusters 0..9 allocated, 10..19 free, 20..29 allocated, 30..end free.
        var path = BuildFat(dir.Path, clusters, entryBytes, n => n is (>= 10 and < 20) or >= 30);

        using var fs = File.OpenRead(path);
        var map = AllocationMap.Read(fs, fs.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains(entryBytes == 4 ? "FAT32" : "FAT16", map.Reason);
        Assert.Equal(2, map.Extents.Count);

        long dataStart = DataStart(entryBytes, clusters);
        Assert.Equal((dataStart + 10 * ClusterBytes, 10 * ClusterBytes), map.Extents[0]);
        Assert.Equal((dataStart + 30 * ClusterBytes, (clusters - 30) * ClusterBytes), map.Extents[1]);
    }

    [Fact]
    public void A_completely_full_FAT_volume_is_refused_rather_than_reported_as_all_free()
    {
        using var dir = new TempDirectory();
        var path = BuildFat(dir.Path, 5_000, 2, _ => false); // nothing free

        using var fs = File.OpenRead(path);
        var map = AllocationMap.Read(fs, fs.Length);

        Assert.False(map.Recognised);
        Assert.Contains("no free clusters", map.Reason);
        Assert.Empty(map.Extents);
    }

    // ---- exFAT -------------------------------------------------------------------------------------

    [Fact]
    public void Reads_free_clusters_from_the_exFAT_allocation_bitmap()
    {
        using var dir = new TempDirectory();
        // Clusters 2..9 allocated (root + bitmap + data), 10..49 free, 50..59 allocated, 60..99 free.
        var path = BuildExFat(dir.Path, clusterCount: 100,
            allocated: n => n < 10 || n is >= 50 and < 60);

        using var fs = File.OpenRead(path);
        var map = AllocationMap.Read(fs, fs.Length);

        Assert.True(map.Recognised, map.Reason);
        Assert.Contains("exFAT", map.Reason);
        Assert.Equal(2, map.Extents.Count);
        Assert.Equal(40 * ExClusterBytes, map.Extents[0].Length); // clusters 10..49
        Assert.Equal(40 * ExClusterBytes, map.Extents[1].Length); // clusters 60..99
    }

    /// <summary>
    /// REGRESSION, found on a real `newfs_exfat` volume 2026-08-07. The parser read
    /// BytesPerSectorShift/SectorsPerClusterShift at 0x68/0x69, which are actually FileSystemRevision
    /// (0x0100) and VolumeFlags — so every genuine exFAT volume read a sector shift of 0 and was refused
    /// as "out-of-range geometry". The shifts live at 0x6C/0x6D.
    ///
    /// This fixture writes a REAL revision (0x0100) at 0x68 — a value that is an invalid shift — while
    /// putting valid shifts at 0x6C/0x6D. A parser reading the old offsets refuses it; a correct one
    /// parses it. That asymmetry is the whole point: it cannot pass by agreeing with the parser.
    /// </summary>
    [Fact]
    public void ExFat_shift_fields_are_read_at_0x6C_not_0x68()
    {
        using var dir = new TempDirectory();
        var path = BuildExFat(dir.Path, clusterCount: 100, allocated: n => n < 10);

        var boot = File.ReadAllBytes(path).AsSpan(0, 512).ToArray();
        Assert.Equal(0x00, boot[0x68]);           // FileSystemRevision low  — invalid as a shift
        Assert.Equal(0x01, boot[0x69]);           // FileSystemRevision high — v1.00
        Assert.Equal(9, boot[0x6C]);              // the real BytesPerSectorShift
        Assert.Equal(0, boot[0x6D]);              // the real SectorsPerClusterShift

        using var fs = File.OpenRead(path);
        Assert.True(AllocationMap.Read(fs, fs.Length).Recognised);
    }

    // ---- fail-closed -------------------------------------------------------------------------------

    [Theory]
    [InlineData("random noise")]
    [InlineData("all zeroes")]
    public void Unrecognisable_layouts_refuse_with_a_reason_and_never_return_a_partial_map(string kind)
    {
        var data = new byte[1 << 20];
        if (kind == "random noise") new Random(3).NextBytes(data);

        var map = AllocationMap.Read(new MemoryStream(data), data.Length);

        Assert.False(map.Recognised);
        Assert.False(string.IsNullOrWhiteSpace(map.Reason));
        Assert.Empty(map.Extents); // the caller must full-scan; a half-map would silently shrink the surface
    }

    [Fact]
    public void A_GPT_disk_with_no_recognised_partition_is_refused_with_a_reason()
    {
        // One used GPT entry (LBA 100..300) whose bytes are left zeroed — not any filesystem this round
        // recognises. The protective MBR must route to the GPT parser, not to the old "four primary
        // partitions" MBR path, and the GPT table itself must be read and then refused with a reason.
        var disk = BuildGptDisk(sectorSize: 512, totalSectors: 400,
            partitions: new (long, long, byte[]?)[] { (100, 300, null) });

        var map = AllocationMap.Read(new MemoryStream(disk), disk.Length);

        Assert.False(map.Recognised);
        Assert.Contains("GPT", map.Reason);
        Assert.Empty(map.Extents);
    }

    [Fact]
    public void Finds_a_FAT_volume_inside_a_GPT_partition()
    {
        using var dir = new TempDirectory();
        var inner = BuildFat(dir.Path, 5_000, 2, n => n >= 30);
        var volume = File.ReadAllBytes(inner);

        const int sectorSize = 512;
        const long firstLba = 100;
        long volumeSectors = (volume.Length + sectorSize - 1) / sectorSize;
        long lastLba = firstLba + volumeSectors - 1;
        long totalSectors = lastLba + 16;

        var disk = BuildGptDisk(sectorSize, totalSectors,
            new (long, long, byte[]?)[] { (firstLba, lastLba, volume) });

        var map = AllocationMap.Read(new MemoryStream(disk), disk.Length);

        Assert.True(map.Recognised, map.Reason);
        // free clusters run [30,5000) inside the FAT volume; the pre-partition gap [0, firstLba*sectorSize)
        // is now ALSO reported (B1 fix) — so the exact FAT extent is checked by value, not by index.
        long expectedOffset = firstLba * sectorSize + DataStart(2, 5_000) + 30L * ClusterBytes;
        long expectedLength = (5_000L - 30L) * ClusterBytes;
        Assert.Contains((expectedOffset, expectedLength), map.Extents);
        Assert.Contains((0L, firstLba * sectorSize), map.Extents); // the pre-partition gap
    }

    [Fact]
    public void Finds_a_volume_inside_a_4Kn_GPT_disk()
    {
        using var dir = new TempDirectory();
        var inner = BuildFat(dir.Path, 5_000, 2, n => n >= 30);
        var volume = File.ReadAllBytes(inner);

        const int sectorSize = 4096; // the header sits at byte 4096, not 512 — the second probe must find it
        const long firstLba = 10;
        long volumeSectors = (volume.Length + sectorSize - 1) / sectorSize;
        long lastLba = firstLba + volumeSectors - 1;
        long totalSectors = lastLba + 4;

        var disk = BuildGptDisk(sectorSize, totalSectors,
            new (long, long, byte[]?)[] { (firstLba, lastLba, volume) });

        var map = AllocationMap.Read(new MemoryStream(disk), disk.Length);

        Assert.True(map.Recognised, map.Reason);
        long expectedOffset = firstLba * sectorSize + DataStart(2, 5_000) + 30L * ClusterBytes;
        long expectedLength = (5_000L - 30L) * ClusterBytes;
        Assert.Contains((expectedOffset, expectedLength), map.Extents);
        Assert.Contains((0L, firstLba * sectorSize), map.Extents); // the pre-partition gap
    }

    /// <summary>A seized image's GPT entries are hostile input: <c>FirstLba</c>/<c>LastLba</c> are raw
    /// signed 64-bit fields, and <c>firstLba * sectorSize</c> is unchecked arithmetic that can wrap. None
    /// of these may throw or hang — every one must come back as a clean refusal (mirrors
    /// <see cref="ApfsAllocationMapTests.Hostile_counts_and_addresses_never_throw_or_overflow"/> for the
    /// GPT/MBR entry point, which had no equivalent fuzz coverage of its own).</summary>
    [Theory]
    [InlineData(long.MaxValue)]        // firstLba * 512 overflows a long
    [InlineData(long.MaxValue / 2)]    // still overflows once (lastLba - firstLba + 1) * 512 is applied
    [InlineData(-1)]                   // negative — must be rejected, not treated as "before the disk"
    [InlineData(long.MinValue)]        // most negative signed value — arithmetic negation traps live here
    public void Gpt_hostile_lba_values_never_throw_or_overflow(long firstLba)
    {
        var disk = BuildGptDisk(sectorSize: 512, totalSectors: 400,
            partitions: new (long, long, byte[]?)[] { (firstLba, firstLba + 10, null) });

        AllocationMap.FreeSpace? map = null;
        var ex = Record.Exception(() => map = AllocationMap.Read(new MemoryStream(disk), disk.Length));

        Assert.Null(ex);
        Assert.False(map!.Recognised); // fail-open is the contract — a hostile entry must never be silently accepted
    }

    /// <summary>The GPT header's own entry-array geometry (LBA, count, size) is likewise hostile input —
    /// checked BEFORE the table is even read, but the checks themselves must not throw on the values
    /// they are rejecting.</summary>
    [Fact]
    public void Gpt_hostile_header_geometry_never_throws_or_overflows()
    {
        var disk = new byte[400 * 512];
        disk[0x1FE] = 0x55; disk[0x1FF] = 0xAA;
        disk[0x1BE + 4] = 0xEE; // protective MBR

        var hdr = new byte[512];
        "EFI PART"u8.CopyTo(hdr.AsSpan(0));
        BinaryPrimitives.WriteInt64LittleEndian(hdr.AsSpan(0x48), long.MaxValue / 512); // entryArrayLba: overflows * sectorSize
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0x50), uint.MaxValue);       // entryCount: far past the 256 cap
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0x54), uint.MaxValue);       // entrySize: far past the 4096 cap
        hdr.CopyTo(disk.AsSpan(512, 512));

        AllocationMap.FreeSpace? map = null;
        var ex = Record.Exception(() => map = AllocationMap.Read(new MemoryStream(disk), disk.Length));

        Assert.Null(ex);
        Assert.False(map!.Recognised);
    }

    [Fact]
    public void One_unrecognised_partition_refuses_the_whole_map_naming_it()
    {
        using var dir = new TempDirectory();
        var inner = BuildFat(dir.Path, 5_000, 2, n => n >= 30);
        var volume = File.ReadAllBytes(inner);

        const int sectorSize = 512;
        const long firstLba = 100;
        long volumeSectors = (volume.Length + sectorSize - 1) / sectorSize;
        long lastLba = firstLba + volumeSectors - 1;
        long secondFirstLba = lastLba + 50;   // zero-filled — no filesystem this reader recognises
        long secondLastLba = secondFirstLba + 99;
        long totalSectors = secondLastLba + 16;

        var disk = BuildGptDisk(sectorSize, totalSectors, new (long, long, byte[]?)[]
        {
            (firstLba, lastLba, volume),
            (secondFirstLba, secondLastLba, null),
        });

        var map = AllocationMap.Read(new MemoryStream(disk), disk.Length);

        Assert.False(map.Recognised);
        Assert.Contains("partition #2", map.Reason);
        Assert.Empty(map.Extents);
    }

    [Fact]
    public void Gap_between_two_partitions_is_reported_as_a_free_extent()
    {
        using var dir = new TempDirectory();
        var inner = BuildFat(dir.Path, 5_000, 2, n => n >= 30);
        var volume = File.ReadAllBytes(inner);

        const int sectorSize = 512;
        const long firstLba = 100;
        long volumeSectors = (volume.Length + sectorSize - 1) / sectorSize;
        long firstLastLba = firstLba + volumeSectors - 1;
        const long gapSectors = 40;
        long secondFirstLba = firstLastLba + 1 + gapSectors;
        long secondLastLba = secondFirstLba + volumeSectors - 1;
        long totalSectors = secondLastLba + 1;

        var disk = BuildGptDisk(sectorSize, totalSectors, new (long, long, byte[]?)[]
        {
            (firstLba, firstLastLba, volume),
            (secondFirstLba, secondLastLba, volume),
        });

        var map = AllocationMap.Read(new MemoryStream(disk), disk.Length);

        Assert.True(map.Recognised, map.Reason);
        long gapOffset = (firstLastLba + 1) * sectorSize;
        long gapLength = gapSectors * sectorSize;
        Assert.Contains((gapOffset, gapLength), map.Extents);
    }

    // ---- shared plumbing ------------------------------------------------------------------------------

    [Fact]
    public void FreeRunBuilder_merges_adjacent_runs_and_coalesces_an_unsorted_union()
    {
        var b = new AllocationMap.FreeRunBuilder();
        b.Add(0, 100);
        b.Add(100, 50);  // adjacent to the run Add() is building — merges without waiting for Finish()
        b.Add(500, 20);  // not adjacent — a separate run
        // Arrives out of order and overlaps/touches the [0,150) run built above — only Finish() can fix this up.
        b.Union(new (long, long)[] { (200, 100), (150, 50) });

        var extents = b.Finish();

        Assert.Equal(new (long, long)[] { (0, 300), (500, 20) }, extents);
        Assert.False(b.Overflowed);
    }

    [Theory]
    [InlineData(1000, 8000)]   // exact whole 64-bit words
    [InlineData(1000, 7997)]   // a unitCount short of a byte boundary — exercises the tail path
    [InlineData(9, 61)]        // small enough to be all tail, no fast-path word ever taken
    public void BitRuns_word_fast_path_matches_a_bit_by_bit_walk(int byteLength, long unitCount)
    {
        var bits = new byte[byteLength];
        new Random(7).NextBytes(bits);

        var fast = new List<(long, long)>();
        AllocationMap.BitRuns(bits, firstUnit: 1000, unitCount, (u, n) => fast.Add((u, n)));

        var naive = new List<(long, long)>();
        long runStart = -1;
        for (long i = 0; i < unitCount; i++)
        {
            bool allocated = (bits[(int)(i >> 3)] & (1 << (int)(i & 7))) != 0;
            if (allocated)
            {
                if (runStart >= 0) { naive.Add((1000 + runStart, i - runStart)); runStart = -1; }
            }
            else if (runStart < 0) runStart = i;
        }
        if (runStart >= 0) naive.Add((1000 + runStart, unitCount - runStart));

        Assert.Equal(naive, fast);
    }

    [Fact]
    public void Magic_match_that_fails_validation_is_refused_not_misread_as_the_next_filesystem()
    {
        using var dir = new TempDirectory();
        var path = BuildExFat(dir.Path, clusterCount: 100, allocated: n => n < 10);

        var bytes = File.ReadAllBytes(path);
        bytes[0x6C] = 0; // BytesPerSectorShift = 0 — invalid (must be 9..12) — but the "EXFAT   " magic still matches

        var map = AllocationMap.Read(new MemoryStream(bytes), bytes.Length);

        Assert.False(map.Recognised);
        Assert.Contains("exFAT", map.Reason); // refused as a broken exFAT volume, never silently reparsed as FAT
    }

    [Fact]
    public void Finds_a_FAT_volume_inside_an_MBR_partition()
    {
        using var dir = new TempDirectory();
        var inner = BuildFat(dir.Path, 5_000, 2, n => n >= 30);
        var volume = File.ReadAllBytes(inner);

        const int partOffset = 1024 * 512; // partition starts at LBA 1024
        var disk = new byte[partOffset + volume.Length];
        volume.CopyTo(disk, partOffset);
        disk[0x1FE] = 0x55; disk[0x1FF] = 0xAA;
        disk[0x1BE + 4] = 0x0B; // FAT32 CHS
        BinaryPrimitives.WriteUInt32LittleEndian(disk.AsSpan(0x1BE + 8), 1024);
        BinaryPrimitives.WriteUInt32LittleEndian(disk.AsSpan(0x1BE + 12), (uint)(volume.Length / 512));

        var map = AllocationMap.Read(new MemoryStream(disk), disk.Length);

        Assert.True(map.Recognised, map.Reason);
        long expectedOffset = partOffset + DataStart(2, 5_000) + 30L * ClusterBytes;
        long expectedLength = (5_000L - 30L) * ClusterBytes;
        Assert.Contains((expectedOffset, expectedLength), map.Extents);
        Assert.Contains((0L, (long)partOffset), map.Extents); // the pre-partition gap (B1 fix)
    }

    // ---- fixtures ----------------------------------------------------------------------------------

    /// <summary>A GPT disk: protective MBR at LBA 0, header at LBA 1, a 128-entry/128-byte-entry table at
    /// LBA 2, and each partition's bytes written at its own first LBA. CRC32 fields are left zero — the
    /// reader under test does not check them (each partition validates itself via its own filesystem
    /// magic/checksum instead).</summary>
    private static byte[] BuildGptDisk(int sectorSize, long totalSectors, IReadOnlyList<(long FirstLba, long LastLba, byte[]? Data)> partitions)
    {
        const int entryArrayLba = 2;
        const int entryCount = 128, entrySize = 128;
        var disk = new byte[totalSectors * sectorSize];

        disk[0x1FE] = 0x55; disk[0x1FF] = 0xAA;
        disk[0x1BE + 4] = 0xEE; // protective MBR — the real table is GPT

        var hdr = new byte[sectorSize];
        "EFI PART"u8.CopyTo(hdr.AsSpan(0));
        BinaryPrimitives.WriteInt64LittleEndian(hdr.AsSpan(0x48), entryArrayLba);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0x50), entryCount);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(0x54), entrySize);
        hdr.CopyTo(disk.AsSpan(sectorSize, sectorSize));

        var table = new byte[entryCount * entrySize];
        for (int i = 0; i < partitions.Count; i++)
        {
            var e = table.AsSpan(i * entrySize, entrySize);
            e[0] = 0x01; // any non-zero type GUID byte marks the slot used
            BinaryPrimitives.WriteInt64LittleEndian(e.Slice(0x20), partitions[i].FirstLba);
            BinaryPrimitives.WriteInt64LittleEndian(e.Slice(0x28), partitions[i].LastLba);
        }
        table.CopyTo(disk.AsSpan(entryArrayLba * sectorSize, table.Length));

        foreach (var p in partitions)
            p.Data?.CopyTo(disk.AsSpan((int)(p.FirstLba * sectorSize), p.Data.Length));

        return disk;
    }

    private const int SectorBytes = 512;
    private const int ClusterBytes = SectorBytes;   // 1 sector/cluster keeps the arithmetic readable
    private const int ExClusterBytes = SectorBytes;
    private const int ReservedSectors = 32;

    private static long DataStart(int entryBytes, int clusters)
        => (ReservedSectors + FatSectors(entryBytes, clusters)) * (long)SectorBytes;

    private static long FatSectors(int entryBytes, int clusters)
        => ((clusters + 2L) * entryBytes + SectorBytes - 1) / SectorBytes;

    /// <summary>A sparse FAT16/FAT32 volume: boot sector + one FAT, sized so the cluster count lands in
    /// the band that defines the type. <paramref name="free"/> takes a 0-based data-cluster index.</summary>
    private static string BuildFat(string dir, int clusters, int entryBytes, Func<int, bool> free)
    {
        long fatSectors = FatSectors(entryBytes, clusters);
        long totalSectors = ReservedSectors + fatSectors + clusters;
        var path = Path.Combine(dir, $"fat{entryBytes * 8}.img");

        using var fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite);
        fs.SetLength(totalSectors * SectorBytes);

        var boot = new byte[SectorBytes];
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0B), SectorBytes);
        boot[0x0D] = 1;                                                     // sectors per cluster
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0E), ReservedSectors);
        boot[0x10] = 1;                                                     // one FAT
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x11), 0);     // no fixed root dir
        BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x20), (uint)totalSectors);
        if (entryBytes == 2)
            BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x16), (ushort)fatSectors);
        else
            BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x24), (uint)fatSectors);
        fs.Write(boot);

        // A non-zero FAT entry means allocated; the value itself is irrelevant to the free map.
        var fat = new byte[fatSectors * SectorBytes];
        for (int n = 0; n < clusters; n++)
        {
            if (free(n)) continue;
            int at = (n + 2) * entryBytes;
            if (entryBytes == 2) BinaryPrimitives.WriteUInt16LittleEndian(fat.AsSpan(at), 0xFFF8);
            else BinaryPrimitives.WriteUInt32LittleEndian(fat.AsSpan(at), 0x0FFF_FFF8);
        }
        fs.Seek(ReservedSectors * SectorBytes, SeekOrigin.Begin);
        fs.Write(fat);
        return path;
    }

    /// <summary>A sparse exFAT volume: boot sector, a root directory holding the 0x81 allocation-bitmap
    /// entry, and the bitmap itself. Root is cluster 2, bitmap cluster 3.</summary>
    private static string BuildExFat(string dir, int clusterCount, Func<int, bool> allocated)
    {
        const int heapOffsetSectors = 64;
        var path = Path.Combine(dir, "exfat.img");
        long total = (heapOffsetSectors + clusterCount) * (long)SectorBytes;

        using var fs = new FileStream(path, FileMode.Create, FileAccess.ReadWrite);
        fs.SetLength(total);

        var boot = new byte[SectorBytes];
        "EXFAT   "u8.CopyTo(boot.AsSpan(3));
        BinaryPrimitives.WriteUInt64LittleEndian(boot.AsSpan(0x48), (ulong)(total / SectorBytes));
        BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x50), 32);                 // FatOffset
        BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x54), 16);                 // FatLength
        BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x58), heapOffsetSectors);  // ClusterHeapOffset
        BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x5C), (uint)clusterCount);
        BinaryPrimitives.WriteUInt32LittleEndian(boot.AsSpan(0x60), 2);                  // root cluster
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x68), 0x0100);             // FileSystemRevision v1.00
        boot[0x6C] = 9;                                                                  // BytesPerSectorShift
        boot[0x6D] = 0;                                                                  // SectorsPerClusterShift
        boot[0x6E] = 1;                                                                  // NumberOfFats
        fs.Write(boot);

        long HeapAt(int cluster) => (heapOffsetSectors + (cluster - 2L)) * SectorBytes;

        var root = new byte[SectorBytes];
        root[0] = 0x81;                                                                  // allocation bitmap
        BinaryPrimitives.WriteUInt32LittleEndian(root.AsSpan(20), 3);                    // bitmap first cluster
        BinaryPrimitives.WriteInt64LittleEndian(root.AsSpan(24), (clusterCount + 7) / 8);
        fs.Seek(HeapAt(2), SeekOrigin.Begin);
        fs.Write(root);

        var bitmap = new byte[(clusterCount + 7) / 8];
        for (int n = 0; n < clusterCount; n++)
            if (allocated(n)) bitmap[n >> 3] |= (byte)(1 << (n & 7));
        fs.Seek(HeapAt(3), SeekOrigin.Begin);
        fs.Write(bitmap);
        return path;
    }
}
