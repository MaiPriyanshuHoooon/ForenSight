using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The NTFS directory-index ($I30) walk that lets <c>WindowsRawVolumeReader</c> resolve ONE path by
/// reading a handful of directory records instead of parsing the whole $MFT (measured 93s on a real
/// 353k-record Windows 11 ARM64 host for a single hive open). Every volume here is synthetic — never
/// real case data — built the same way <c>WindowsArtifactsPageHibernationTests</c> already builds
/// synthetic FILE records, extended with a real root directory record (entry 5) carrying $INDEX_ROOT
/// and $INDEX_ALLOCATION:$I30 attributes, which none of the existing fixtures needed (the full-index
/// route resolves entry 5 via a hardcoded "root is empty string" seed and never reads its bytes).
/// </summary>
public sealed class WindowsRawVolumeReaderDirectoryWalkTests
{
    private const int BytesPerSector = 512;
    private const int BytesPerCluster = 4096;
    private const int RecordSize = 1024;
    private const long MftLcn = 2;
    private const uint RootEntry = 5;
    private const uint FileEntry = 24;

    private static CollectionContext NewContext() => new()
    {
        TargetPath = "C:",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.Windows,
    };

    // ---- shared record/attribute builders (mirrors WindowsArtifactsPageHibernationTests) -----------

    private static byte[] EncodeDataRun(ulong length, long offsetDelta)
    {
        var lengthBytes = MinimalUnsignedLeBytes(length);
        var offsetBytes = offsetDelta == 0 ? Array.Empty<byte>() : MinimalSignedLeBytes(offsetDelta);
        var result = new byte[1 + lengthBytes.Length + offsetBytes.Length];
        result[0] = (byte)((offsetBytes.Length << 4) | lengthBytes.Length);
        lengthBytes.CopyTo(result, 1);
        offsetBytes.CopyTo(result, 1 + lengthBytes.Length);
        return result;
    }

    private static byte[] MinimalUnsignedLeBytes(ulong value)
    {
        if (value == 0) return new byte[] { 0 };
        var bytes = new List<byte>();
        while (value != 0) { bytes.Add((byte)(value & 0xFF)); value >>= 8; }
        return bytes.ToArray();
    }

    private static byte[] MinimalSignedLeBytes(long value)
    {
        var bytes = new List<byte>();
        do { bytes.Add((byte)(value & 0xFF)); value >>= 8; } while (value != 0 && value != -1);
        // Ensure the sign is unambiguous in the last byte, like a real NTFS-encoded run offset.
        var last = bytes[^1];
        if (value == 0 && (last & 0x80) != 0) bytes.Add(0);
        else if (value == -1 && (last & 0x80) == 0) bytes.Add(0xFF);
        return bytes.ToArray();
    }

    private static byte[] EncodeDataRuns(params (ulong Length, long OffsetDelta)[] runs)
    {
        using var ms = new MemoryStream();
        foreach (var (length, offsetDelta) in runs)
            ms.Write(EncodeDataRun(length, offsetDelta));
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private static byte[] BuildNonResidentAttribute(
        uint type, string? name, long startVcn, long endVcn, long allocatedSize, long actualSize, long initializedSize, byte[] runBytes)
    {
        const int headerLen = 64;
        var nameBytes = name is null ? Array.Empty<byte>() : Encoding.Unicode.GetBytes(name);
        var runOffset = headerLen + nameBytes.Length;
        var padded = (runOffset + runBytes.Length + 7) & ~7;
        var attr = new byte[padded];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), type);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)padded);
        attr[8] = 1; // non-resident
        attr[9] = (byte)(nameBytes.Length / 2);
        if (nameBytes.Length > 0)
            BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x0A), headerLen);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(16), startVcn);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(24), endVcn);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(32), (ushort)runOffset);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), allocatedSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), actualSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(56), initializedSize);
        nameBytes.CopyTo(attr.AsSpan(headerLen));
        runBytes.CopyTo(attr.AsSpan(runOffset));
        return attr;
    }

    private static byte[] BuildResidentDataAttribute(byte[] body)
    {
        var attr = new byte[Math.Max((24 + body.Length + 7) & ~7, 24)];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)attr.Length);
        attr[8] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), (uint)body.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        body.CopyTo(attr.AsSpan(24));
        return attr;
    }

    private static byte[] BuildStandardInfoAttribute(long created, long modified)
    {
        var attr = new byte[72];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), 72);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(24), created);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(32), modified);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), created);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), created);
        return attr;
    }

    private static byte[] BuildFileNameAttribute(string fileName, long parentRecord, byte ns = 1)
    {
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int fnContent = 66 + nameBytes.Length;
        int fnLen = (24 + fnContent + 7) & ~7;
        var attr = new byte[fnLen];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)fnLen);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), (uint)fnContent);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        const int c = 24;
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(c), parentRecord);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(c + 40), 4096);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(c + 48), 1234);
        attr[c + 64] = (byte)fileName.Length;
        attr[c + 65] = ns; // 1 = Win32, 2 = DOS 8.3
        nameBytes.CopyTo(attr.AsSpan(c + 66));
        return attr;
    }

    /// <summary>One INDEX_ENTRY: 48-bit entry number + 16-bit sequence file reference, then a
    /// $FILE_NAME key. 8-byte aligned, like real NTFS entries.</summary>
    private static byte[] BuildIndexEntry(string name, uint entryNumber, ushort sequence, byte ns = 1)
    {
        var nameBytes = Encoding.Unicode.GetBytes(name);
        var keyLen = 66 + nameBytes.Length;
        var entryLen = (16 + keyLen + 7) & ~7;
        var e = new byte[entryLen];
        var fileRef = entryNumber | ((ulong)sequence << 48);
        BinaryPrimitives.WriteUInt64LittleEndian(e.AsSpan(0), fileRef);
        BinaryPrimitives.WriteUInt16LittleEndian(e.AsSpan(8), (ushort)entryLen);
        BinaryPrimitives.WriteUInt16LittleEndian(e.AsSpan(10), (ushort)keyLen);
        e[16 + 64] = (byte)name.Length;
        e[16 + 65] = ns; // 1 = Win32, 2 = DOS 8.3
        nameBytes.CopyTo(e.AsSpan(16 + 66));
        return e;
    }

    /// <summary>A resident $BITMAP:$I30 attribute — one bit per INDX block in file order, bit 0 of
    /// byte 0 is block 0. NTFS marks a bit 0 the instant it frees that block; the walk must treat that
    /// exactly like "block does not exist" regardless of what bytes still sit there.</summary>
    private static byte[] BuildBitmapAttribute(params bool[] blockIsLive)
    {
        var bits = new byte[(blockIsLive.Length + 7) / 8];
        for (var i = 0; i < blockIsLive.Length; i++)
            if (blockIsLive[i])
                bits[i / 8] |= (byte)(1 << (i % 8));

        var nameBytes = Encoding.Unicode.GetBytes("$I30");
        const int nameOffset = 24;
        var contentOffset = nameOffset + nameBytes.Length;
        var attrLen = (contentOffset + bits.Length + 7) & ~7;
        var attr = new byte[attrLen];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0xB0);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)attrLen);
        attr[8] = 0; // resident
        attr[9] = (byte)(nameBytes.Length / 2);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x0A), nameOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), (uint)bits.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), (ushort)contentOffset);
        nameBytes.CopyTo(attr.AsSpan(nameOffset));
        bits.CopyTo(attr.AsSpan(contentOffset));
        return attr;
    }

    /// <summary>The zero-key LAST_ENTRY terminator every real INDEX node ends with.</summary>
    private static byte[] LastEntryMarker()
    {
        var e = new byte[16];
        BinaryPrimitives.WriteUInt16LittleEndian(e.AsSpan(8), 16);
        BinaryPrimitives.WriteUInt16LittleEndian(e.AsSpan(12), 0x0002); // INDEX_ENTRY_END
        return e;
    }

    /// <summary>A resident $INDEX_ROOT:$I30 attribute wrapping the given already-terminated entry
    /// stream (caller appends <see cref="LastEntryMarker"/> itself, matching real NTFS nodes).</summary>
    private static byte[] BuildIndexRootAttribute(byte[] entries, int indexBlockSize = BytesPerCluster)
    {
        var nameBytes = Encoding.Unicode.GetBytes("$I30");
        const int nameOffset = 24;
        var contentOffset = nameOffset + nameBytes.Length;
        var content = new byte[32 + entries.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(0), 0x30);   // indexed attr = $FILE_NAME
        BinaryPrimitives.WriteUInt32LittleEndian(content.AsSpan(4), 1);     // collation = FILENAME
        BinaryPrimitives.WriteInt32LittleEndian(content.AsSpan(8), indexBlockSize);
        BinaryPrimitives.WriteInt32LittleEndian(content.AsSpan(12), 1);
        BinaryPrimitives.WriteInt32LittleEndian(content.AsSpan(16), 16);              // offsetToFirstEntry
        BinaryPrimitives.WriteInt32LittleEndian(content.AsSpan(20), 16 + entries.Length); // totalSize
        BinaryPrimitives.WriteInt32LittleEndian(content.AsSpan(24), 16 + entries.Length); // allocatedSize
        entries.CopyTo(content, 32);

        var attrLen = (24 + nameBytes.Length + content.Length + 7) & ~7;
        var attr = new byte[attrLen];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x90);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)attrLen);
        attr[8] = 0; // resident
        attr[9] = (byte)(nameBytes.Length / 2);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x0A), nameOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), (uint)content.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), (ushort)contentOffset);
        nameBytes.CopyTo(attr.AsSpan(nameOffset));
        content.CopyTo(attr.AsSpan(contentOffset));
        return attr;
    }

    /// <summary>One 4096-byte INDX block: signature, an update-sequence array over
    /// <paramref name="sectorCount"/> 512-byte sectors, then the INDEX_HEADER + entries. When
    /// <paramref name="corruptFixup"/> is set, one sector-end placeholder is deliberately wrong so
    /// <c>ApplyFixup</c> must reject it.</summary>
    private static byte[] BuildIndxBlock(byte[] entries, int blockSize = BytesPerCluster, bool corruptFixup = false)
    {
        const ushort usn = 0x0001;
        var sectorCount = blockSize / BytesPerSector;
        var usaCount = sectorCount + 1;
        const int usaOffset = 0x28;
        var usaBytes = usaCount * 2;
        var entriesStart = usaOffset + usaBytes;
        // Round the entries start up to keep the fixture simple; real NTFS packs tighter but any
        // internally-consistent layout parses identically through this reader.
        entriesStart = (entriesStart + 7) & ~7;

        var block = new byte[blockSize];
        "INDX"u8.CopyTo(block);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(4), usaOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(6), (ushort)usaCount);
        BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(usaOffset), usn); // the update sequence number itself

        const int blockHeaderStart = 0x18;
        BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(blockHeaderStart), entriesStart - blockHeaderStart);
        BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(blockHeaderStart + 4), entriesStart - blockHeaderStart + entries.Length);
        BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(blockHeaderStart + 8), entriesStart - blockHeaderStart + entries.Length);
        entries.CopyTo(block.AsSpan(entriesStart));

        for (var s = 0; s < usaCount - 1; s++)
        {
            var original = (ushort)(0xCC00 + s); // arbitrary marker, restored by a correct fixup
            BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(usaOffset + 2 + s * 2), original);
            var sectorEnd = (s + 1) * BytesPerSector - 2;
            var placeholder = corruptFixup && s == 0 ? (ushort)0xDEAD : usn;
            BinaryPrimitives.WriteUInt16LittleEndian(block.AsSpan(sectorEnd), placeholder);
        }
        return block;
    }

    private static byte[] BuildRecordShell(uint entryNumber, ushort sequence, bool isDirectory, params byte[][] attributes)
    {
        var rec = new byte[RecordSize];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x10), sequence);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), (ushort)(0x01 | (isDirectory ? 0x02 : 0x00)));
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), RecordSize);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x2C), entryNumber);

        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x32), 0xAAAA);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x34), 0xBBBB);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(1022), 0x0001);

        var p = 0x38;
        foreach (var attr in attributes)
        {
            attr.CopyTo(rec.AsSpan(p));
            p += attr.Length;
        }
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x18), (uint)(p + 4));
        return rec;
    }

    /// <summary>Places $MFT's bootstrap record, a root directory record (entry 5) and a target file
    /// record (entry 24, "SOFTWARE", 10-byte resident body) on a synthetic volume, with the root's
    /// $INDEX_ROOT/$INDEX_ALLOCATION/$BITMAP shaped by the caller. <paramref name="extraRecords"/> lets
    /// a test drop additional FILE records anywhere in the same table (e.g. a stale target for a freed
    /// block's entry, or an intermediate directory for a multi-component path).</summary>
    private static WindowsRawVolumeReader BuildVolume(
        byte[] rootIndexRootAttribute, byte[]? rootIndexAllocationAttribute, byte[]? indxBlockRegion,
        ushort fileSequence = 1, long fileNameParentEntry = RootEntry, byte[]? bitmapAttribute = null,
        bool fileIsDirectory = false, int bytesPerSector = BytesPerSector,
        IEnumerable<(uint EntryNumber, byte[] Record)>? extraRecords = null)
    {
        var fileRecord = BuildRecordShell(FileEntry, fileSequence, fileIsDirectory,
            BuildStandardInfoAttribute(DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc()),
            BuildFileNameAttribute("SOFTWARE", fileNameParentEntry),
            BuildResidentDataAttribute(Encoding.ASCII.GetBytes("0123456789")));

        var rootAttrs = new List<byte[]> { rootIndexRootAttribute };
        if (rootIndexAllocationAttribute is not null)
            rootAttrs.Add(rootIndexAllocationAttribute);
        if (bitmapAttribute is not null)
            rootAttrs.Add(bitmapAttribute);
        var rootRecord = BuildRecordShell(RootEntry, sequence: 1, isDirectory: true, rootAttrs.ToArray());

        // $MFT's own $DATA run must be declared LARGE ENOUGH to cover entry 24 by LOGICAL stream
        // position (entryNumber * RecordSize) — ReadRawFileRecord seeks into the reassembled $MFT
        // stream, not raw volume bytes, and OpenMftStream/Mft only ever reads up to the stream's own
        // declared run coverage. A single contiguous run means logical offset == physical volume
        // offset (minus MftLcn*cluster), so placing records at MftLcn*cluster + entryNumber*RecordSize
        // below lines up with both.
        const int mftClusters = 8; // 8*4096 = 32768 bytes = 32 records — comfortably covers entry 24
        var mftData = BuildNonResidentAttribute(0x80, null, 0, mftClusters - 1,
            (long)mftClusters * BytesPerCluster, (long)mftClusters * BytesPerCluster, (long)mftClusters * BytesPerCluster,
            EncodeDataRuns(((ulong)mftClusters, MftLcn)));
        var mftRecord = BuildRecordShell(0, sequence: 1, isDirectory: false, mftData);

        // $MFT layout: entry N at MftLcn*cluster + N*RecordSize. The INDX block (if any) lives further
        // out, addressed by its own cluster run — clear of the record table.
        const long indxLcn = 50;
        var volumeSize = Math.Max((MftLcn + mftClusters) * BytesPerCluster, (indxLcn + 8) * BytesPerCluster);
        var volume = new byte[volumeSize];
        Array.Copy(mftRecord, 0, volume, MftLcn * BytesPerCluster, mftRecord.Length);
        Array.Copy(rootRecord, 0, volume, MftLcn * BytesPerCluster + RootEntry * RecordSize, rootRecord.Length);
        Array.Copy(fileRecord, 0, volume, MftLcn * BytesPerCluster + FileEntry * RecordSize, fileRecord.Length);
        if (indxBlockRegion is not null)
            Array.Copy(indxBlockRegion, 0, volume, indxLcn * BytesPerCluster, indxBlockRegion.Length);
        if (extraRecords is not null)
            foreach (var (entryNumber, record) in extraRecords)
                Array.Copy(record, 0, volume, MftLcn * BytesPerCluster + entryNumber * RecordSize, record.Length);

        var geometry = new NtfsBootSector(bytesPerSector, BytesPerCluster / bytesPerSector, BytesPerCluster, MftLcn, RecordSize);
        return WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry);
    }

    private const long IndxLcn = 50;

    // ================================================================================================

    [Fact]
    public void Walk_FindsFileViaResidentIndexRoot_WithoutBuildingFullIndex()
    {
        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null);
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.False(reader.DebugFullIndexBuilt, "a resident $INDEX_ROOT hit must not force the full $MFT index build");
    }

    [Fact]
    public void Walk_FindsFileViaIndexAllocationBlock_WhenIndexRootHasNoMatch()
    {
        var rootEntries = LastEntryMarker(); // root's own resident node names nothing
        var indexRoot = BuildIndexRootAttribute(rootEntries);

        using var blockEntries = new MemoryStream();
        blockEntries.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        blockEntries.Write(LastEntryMarker());
        var indxBlock = BuildIndxBlock(blockEntries.ToArray());

        var allocation = BuildNonResidentAttribute(0xA0, "$I30", 0, 0, BytesPerCluster, BytesPerCluster, BytesPerCluster,
            EncodeDataRuns((1, IndxLcn)));

        using var reader = BuildVolume(indexRoot, allocation, indxBlock, bitmapAttribute: BuildBitmapAttribute(true));
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.False(reader.DebugFullIndexBuilt, "a hit inside $INDEX_ALLOCATION must not force the full $MFT index build");
    }

    [Fact]
    public void Walk_NameAbsentFromACleanDirectory_ReturnsNullWithoutBuildingFullIndex()
    {
        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null);
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\DOES-NOT-EXIST");

        Assert.Null(bytes);
        Assert.False(reader.DebugFullIndexBuilt, "probing a path that is genuinely absent must not force the full $MFT index build");
    }

    [Fact]
    public void Walk_StaleIndexEntrySequence_TreatedAsNotFound_WithoutBuildingFullIndex()
    {
        // The index entry claims sequence 1, but the FILE record actually sitting in that slot is
        // sequence 2 — the record was reused since the index entry was written.
        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null, fileSequence: 2);
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.Null(bytes);
        Assert.False(reader.DebugFullIndexBuilt, "a stale index entry is a clean miss, not a reason to build the full index");
    }

    [Fact]
    public void Walk_CorruptIndxFixup_FallsBackToFullIndex_AndStillResolvesCorrectly()
    {
        var rootEntries = LastEntryMarker();
        var indexRoot = BuildIndexRootAttribute(rootEntries);

        using var blockEntries = new MemoryStream();
        blockEntries.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        blockEntries.Write(LastEntryMarker());
        var indxBlock = BuildIndxBlock(blockEntries.ToArray(), corruptFixup: true);

        var allocation = BuildNonResidentAttribute(0xA0, "$I30", 0, 0, BytesPerCluster, BytesPerCluster, BytesPerCluster,
            EncodeDataRuns((1, IndxLcn)));

        using var reader = BuildVolume(indexRoot, allocation, indxBlock, bitmapAttribute: BuildBitmapAttribute(true));
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.True(reader.DebugFullIndexBuilt, "a corrupt INDX fixup must fall back to the full $MFT index, never silently under-resolve");
        Assert.Contains(ctx.Footprint.Snapshot(), e =>
            e.Detail.Contains("fell back to building the full $MFT index", StringComparison.Ordinal) &&
            e.Detail.Contains("fixup", StringComparison.OrdinalIgnoreCase));
    }

    // ---- code-review follow-ups (B1/B2 $BITMAP, M1-M3, geometry) --------------------------------

    [Fact]
    public void Walk_FreedBlockStaleEntryAheadOfLiveBlock_ResolvesTheLiveRecord()
    {
        var indexRoot = BuildIndexRootAttribute(LastEntryMarker()); // root's own resident node names nothing

        using var freedEntries = new MemoryStream();
        freedEntries.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 99)); // stale slot, wrong sequence
        freedEntries.Write(LastEntryMarker());
        var freedBlock = BuildIndxBlock(freedEntries.ToArray());

        using var liveEntries = new MemoryStream();
        liveEntries.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        liveEntries.Write(LastEntryMarker());
        var liveBlock = BuildIndxBlock(liveEntries.ToArray());

        using var region = new MemoryStream();
        region.Write(freedBlock);
        region.Write(liveBlock);

        var allocation = BuildNonResidentAttribute(0xA0, "$I30", 0, 1, BytesPerCluster * 2, BytesPerCluster * 2, BytesPerCluster * 2,
            EncodeDataRuns((2, IndxLcn)));

        using var reader = BuildVolume(indexRoot, allocation, region.ToArray(),
            bitmapAttribute: BuildBitmapAttribute(false, true)); // block 0 freed, block 1 live
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.False(reader.DebugFullIndexBuilt, "a bitmap-skipped freed block ahead of the live one must not force the full index");
    }

    [Fact]
    public void Walk_FreedBlockStaleEntryForMovedFile_ReturnsCleanMiss()
    {
        var indexRoot = BuildIndexRootAttribute(LastEntryMarker());

        using var freedEntries = new MemoryStream();
        freedEntries.Write(BuildIndexEntry("MOVED.TXT", FileEntry, sequence: 1)); // names a file no longer here
        freedEntries.Write(LastEntryMarker());
        var freedBlock = BuildIndxBlock(freedEntries.ToArray());

        var allocation = BuildNonResidentAttribute(0xA0, "$I30", 0, 0, BytesPerCluster, BytesPerCluster, BytesPerCluster,
            EncodeDataRuns((1, IndxLcn)));

        using var reader = BuildVolume(indexRoot, allocation, freedBlock, bitmapAttribute: BuildBitmapAttribute(false));
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\MOVED.TXT");

        Assert.Null(bytes);
        Assert.False(reader.DebugFullIndexBuilt, "a freed block's stale entry must be a clean miss, not a reason to build the full index");
    }

    [Fact]
    public void Walk_TwoLevelPath_ResolvesThroughIntermediateDirectory()
    {
        const uint dirEntry = 26;

        using var childEntries = new MemoryStream();
        childEntries.Write(BuildIndexEntry("FILE.TXT", FileEntry, sequence: 1));
        childEntries.Write(LastEntryMarker());
        var childIndexRoot = BuildIndexRootAttribute(childEntries.ToArray());
        // The directory's OWN $FILE_NAME (naming root as ITS parent) is required — the walk's parent+
        // name safety net (B2) checks every candidate's $FILE_NAME, including intermediate directories.
        var dirRecord = BuildRecordShell(dirEntry, sequence: 1, isDirectory: true,
            BuildFileNameAttribute("DIR", RootEntry), childIndexRoot);

        var childFileRecord = BuildRecordShell(FileEntry, sequence: 1, isDirectory: false,
            BuildStandardInfoAttribute(DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc()),
            BuildFileNameAttribute("FILE.TXT", dirEntry),
            BuildResidentDataAttribute(Encoding.ASCII.GetBytes("0123456789")));

        using var rootEntries = new MemoryStream();
        rootEntries.Write(BuildIndexEntry("DIR", dirEntry, sequence: 1));
        rootEntries.Write(LastEntryMarker());
        var rootIndexRoot = BuildIndexRootAttribute(rootEntries.ToArray());

        using var reader = BuildVolume(rootIndexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null,
            extraRecords: new[] { (dirEntry, dirRecord), (FileEntry, childFileRecord) });
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\DIR\FILE.TXT");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.False(reader.DebugFullIndexBuilt, "a two-level path must resolve entirely through the directory-index walk");
    }

    [Fact]
    public void Walk_MatchesDos8Dot3Name()
    {
        // Real NTFS carries a Win32 AND a DOS $FILE_NAME on the same record when the long name isn't
        // already 8.3 — both naming the same parent, so the walk's parent+name safety net accepts either.
        var fileRecord = BuildRecordShell(FileEntry, sequence: 1, isDirectory: false,
            BuildStandardInfoAttribute(DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc()),
            BuildFileNameAttribute("SOFTWARE", RootEntry),
            BuildFileNameAttribute("SOFTW~1", RootEntry, ns: 2),
            BuildResidentDataAttribute(Encoding.ASCII.GetBytes("0123456789")));

        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("SOFTW~1", FileEntry, sequence: 1, ns: 2));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null,
            extraRecords: new[] { (FileEntry, fileRecord) });
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTW~1");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
    }

    [Fact]
    public void Walk_MatchesCaseInsensitively()
    {
        // NormalizePath upper-cases the QUERY, so this only proves case-insensitivity if the on-disk
        // name (index entry AND $FILE_NAME) is stored in some other case.
        var fileRecord = BuildRecordShell(FileEntry, sequence: 1, isDirectory: false,
            BuildStandardInfoAttribute(DateTime.UtcNow.ToFileTimeUtc(), DateTime.UtcNow.ToFileTimeUtc()),
            BuildFileNameAttribute("Software", RootEntry),
            BuildResidentDataAttribute(Encoding.ASCII.GetBytes("0123456789")));

        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("Software", FileEntry, sequence: 1));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null,
            extraRecords: new[] { (FileEntry, fileRecord) });
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
    }

    [Fact]
    public void Walk_LastComponentIsDirectory_ReturnsNull()
    {
        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null, fileIsDirectory: true);
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.Null(bytes);
        Assert.False(reader.DebugFullIndexBuilt,
            "a directory as the LAST component must be a clean miss, matching BuildPathIndex which never keys a directory under its own path");
    }

    [Fact]
    public void Walk_FourKSectorGeometry_ResolvesViaWalk_NoFallback()
    {
        using var ms = new MemoryStream();
        ms.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        ms.Write(LastEntryMarker());
        var indexRoot = BuildIndexRootAttribute(ms.ToArray());

        using var reader = BuildVolume(indexRoot, rootIndexAllocationAttribute: null, indxBlockRegion: null, bytesPerSector: 4096);
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.False(reader.DebugFullIndexBuilt,
            "the update-sequence fixup stride is always 512 regardless of the volume's own sector size — a 4Kn geometry must not break it");
    }

    [Fact]
    public void Walk_MissingBitmap_FallsBackToFullIndex_WithDisclosure()
    {
        var rootEntries = LastEntryMarker();
        var indexRoot = BuildIndexRootAttribute(rootEntries);

        using var blockEntries = new MemoryStream();
        blockEntries.Write(BuildIndexEntry("SOFTWARE", FileEntry, sequence: 1));
        blockEntries.Write(LastEntryMarker());
        var indxBlock = BuildIndxBlock(blockEntries.ToArray());

        var allocation = BuildNonResidentAttribute(0xA0, "$I30", 0, 0, BytesPerCluster, BytesPerCluster, BytesPerCluster,
            EncodeDataRuns((1, IndxLcn)));

        using var reader = BuildVolume(indexRoot, allocation, indxBlock); // no $BITMAP attribute at all
        var ctx = NewContext();

        var bytes = reader.TryReadFile("test", ctx, @"C:\SOFTWARE");

        Assert.NotNull(bytes);
        Assert.Equal("0123456789", Encoding.ASCII.GetString(bytes!));
        Assert.True(reader.DebugFullIndexBuilt, "a missing $BITMAP must fall back to the full $MFT index rather than trust bare INDX signatures");
        Assert.Contains(ctx.Footprint.Snapshot(), e =>
            e.Detail.Contains("fell back to building the full $MFT index", StringComparison.Ordinal) &&
            e.Detail.Contains("BITMAP", StringComparison.Ordinal));
    }

    // ================================================================================================
    // Real-host equivalence (CLAUDE.md Real-Host Verification Gate) — the walk must resolve to the
    // SAME $MFT entry the full index resolves to, on an actual NTFS volume. Skips cleanly (passes
    // without asserting) on non-Windows hosts, or when this process cannot open a raw volume handle
    // (not elevated) — neither is a defect this test can observe; run it elevated on Windows to verify.
    // ================================================================================================

    // No RequiresRealHost trait: it needs only a real NTFS C:, so it runs on the x64 and ARM Windows CI runners.
    [Fact]
    public void RealHost_DirectoryWalk_ResolvesTheSameMftEntryAsTheFullIndex()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var context = new CollectionContext
        {
            TargetPath = "C:",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
        };

        using var reader = WindowsRawVolumeReader.TryOpen("test", context);
        // CI Windows runners are elevated NTFS hosts, so a skip there would hide the x64/arm64 check.
        Assert.False(reader is null && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true",
            "CI Windows runner could not open a raw handle on C: — the walk/full-index equivalence went unverified");
        if (reader is null)
            return; // not elevated, or not NTFS, on this host — nothing to verify here

        var candidates = new List<string>
        {
            @"C:\Windows\System32\config\SOFTWARE",
            @"C:\Windows\System32\config\SYSTEM",
            @"C:\Windows\explorer.exe",
        };
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(userProfile))
            candidates.Add(Path.Combine(userProfile, "NTUSER.DAT"));

        var comparedAny = false;
        foreach (var path in candidates)
        {
            var viaWalk = reader.DebugResolveViaWalkOnly(path);
            var viaFullIndex = reader.DebugResolveViaFullIndexOnly("test", context, path);
            if (viaWalk is null && viaFullIndex is null)
                continue; // neither route sees this path on this host — nothing to compare

            comparedAny = true;
            Assert.True(viaWalk is not null, $"the directory-index walk did not resolve '{path}', but the full $MFT index did");
            Assert.True(viaFullIndex is not null, $"the full $MFT index did not resolve '{path}', but the directory-index walk did");
            Assert.Equal(viaFullIndex!.EntryNumber, viaWalk!.EntryNumber);
        }

        Assert.True(comparedAny, "none of the candidate real-host paths resolved by either route — cannot verify equivalence on this host");
    }
}
