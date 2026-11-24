using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 amendment W6 (docs/decisions/filesystem-system-artifacts-vss-amendment.md §7.4):
/// Volume Shadow Copy catalog enumeration. Never real case data — every catalog byte here is
/// synthetic, built from this parser's own OWN assumed layout (see <see cref="VssCatalogParser"/>'s
/// class-level confidence note — the outer block shape is well corroborated, the inner per-entry
/// offsets are this build's best-effort reconstruction, unconfirmed against a real host).
///
///  - <see cref="VssCatalogParser.Parse"/>: the hand-rolled catalog block/entry parser, against
///    synthetic byte arrays — fail-closed on an unrecognized identifier GUID, a too-small buffer, and
///    a header that matches but decodes to only implausible entries; per-entry isolation (a corrupt
///    second entry does not lose a valid first one).
///  - <see cref="VssEnumerationCollector"/>'s module-level gates (wrong OS, no raw reader) and its
///    zero-found / corrupt-entry footprint disclosures.
///  - One end-to-end test over a synthetic two-record NTFS volume
///    (<see cref="WindowsRawVolumeReader.ForTesting"/>), proving the collector's constructed path
///    (<c>C:\System Volume Information\{3808876b-...}</c>) actually resolves through
///    <see cref="WindowsRawVolumeReader.TryReadFile"/> — the exact class of bug (a candidate path that
///    never resolves on the real host) CLAUDE.md's Real-Host Verification Gate exists to catch, made
///    visible here rather than left to the VM run alone.
/// </summary>
// On Windows these build the real volume's full $MFT index; run in parallel on a multi-million-file
// CI disk they starve each other past the hang detector. One at a time, still on the real volume.
[Collection("RealWindowsVolume")]
public sealed class WindowsArtifactsVssTests
{
    private static CollectionContext NewContext(HostOs os, string targetPath = "C:") => new()
    {
        TargetPath = targetPath,
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = os,
        LabMode = true,
    };

    // ================================================================================================
    // Synthetic catalog byte builders
    // ================================================================================================

    private const int BlockSize = 0x4000;
    private const int BlockHeaderSize = 0x20;
    private const int EntrySize = 0x80;

    private static byte[] IdentifierGuidBytes() => VssCatalogParser.IdentifierGuid.ToByteArray();

    /// <summary>One catalog block: identifier GUID at offset 0, zero-filled version/type/offset
    /// header fields (this parser never reads them), then as many entries as fit.</summary>
    private static byte[] BuildBlock(params byte[][] entries)
    {
        var block = new byte[BlockSize];
        IdentifierGuidBytes().CopyTo(block, 0);
        var pos = BlockHeaderSize;
        foreach (var e in entries)
        {
            e.CopyTo(block, pos);
            pos += EntrySize;
        }
        return block;
    }

    /// <summary>One 128-byte plausible entry: nonzero entry type, store id, shadow-copy-set id,
    /// volume size, and a real-looking creation FILETIME — the fields at the offsets
    /// <see cref="VssCatalogParser"/> assumes.</summary>
    private static byte[] BuildEntry(Guid storeId, Guid setId, ulong volumeSizeBytes, DateTimeOffset createdUtc, ulong entryType = 2)
    {
        var e = new byte[EntrySize];
        BinaryPrimitives.WriteUInt64LittleEndian(e.AsSpan(0x00), entryType);
        storeId.ToByteArray().CopyTo(e, 0x10);
        setId.ToByteArray().CopyTo(e, 0x20);
        BinaryPrimitives.WriteUInt64LittleEndian(e.AsSpan(0x30), volumeSizeBytes);
        BinaryPrimitives.WriteInt64LittleEndian(e.AsSpan(0x38), createdUtc.UtcDateTime.ToFileTimeUtc());
        return e;
    }

    /// <summary>An entry slot whose type field is nonzero but every other field is garbage — fails the
    /// parser's plausibility check without looking like an "unused" (all-zero) slot.</summary>
    private static byte[] BuildCorruptEntry()
    {
        var e = new byte[EntrySize];
        BinaryPrimitives.WriteUInt64LittleEndian(e.AsSpan(0x00), 2); // nonzero type
        BinaryPrimitives.WriteInt64LittleEndian(e.AsSpan(0x38), -1); // implausible FILETIME
        return e;
    }

    private static byte[] UnusedEntry() => new byte[EntrySize]; // all-zero: entry type 0

    // ================================================================================================
    // VssCatalogParser.Parse — the byte-layout parser
    // ================================================================================================

    [Fact]
    public void Parse_OneValidEntry_Decodes()
    {
        var storeId = Guid.NewGuid();
        var setId = Guid.NewGuid();
        var created = new DateTimeOffset(2026, 8, 1, 12, 0, 0, TimeSpan.Zero);
        var catalog = BuildBlock(BuildEntry(storeId, setId, 128_000_000_000UL, created));

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Parsed, result.Status);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(setId, entry.ShadowCopySetId);
        Assert.Equal(storeId, entry.StoreId);
        Assert.Equal(created.UtcDateTime, entry.CreatedUtc.UtcDateTime);
        Assert.Equal(128_000_000_000UL, entry.VolumeSizeBytes);
        Assert.Equal(0, result.CorruptEntriesSkipped);
        Assert.Null(result.DiagnosticHexDump);
    }

    [Fact]
    public void Parse_MultipleEntriesAcrossOneBlock_DecodesAll()
    {
        var e1 = BuildEntry(Guid.NewGuid(), Guid.NewGuid(), 1_000_000UL, new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var e2 = BuildEntry(Guid.NewGuid(), Guid.NewGuid(), 2_000_000UL, new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));
        var catalog = BuildBlock(e1, e2);

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Parsed, result.Status);
        Assert.Equal(2, result.Entries.Count);
    }

    [Fact]
    public void Parse_AllSlotsUnused_ParsesCleanlyWithZeroEntries_NoDiagnosticDump()
    {
        var catalog = BuildBlock(UnusedEntry(), UnusedEntry());

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Parsed, result.Status);
        Assert.Empty(result.Entries);
        Assert.Equal(0, result.CorruptEntriesSkipped);
        // A genuinely clean "nothing here" parse must never be confused with a wrong-offset failure —
        // no diagnostic dump is warranted when there was nothing to correct.
        Assert.Null(result.DiagnosticHexDump);
    }

    [Fact]
    public void Parse_TruncatedBuffer_FailsClosed_NoFabricatedEntry()
    {
        var result = VssCatalogParser.Parse(new byte[100]);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Unrecognized, result.Status);
        Assert.Empty(result.Entries);
        Assert.NotNull(result.DiagnosticHexDump);
        Assert.Contains("truncated", result.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Parse_UnrecognizedIdentifierGuid_FailsClosed_WithDiagnosticDump()
    {
        var catalog = BuildBlock(BuildEntry(Guid.NewGuid(), Guid.NewGuid(), 1UL, DateTimeOffset.UtcNow));
        // Corrupt the identifier GUID that anchors the whole parse.
        catalog[0] ^= 0xFF;

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Unrecognized, result.Status);
        Assert.Empty(result.Entries);
        Assert.NotNull(result.DiagnosticHexDump);
        Assert.Equal(256, result.DiagnosticHexDump!.Length); // 128 bytes as hex = 256 hex chars
    }

    [Fact]
    public void Parse_CorruptSecondEntry_FirstEntrySurvives()
    {
        var storeId = Guid.NewGuid();
        var setId = Guid.NewGuid();
        var created = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        var catalog = BuildBlock(BuildEntry(storeId, setId, 5_000_000UL, created), BuildCorruptEntry());

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Parsed, result.Status);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(setId, entry.ShadowCopySetId);
        Assert.Equal(1, result.CorruptEntriesSkipped);
    }

    [Fact]
    public void Parse_HeaderMatchesButOnlyCorruptEntries_TreatedAsUnrecognizedNotGenuineZero()
    {
        // Header GUID matches, but every non-empty-looking slot fails plausibility — this must NOT be
        // reported as a confident "zero shadow copies exist", because the offsets are probably wrong.
        var catalog = BuildBlock(BuildCorruptEntry(), BuildCorruptEntry());

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Unrecognized, result.Status);
        Assert.Empty(result.Entries);
        Assert.NotNull(result.DiagnosticHexDump);
    }

    [Fact]
    public void Parse_SecondBlockLacksIdentifier_StopsButKeepsFirstBlocksEntries()
    {
        var storeId = Guid.NewGuid();
        var setId = Guid.NewGuid();
        var created = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero);
        var block0 = BuildBlock(BuildEntry(storeId, setId, 1UL, created));
        var block1 = new byte[BlockSize]; // no identifier GUID — unused/padding block
        var catalog = new byte[BlockSize * 2];
        block0.CopyTo(catalog, 0);
        block1.CopyTo(catalog, BlockSize);

        var result = VssCatalogParser.Parse(catalog);

        Assert.Equal(VssCatalogParser.VssCatalogStatus.Parsed, result.Status);
        var entry = Assert.Single(result.Entries);
        Assert.Equal(setId, entry.ShadowCopySetId);
    }

    // ================================================================================================
    // Widened failure-path diagnostics (2026-09-08 real-host round: block 0 came back all zero) —
    // DescribeBlockHeaders / DescribeNonZeroCensus / DescribeIdentifierGuidOffsets. Pure functions,
    // called only on the parser's Unrecognized path (see the collector-level test further below).
    // ================================================================================================

    [Fact]
    public void DescribeBlockHeaders_ReportsOneLabeledLinePerBlockBoundary()
    {
        var catalog = new byte[BlockSize * 2]; // two blocks, both zero — the exact real-host shape
        catalog[BlockSize] = 0xAB; // first byte of block 1 is non-zero, to prove both blocks are reported

        var description = VssCatalogParser.DescribeBlockHeaders(catalog);

        Assert.Contains("block 0 (offset 0)", description);
        Assert.Contains($"block 1 (offset {BlockSize:N0}): AB", description);
    }

    [Fact]
    public void DescribeBlockHeaders_TruncatedTrailingBlock_StillReportsWhatFits()
    {
        // BlockSize*1.5 — a genuine truncated-catalog shape, not just the two-whole-blocks case above.
        var catalog = new byte[BlockSize + BlockSize / 2];

        var description = VssCatalogParser.DescribeBlockHeaders(catalog);

        Assert.Contains("block 0 (offset 0)", description);
        Assert.Contains($"block 1 (offset {BlockSize:N0})", description);
        Assert.DoesNotContain("block 2", description);
    }

    [Fact]
    public void DescribeNonZeroCensus_EntireBufferZero_SaysSoExplicitly()
    {
        var census = VssCatalogParser.DescribeNonZeroCensus(new byte[BlockSize]);

        Assert.Equal($"entire buffer is zero (all {BlockSize:N0} bytes)", census);
    }

    [Fact]
    public void DescribeNonZeroCensus_SomeContent_ReportsCountAndFirstOffset()
    {
        var catalog = new byte[BlockSize];
        catalog[100] = 0x01;
        catalog[200] = 0x02;

        var census = VssCatalogParser.DescribeNonZeroCensus(catalog);

        Assert.Contains("2 non-zero byte(s)", census);
        Assert.Contains("first non-zero byte at offset 100", census);
    }

    [Fact]
    public void DescribeIdentifierGuidOffsets_NoMatch_SaysNowhere()
    {
        var description = VssCatalogParser.DescribeIdentifierGuidOffsets(new byte[BlockSize]);

        Assert.Equal("the VSS identifier GUID pattern appears nowhere in the buffer, at any offset", description);
    }

    [Fact]
    public void DescribeIdentifierGuidOffsets_MatchAtUnexpectedOffset_ReportsIt()
    {
        var catalog = new byte[BlockSize];
        var pattern = VssCatalogParser.IdentifierGuid.ToByteArray();
        pattern.CopyTo(catalog, 40); // a plausible "block layout is wrong" shape — GUID exists, just not at 0

        var description = VssCatalogParser.DescribeIdentifierGuidOffsets(catalog);

        Assert.Equal("the VSS identifier GUID pattern appears at offset(s): 40", description);
    }

    [Fact]
    public void DescribeIdentifierGuidOffsets_MultipleMatches_ReportsEveryOffset()
    {
        var catalog = new byte[BlockSize * 2];
        var pattern = VssCatalogParser.IdentifierGuid.ToByteArray();
        pattern.CopyTo(catalog, 0);
        pattern.CopyTo(catalog, BlockSize);

        var description = VssCatalogParser.DescribeIdentifierGuidOffsets(catalog);

        Assert.Equal("the VSS identifier GUID pattern appears at offset(s): 0, 16,384", description);
    }

    // ================================================================================================
    // VssEnumerationCollector.AgeDescription — pure formatting
    // ================================================================================================

    [Fact]
    public void AgeDescription_SameDay_ReportsLessThanOneDay()
    {
        var now = new DateTimeOffset(2026, 9, 7, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal("less than 1 day old", VssEnumerationCollector.AgeDescription(now.AddHours(-3), now));
    }

    [Fact]
    public void AgeDescription_FourteenDaysOld_MatchesQ4Example()
    {
        var now = new DateTimeOffset(2026, 9, 7, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal("14 days old", VssEnumerationCollector.AgeDescription(now.AddDays(-14), now));
    }

    [Fact]
    public void AgeDescription_FutureCreationTime_DisclosesClockSkewRatherThanNegativeAge()
    {
        var now = new DateTimeOffset(2026, 9, 7, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal("created after scan time (clock skew?)", VssEnumerationCollector.AgeDescription(now.AddDays(1), now));
    }

    // ================================================================================================
    // Collector-level gates
    // ================================================================================================

    [Fact]
    public void Collect_NonWindowsHost_ReturnsEmpty()
    {
        var facts = VssEnumerationCollector.Collect("windows.artifacts.lab", NewContext(HostOs.MacOS), raw: null, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public void Collect_RawReaderUnavailable_ReturnsEmptyAndDisclosesNoFallback()
    {
        // Models the no-elevation case: WindowsArtifactsLabModule passes WindowsRawVolumeReader.TryOpen's
        // result straight through, which is null when unelevated. No standard-API fallback exists for
        // this artifact, so this must degrade to empty rather than throw or attempt one.
        var ctx = NewContext(HostOs.Windows);

        var facts = VssEnumerationCollector.Collect("windows.artifacts.lab", ctx, raw: null, CancellationToken.None);

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("no legitimate standard-file-API route", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Collect_NoResolvableDriveLetter_ReturnsEmpty()
    {
        var ctx = NewContext(HostOs.Windows, targetPath: @"\\server\share");

        var facts = VssEnumerationCollector.Collect("windows.artifacts.lab", ctx, raw: null, CancellationToken.None);

        Assert.Empty(facts);
    }

    [Fact]
    public void Module_LabModeOff_ReturnsEmpty()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "C:",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
            LabMode = false,
        };

        var facts = new WindowsArtifactsLabModule().CollectAsync(ctx, CancellationToken.None).GetAwaiter().GetResult();

        Assert.Empty(facts);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Lab Mode is off", StringComparison.Ordinal));
    }

    // ================================================================================================
    // End-to-end: a synthetic two-record NTFS volume — proves the collector's constructed path
    // (C:\System Volume Information\{3808876b-...}) actually resolves through the real raw-$MFT-index
    // route, not just that the parser can decode bytes handed to it directly.
    // ================================================================================================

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
        while (true)
        {
            bytes.Add((byte)(value & 0xFF));
            var last = bytes[^1];
            value >>= 8;
            if ((value == 0 && (last & 0x80) == 0) || (value == -1 && (last & 0x80) != 0))
                break;
        }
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

    private static byte[] BuildNonResidentDataAttribute(long allocatedSize, long actualSize, byte[] runBytes)
    {
        const int headerLen = 64;
        var padded = (headerLen + runBytes.Length + 7) & ~7;
        var attr = new byte[padded];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)padded);
        attr[8] = 1; // non-resident
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(32), headerLen);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), allocatedSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), actualSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(56), actualSize);
        runBytes.CopyTo(attr.AsSpan(headerLen));
        return attr;
    }

    private static byte[] BuildStandardInfoAttribute()
    {
        var t = DateTime.UtcNow.ToFileTimeUtc();
        var attr = new byte[72];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), 72);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0x10), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x14), 24);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(24), t);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(32), t);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), t);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), t);
        return attr;
    }

    private static byte[] BuildFileNameAttribute(string fileName, long parentRecord)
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
        attr[c + 65] = 1; // Win32 namespace
        nameBytes.CopyTo(attr.AsSpan(c + 66));
        return attr;
    }

    private static byte[] BuildRecordShell(uint entryNumber, bool isDirectory, params byte[][] attributes)
    {
        var rec = new byte[1024];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), (ushort)(0x01 | (isDirectory ? 0x02 : 0x00)));
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), 1024);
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

    [Fact]
    public void EndToEnd_SyntheticVolume_ResolvesSviCatalogPath_AndReportsTheRealShadowCopy()
    {
        var (volume, geometry, setId, _) = BuildSviVolume();
        using var reader = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry);
        var ctx = NewContext(HostOs.Windows);

        var facts = VssEnumerationCollector.Collect("windows.artifacts.lab", ctx, reader, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal(setId.ToString("B"), fact.Fields["shadow_copy_set_id"]);
        Assert.Equal("C:", fact.Fields["originating_volume"]);
        Assert.Null(fact.Severity); // collectors never score
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("vssadmin list shadows", StringComparison.Ordinal));
    }

    /// <summary>Seven Windows modules each rebuilt the full $MFT index; on a multi-million-file volume
    /// that is minutes apiece, and it is what hung win-x64 CI. One build per scan, shared.</summary>
    [Fact]
    public void The_mft_index_is_parsed_once_per_scan_and_shared_across_readers()
    {
        var (volume, geometry, _, catalogBytes) = BuildSviVolume();
        var name = "shared-" + Guid.NewGuid().ToString("N");
        var catalogPath = @"C:\System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}";
        var ctx = NewContext(HostOs.Windows);

        using (var first = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry, name))
            Assert.Equal(catalogBytes, first.TryReadFile("m1", ctx, catalogPath));
        using (var second = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry, name))
            Assert.Equal(catalogBytes, second.TryReadFile("m2", ctx, catalogPath)); // same bytes off the shared index

        var log = ctx.Footprint.Snapshot();
        Assert.Single(log, e => e.Detail.Contains("Parsed the $MFT", StringComparison.Ordinal));
        Assert.Single(log, e => e.ModuleId == "m2" && e.Detail.Contains("Reused this scan's $MFT index", StringComparison.Ordinal));

        // Per SCAN, not per process: a new scan re-parses rather than trusting clusters from the last one.
        var nextScan = NewContext(HostOs.Windows);
        using var third = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry, name);
        third.TryReadFile("m3", nextScan, catalogPath);
        Assert.Contains(nextScan.Footprint.Snapshot(), e => e.Detail.Contains("Parsed the $MFT", StringComparison.Ordinal));
    }

    private static (byte[] Volume, NtfsBootSector Geometry, Guid SetId, byte[] CatalogBytes) BuildSviVolume()
    {
        const int bytesPerSector = 512, bytesPerCluster = 4096, recordSize = 1024;
        const long mftLcn = 2;
        const uint sviDirEntry = 30;
        const uint catalogFileEntry = 31;
        const long catalogContentLcn = 50;

        var storeId = Guid.NewGuid();
        var setId = Guid.NewGuid();
        var created = new DateTimeOffset(2026, 8, 24, 23, 10, 19, TimeSpan.Zero); // 14 days before the fixed "now" below
        var catalogBytes = BuildBlock(BuildEntry(storeId, setId, 570_425_344UL, created));

        var sviDirRecord = BuildRecordShell(sviDirEntry, isDirectory: true,
            BuildStandardInfoAttribute(),
            BuildFileNameAttribute("System Volume Information", parentRecord: 5));

        var catalogDataRuns = EncodeDataRuns(((ulong)(catalogBytes.Length / bytesPerCluster), catalogContentLcn));
        var catalogDataAttr = BuildNonResidentDataAttribute(catalogBytes.Length, catalogBytes.Length, catalogDataRuns);
        var catalogRecord = BuildRecordShell(catalogFileEntry, isDirectory: false,
            BuildStandardInfoAttribute(),
            BuildFileNameAttribute("{3808876b-c176-4e48-b7ae-04046e6cc752}", parentRecord: sviDirEntry),
            catalogDataAttr);

        var mftData = BuildNonResidentDataAttribute(bytesPerCluster, bytesPerCluster, EncodeDataRuns((1, mftLcn)));
        var mftRecord = BuildRecordShell(0, isDirectory: false, mftData);

        var volumeSize = (catalogContentLcn + catalogBytes.Length / bytesPerCluster + 1) * bytesPerCluster;
        var volume = new byte[volumeSize];
        Array.Copy(mftRecord, 0, volume, mftLcn * bytesPerCluster, mftRecord.Length);
        Array.Copy(sviDirRecord, 0, volume, mftLcn * bytesPerCluster + recordSize, sviDirRecord.Length);
        Array.Copy(catalogRecord, 0, volume, mftLcn * bytesPerCluster + 2 * recordSize, catalogRecord.Length);
        Array.Copy(catalogBytes, 0, volume, catalogContentLcn * bytesPerCluster, catalogBytes.Length);

        var geometry = new NtfsBootSector(bytesPerSector, bytesPerCluster / bytesPerSector, bytesPerCluster, mftLcn, recordSize);
        return (volume, geometry, setId, catalogBytes);
    }

    // ================================================================================================
    // 2026-09-08 real-host round: the VM returned a full 65,536-byte buffer that is ALL ZERO — the
    // coordinator's live suspicion is that WindowsRawVolumeReader.AccumulateRuns' sparse-run detection
    // (a data run whose EZ-parsed ClusterOffset delta is exactly 0 — the SAME on-disk encoding NTFS
    // uses to OMIT the offset field for a genuine sparse/hole run) zero-filled a run that should have
    // been refused or read for real. This reproduces that exact run encoding over a synthetic volume
    // and proves, as a runnable check, what TryReadFile actually does with it TODAY — a repro, not a
    // fix (the coordinator asked to see this before anything is changed).
    // ================================================================================================

    [Fact]
    public void RealHostRepro_ZeroDeltaDataRun_TryReadFileZeroFillsRatherThanRefusing_WidenedDiagnosticSurfacesIt()
    {
        const int bytesPerSector = 512, bytesPerCluster = 4096, recordSize = 1024;
        const long mftLcn = 2;
        const uint sviDirEntry = 30;
        const uint catalogFileEntry = 31;
        const int catalogSize = BlockSize * 4; // the confirmed real-host catalog size, 65,536 bytes
        const int catalogClusters = catalogSize / bytesPerCluster; // 16 clusters

        var sviDirRecord = BuildRecordShell(sviDirEntry, isDirectory: true,
            BuildStandardInfoAttribute(),
            BuildFileNameAttribute("System Volume Information", parentRecord: 5));

        // offsetDelta: 0 encodes a run with NO offset field on the wire — EZ parses this back as
        // ClusterOffset == 0, which AccumulateRuns (WindowsRawVolumeReader.cs, "sparse — RunStream
        // zero-fills a negative StartLcn" comment) treats as a sparse hole regardless of whether the
        // $DATA attribute's own AttributeDataFlag carries the Sparse bit — and here it deliberately
        // does NOT (BuildNonResidentDataAttribute never sets it), so this is exactly the "attribute
        // says nothing about being sparse, but the run list still reads as one" shape.
        var catalogDataRuns = EncodeDataRuns(((ulong)catalogClusters, 0L));
        var catalogDataAttr = BuildNonResidentDataAttribute(catalogSize, catalogSize, catalogDataRuns);
        var catalogRecord = BuildRecordShell(catalogFileEntry, isDirectory: false,
            BuildStandardInfoAttribute(),
            BuildFileNameAttribute("{3808876b-c176-4e48-b7ae-04046e6cc752}", parentRecord: sviDirEntry),
            catalogDataAttr);

        var mftData = BuildNonResidentDataAttribute(bytesPerCluster, bytesPerCluster, EncodeDataRuns((1, mftLcn)));
        var mftRecord = BuildRecordShell(0, isDirectory: false, mftData);

        // No bytes are ever written for the "catalog content" region — if TryReadFile reads real
        // clusters here (rather than zero-filling a recognized sparse hole) it would read whatever
        // this freshly-allocated array already holds, which is ALSO zero — so the fact this test
        // asserts (a full-length buffer, no exception, no refusal) is specifically about the RETURN
        // VALUE's shape (non-null, right length) and the diagnostic's own "runs=[...sparse...]" text,
        // not about the zero content itself (that part is a red herring by construction here).
        var volume = new byte[(mftLcn + 1) * bytesPerCluster + recordSize * 2];
        Array.Copy(mftRecord, 0, volume, mftLcn * bytesPerCluster, mftRecord.Length);
        Array.Copy(sviDirRecord, 0, volume, mftLcn * bytesPerCluster + recordSize, sviDirRecord.Length);
        Array.Copy(catalogRecord, 0, volume, mftLcn * bytesPerCluster + 2 * recordSize, catalogRecord.Length);

        var geometry = new NtfsBootSector(bytesPerSector, bytesPerCluster / bytesPerSector, bytesPerCluster, mftLcn, recordSize);
        using var reader = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry);
        var ctx = NewContext(HostOs.Windows);

        // Ground truth: what TryReadFile itself actually does, called directly — the exact question
        // the coordinator asked to have settled with a line reference, now settled with a runnable
        // assertion instead of just a reading of the source.
        var directRead = reader.TryReadFile("windows.artifacts.lab", ctx, @"C:\System Volume Information\{3808876b-c176-4e48-b7ae-04046e6cc752}");
        Assert.NotNull(directRead); // NOT refused
        Assert.Equal(catalogSize, directRead!.Length);
        Assert.All(directRead, b => Assert.Equal(0, b)); // zero-filled

        // Now the collector, over a FRESH reader instance (the one above already parsed/cached its
        // $MFT index and PathIndex is memoized per-instance — a second real call needs its own).
        using var reader2 = WindowsRawVolumeReader.ForTesting(new MemoryStream(volume), geometry);
        var ctx2 = NewContext(HostOs.Windows);
        var facts = VssEnumerationCollector.Collect("windows.artifacts.lab", ctx2, reader2, CancellationToken.None);

        Assert.Empty(facts); // fail closed — never a fabricated entry
        var widened = ctx2.Footprint.Snapshot().Single(e => e.Detail.Contains("extra diagnostic detail", StringComparison.Ordinal));
        Assert.Contains("entire buffer is zero", widened.Detail);
        Assert.Contains("appears nowhere in the buffer", widened.Detail); // no GUID pattern anywhere — nothing to relocate to
        Assert.Contains("sparse", widened.Detail, StringComparison.OrdinalIgnoreCase); // ExplainCompression's run text — the smoking gun
    }
}
