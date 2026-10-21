using System.Buffers.Binary;
using System.Text;
using ForenSight.Modules.Windows;
using MFT;
using MFT.Other;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #15 phase-1c (docs/gateways/filesystem-system-artifacts.md §6.5, table row "1c"):
/// $MFT super-timeline + $UsnJrnl. EVTX is explicitly OUT OF SCOPE this round (deferred, see the
/// gateway doc §7) — nothing here tests it.
///
///  - <see cref="UsnJrnlCollector.ParseRecord"/>/<see cref="UsnJrnlCollector.WalkBuffer"/>: the
///    hand-rolled USN_RECORD_V2/V3 parser, against synthetic byte arrays — fail-closed on an
///    unrecognized MajorVersion and an over-length record, and per-record isolation (a corrupt
///    record between two valid ones does not lose either valid one).
///  - <see cref="MftTimelineCollector.ToFact"/>: pairing a FILE record's $STANDARD_INFORMATION and
///    $FILE_NAME MACB timestamp sets side by side into one Fact — the actual point of this
///    collector, tested against a synthetic FILE record fed through the real EZ <c>MFT.FileRecord</c>
///    parser (not re-testing that library itself, just this collector's own pairing/mapping logic).
///
/// Never real case data.
/// </summary>
public sealed class WindowsArtifactsPhase1cTests
{
    // ================================================================================================
    // UsnJrnlCollector — USN_RECORD_V2/V3 parser
    // ================================================================================================

    private static byte[] BuildUsnRecordV2(
        ulong fileRef, ulong parentRef, long usn, long timestamp, uint reason, uint sourceInfo,
        uint fileAttributes, string fileName, int? recordLengthOverride = null, int padTo8 = 1)
    {
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int unpadded = 60 + nameBytes.Length;
        int length = padTo8 == 1 ? (unpadded + 7) & ~7 : unpadded;
        var buf = new byte[Math.Max(length, unpadded)];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0), (uint)(recordLengthOverride ?? length));
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4), 2);   // MajorVersion
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(6), 0);   // MinorVersion
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8), fileRef);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(16), parentRef);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(24), usn);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(32), timestamp);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(40), reason);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(44), sourceInfo);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(48), 0); // SecurityId
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(52), fileAttributes);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(56), (ushort)nameBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(58), 60);
        nameBytes.CopyTo(buf.AsSpan(60));
        return buf;
    }

    private static byte[] BuildUsnRecordV3(ulong fileRefLow, ulong parentRefLow, long usn, string fileName)
    {
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int unpadded = 76 + nameBytes.Length;
        int length = (unpadded + 7) & ~7;
        var buf = new byte[length];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0), (uint)length);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4), 3);   // MajorVersion
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(6), 0);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8), fileRefLow);   // FILE_ID_128 low 8
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(16), 0);           // FILE_ID_128 high 8 (unused on NTFS)
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(24), parentRefLow);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(32), 0);
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(40), 999);   // Usn
        BinaryPrimitives.WriteInt64LittleEndian(buf.AsSpan(48), DateTime.UtcNow.ToFileTimeUtc());
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(56), (uint)UsnJrnlCollector.UsnReason.FileCreate);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(60), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(64), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(68), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(72), (ushort)nameBytes.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(74), 76);
        nameBytes.CopyTo(buf.AsSpan(76));
        return buf;
    }

    [Fact]
    public void ParseRecord_V2_ValidRecord_ParsesAllFields()
    {
        var buf = BuildUsnRecordV2(
            fileRef: 0x0002_0000_0000_1234, parentRef: 0x0001_0000_0000_5678, usn: 4096,
            timestamp: new DateTime(2026, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc(),
            reason: (uint)(UsnJrnlCollector.UsnReason.FileCreate | UsnJrnlCollector.UsnReason.Close),
            sourceInfo: 0, fileAttributes: 0x20, fileName: "evidence.docx");

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out int recordLength);

        Assert.NotNull(entry);
        Assert.Equal(2, entry!.MajorVersion);
        Assert.Equal("evidence.docx", entry.FileName);
        Assert.Equal(0x0002_0000_0000_1234UL, entry.FileReferenceNumber);
        Assert.Equal(0x0001_0000_0000_5678UL, entry.ParentFileReferenceNumber);
        Assert.Equal(4096, entry.Usn);
        Assert.Equal((uint)(UsnJrnlCollector.UsnReason.FileCreate | UsnJrnlCollector.UsnReason.Close), entry.Reason);
        Assert.Equal(buf.Length, recordLength);
    }

    [Fact]
    public void ParseRecord_V3_ValidRecord_UsesTheWiderFileIdHeader()
    {
        var buf = BuildUsnRecordV3(fileRefLow: 0x4321, parentRefLow: 0x8765, usn: 999, fileName: "refs-file.txt");

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out int recordLength);

        Assert.NotNull(entry);
        Assert.Equal(3, entry!.MajorVersion);
        Assert.Equal("refs-file.txt", entry.FileName);
        Assert.Equal(0x4321UL, entry.FileReferenceNumber);
        Assert.Equal(0x8765UL, entry.ParentFileReferenceNumber);
        Assert.Equal(buf.Length, recordLength);
    }

    [Fact]
    public void ParseRecord_UnrecognizedMajorVersion_FailsClosed()
    {
        var buf = BuildUsnRecordV2(1, 1, 1, 1, 0, 0, 0, "x");
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4), 7); // an unrecognized MajorVersion

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out int recordLength);

        Assert.Null(entry);
        Assert.Equal(0, recordLength);
    }

    [Fact]
    public void ParseRecord_RecordLengthPastBuffer_FailsClosedWithoutThrowing()
    {
        var buf = BuildUsnRecordV2(1, 1, 1, 1, 0, 0, 0, "x");
        // Declare a length far larger than the actual buffer — must never be trusted into a read.
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0), 0x7FFFFFFF);

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out _);

        Assert.Null(entry);
    }

    [Fact]
    public void ParseRecord_ZeroRecordLength_IsTheEndOfDataMarkerNotAnError()
    {
        var buf = new byte[128]; // all zero — the canonical "no record here" shape

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out int recordLength);

        Assert.Null(entry);
        Assert.Equal(0, recordLength);
    }

    [Fact]
    public void ParseRecord_TooShortForDeclaredVersion_FailsClosed()
    {
        // Claims MajorVersion 3 (needs 76-byte header) but declares a length that only covers a V2-
        // sized (60-byte) record — an internally inconsistent/crafted record.
        var buf = BuildUsnRecordV2(1, 1, 1, 1, 0, 0, 0, "");
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4), 3);

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out _);

        Assert.Null(entry);
    }

    [Fact]
    public void ParseRecord_FileNameOffsetOutOfDeclaredBounds_YieldsEmptyNameNotAThrow()
    {
        var buf = BuildUsnRecordV2(1, 1, 1, 1, 0, 0, 0, "readable");
        // Corrupt FileNameOffset to point past the record's own declared length.
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(58), 60000);

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out _);

        Assert.NotNull(entry); // the fixed header is still valid — only the name field is untrustworthy
        Assert.Equal(string.Empty, entry!.FileName);
    }

    [Fact]
    public void WalkBuffer_MultipleValidRecords_ParsesAllInOrder()
    {
        var r1 = BuildUsnRecordV2(1, 0, 1, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, "a.txt");
        var r2 = BuildUsnRecordV2(2, 0, 2, 1, (uint)UsnJrnlCollector.UsnReason.FileDelete, 0, 0, "b.txt");
        var r3 = BuildUsnRecordV2(3, 0, 3, 1, (uint)UsnJrnlCollector.UsnReason.RenameNewName, 0, 0, "c.txt");
        var buf = Concat(r1, r2, r3);

        var entries = UsnJrnlCollector.WalkBuffer(buf, 1_000, out int skipped);

        Assert.Equal(0, skipped);
        Assert.Equal(new[] { "a.txt", "b.txt", "c.txt" }, entries.Select(e => e.FileName));
    }

    [Fact]
    public void WalkBuffer_CorruptRecordBetweenTwoValidOnes_IsolatesItAndKeepsBothValidRecords()
    {
        var r1 = BuildUsnRecordV2(1, 0, 1, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, "before.txt");
        var corrupt = BuildUsnRecordV2(2, 0, 2, 1, 0, 0, 0, "bad.txt");
        BinaryPrimitives.WriteUInt16LittleEndian(corrupt.AsSpan(4), 99); // unrecognized MajorVersion
        var r3 = BuildUsnRecordV2(3, 0, 3, 1, (uint)UsnJrnlCollector.UsnReason.FileDelete, 0, 0, "after.txt");
        var buf = Concat(r1, corrupt, r3);

        var entries = UsnJrnlCollector.WalkBuffer(buf, 1_000, out int skipped);

        Assert.True(skipped > 0);
        Assert.Contains(entries, e => e.FileName == "before.txt");
        Assert.Contains(entries, e => e.FileName == "after.txt");
        Assert.DoesNotContain(entries, e => e.FileName == "bad.txt");
    }

    [Fact]
    public void WalkBuffer_TruncatedRecordAfterAValidOne_KeepsTheValidOneAndStopsCleanly()
    {
        var r1 = BuildUsnRecordV2(1, 0, 1, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, "kept.txt");
        // A record whose header claims more bytes than actually follow it in the buffer.
        var truncated = new byte[30];
        BinaryPrimitives.WriteUInt32LittleEndian(truncated.AsSpan(0), 60); // declares a full V2 header
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(4), 2);
        var buf = Concat(r1, truncated);

        var entries = UsnJrnlCollector.WalkBuffer(buf, 1_000, out _);

        Assert.Single(entries);
        Assert.Equal("kept.txt", entries[0].FileName);
    }

    [Fact]
    public void WalkBuffer_SparseZeroHoleBetweenRecords_SkipsToTheNextRecordWithoutLosingIt()
    {
        var r1 = BuildUsnRecordV2(1, 0, 1, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, "first.txt");
        var hole = new byte[4096]; // a large zero-filled gap, as Windows leaves in a sparse $J
        var r2 = BuildUsnRecordV2(2, 0, 2, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, "second.txt");
        var buf = Concat(r1, hole, r2);

        var entries = UsnJrnlCollector.WalkBuffer(buf, 1_000, out int skipped);

        Assert.Equal(0, skipped);
        Assert.Equal(new[] { "first.txt", "second.txt" }, entries.Select(e => e.FileName));
    }

    [Fact]
    public void WalkBuffer_RecordCountCap_StopsAtTheCapWithoutThrowing()
    {
        var records = Enumerable.Range(0, 10)
            .Select(i => BuildUsnRecordV2((ulong)i, 0, i, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, $"f{i}.txt"))
            .ToArray();
        var buf = Concat(records);

        var entries = UsnJrnlCollector.WalkBuffer(buf, maxRecords: 3, out _);

        Assert.Equal(3, entries.Count);
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var buf = new byte[total];
        int pos = 0;
        foreach (var p in parts)
        {
            p.CopyTo(buf, pos);
            pos += p.Length;
        }
        return buf;
    }

    // ================================================================================================
    // MftTimelineCollector — $SI/$FN MACB pairing
    // ================================================================================================

    [Fact]
    public void ToFact_PairsStandardInformationAndFileNameTimestampsSideBySideWithoutConflatingThem()
    {
        var siCreated = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        var siModified = new DateTime(2024, 6, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc(); // "timestomped" SI
        var fnCreated = new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc();
        var fnModified = new DateTime(2020, 1, 2, 0, 0, 0, DateTimeKind.Utc).ToFileTimeUtc(); // untouched by the "tool"

        var bytes = BuildFileRecordBytes(
            "evidence.docx", parentRecord: 42, isDirectory: false,
            siCreated: siCreated, siModified: siModified, siMftChanged: siCreated, siAccessed: siCreated,
            fnCreated: fnCreated, fnModified: fnModified, fnMftChanged: fnCreated, fnAccessed: fnCreated);
        var record = new FileRecord(bytes, 0, recoverFromSlack: false);

        var fact = MftTimelineCollector.ToFact("windows.artifacts.lab", record);

        Assert.NotNull(fact);
        Assert.Equal("evidence.docx", fact!.Fields["file_name"]);
        Assert.Equal("false", fact.Fields["is_directory"]);
        // The parent is named by the resolved path now, not by a raw record number — the timeline
        // dropped parent_record_number when the parent chain started resolving to a full path.
        Assert.False(fact.Fields.ContainsKey("parent_record_number"));

        // Both timestamp sets present, and NOT conflated with each other — the whole point of this
        // Fact shape (the analyzer, not this collector, decides what a mismatch means).
        Assert.Equal(DateTime.FromFileTimeUtc(siModified).ToString("O"), fact.Fields["si_modified_utc"]);
        Assert.Equal(DateTime.FromFileTimeUtc(fnModified).ToString("O"), fact.Fields["fn_modified_utc"]);
        Assert.NotEqual(fact.Fields["si_modified_utc"], fact.Fields["fn_modified_utc"]);
        Assert.Equal(DateTime.FromFileTimeUtc(siCreated).ToString("O"), fact.Fields["si_created_utc"]);
        Assert.Equal(DateTime.FromFileTimeUtc(fnCreated).ToString("O"), fact.Fields["fn_created_utc"]);

        Assert.Equal(ForenSight.Core.FactClassification.SystemContextMetric, fact.Classification);
    }

    [Fact]
    public void ToFact_EmitsTheRecordSequenceNumber()
    {
        var t = DateTime.UtcNow.ToFileTimeUtc();
        var bytes = BuildFileRecordBytes("a.txt", parentRecord: 5, isDirectory: false, t, t, t, t, t, t, t, t);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(0x10), 7);
        var fact = MftTimelineCollector.ToFact("windows.artifacts.lab", new FileRecord(bytes, 0, recoverFromSlack: false));
        Assert.Equal("7", fact!.Fields["mft_sequence_number"]);
    }

    [Fact]
    public void ToFact_DirectoryRecord_IsFlaggedAsDirectory()
    {
        var t = DateTime.UtcNow.ToFileTimeUtc();
        var bytes = BuildFileRecordBytes(
            "Documents", parentRecord: 5, isDirectory: true,
            siCreated: t, siModified: t, siMftChanged: t, siAccessed: t,
            fnCreated: t, fnModified: t, fnMftChanged: t, fnAccessed: t);
        var record = new FileRecord(bytes, 0, recoverFromSlack: false);

        var fact = MftTimelineCollector.ToFact("windows.artifacts.lab", record);

        Assert.NotNull(fact);
        Assert.Equal("true", fact!.Fields["is_directory"]);
    }

    /// <summary>Build a synthetic 1024-byte NTFS FILE record with BOTH $STANDARD_INFORMATION and
    /// $FILE_NAME carrying their own independent 4-timestamp MACB sets — adapted from
    /// DeletedFileRecoveryTests.BuildFileRecord (same fixup/attribute-header shape, the same raw
    /// on-disk layout the real EZ <c>MFT.FileRecord</c> parses), extended here to populate the
    /// $FILE_NAME attribute's own timestamps (that test's synthetic record leaves them zero, since
    /// the hand-rolled MftDeletedCollector parser it feeds never reads them).</summary>
    private static byte[] BuildFileRecordBytes(
        string fileName, long parentRecord, bool isDirectory,
        long siCreated, long siModified, long siMftChanged, long siAccessed,
        long fnCreated, long fnModified, long fnMftChanged, long fnAccessed)
    {
        var rec = new byte[1024];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30); // USA offset
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);    // USA count (1 USN + 2 sectors)
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38); // first attribute offset
        ushort flags = (ushort)(0x01 | (isDirectory ? 0x02 : 0x00));      // in-use [+ directory]
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), flags);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), 1024); // allocated size

        // Fixup: USN=0x0001 — same working shape DeletedFileRecoveryTests.BuildFileRecord already uses.
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x32), 0xAAAA);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x34), 0xBBBB);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(1022), 0x0001);

        // $STANDARD_INFORMATION @ 0x38, content @ +24: created/modified/mftchanged/accessed, 8 bytes each.
        int p = 0x38;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 4), 72);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 0x10), 48);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(p + 0x14), 24);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(p + 24), siCreated);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(p + 32), siModified);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(p + 40), siMftChanged);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(p + 48), siAccessed);
        p += 72;

        // $FILE_NAME @ p, content @ +24: parentRef(8) + created/modified/mftchanged/accessed (8 each) +
        // allocated(8) + real(8) + nameLen(1@64) + ns(1@65) + name.
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int fnContent = 66 + nameBytes.Length;
        int fnLen = (24 + fnContent + 7) & ~7;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 4), (uint)fnLen);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 0x10), (uint)fnContent);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(p + 0x14), 24);
        int c = p + 24;
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c), parentRecord);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 8), fnCreated);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 16), fnModified);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 24), fnMftChanged);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 32), fnAccessed);
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 40), 4096); // allocated size
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c + 48), 2048); // real size
        rec[c + 64] = (byte)fileName.Length;
        rec[c + 65] = 1; // Win32 namespace
        nameBytes.CopyTo(rec.AsSpan(c + 66));
        p += fnLen;

        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0xFFFFFFFF); // end marker
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x18), (uint)(p + 4)); // used size
        return rec;
    }

    // ================================================================================================
    // W2 fix (2026-08-21): $UsnJrnl regression tests — Defects 1-3, pure functions, synthetic data only
    // ================================================================================================

    // ---- Defect 2: AccumulateRuns must mark a zero ClusterOffset as SPARSE, not "same LCN as before" ----

    [Fact]
    public void AccumulateRuns_ZeroClusterOffset_IsMarkedSparseNotLcnZero()
    {
        // A leading sparse run: EZ's DataRun drops the sparse marker, so ClusterOffset arrives as 0 —
        // the old (buggy) accumulation loop read this as "LCN 0" (the boot sector) and would have
        // served boot-sector bytes as journal content.
        var runs = WindowsRawVolumeReader.AccumulateRuns(new[] { new DataRun(clustersInRun: 10, clusterOffset: 0) });

        Assert.Single(runs);
        Assert.Equal(10, runs[0].LengthClusters);
        Assert.NotEqual(0, runs[0].StartLcn); // must NOT be read as LCN 0
        Assert.True(runs[0].StartLcn < 0);    // RunStream's zero-fill sentinel
    }

    [Fact]
    public void AccumulateRuns_SparseRunBetweenRealOnes_DoesNotDisturbTheRealLcnChain()
    {
        // real run at LCN 100, then a sparse hole, then a real run whose delta (+50) is relative to
        // the LAST REAL lcn (100) — the sparse run contributes no delta baseline change.
        var runs = WindowsRawVolumeReader.AccumulateRuns(new[]
        {
            new DataRun(clustersInRun: 5, clusterOffset: 100),
            new DataRun(clustersInRun: 3, clusterOffset: 0),   // sparse
            new DataRun(clustersInRun: 2, clusterOffset: 50),
        });

        Assert.Equal(3, runs.Count);
        Assert.Equal((5, 100L), runs[0]);
        Assert.True(runs[1].StartLcn < 0); // sparse
        Assert.Equal(3, runs[1].LengthClusters);
        Assert.Equal((2, 150L), runs[2]); // 100 + 50, unaffected by the sparse run in between
    }

    // ---- Defect 1: fragment ordering/VCN-contiguity across $ATTRIBUTE_LIST extension records ----

    [Fact]
    public void MergeOrderedFragments_ContiguousFragments_ConcatenatesTheirRuns()
    {
        var fragments = new (ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)[]
        {
            (0, 1, new[] { new DataRun(clustersInRun: 2, clusterOffset: 500) }),   // VCN 0-1
            (2, 4, new[] { new DataRun(clustersInRun: 3, clusterOffset: 900) }),   // VCN 2-4, contiguous
        };

        var merged = WindowsRawVolumeReader.MergeOrderedFragments(fragments, out var gap);

        Assert.NotNull(merged);
        Assert.Null(gap);
        Assert.Equal(2, merged!.Count);
        Assert.Equal((2, 500L), merged[0]);
        Assert.Equal((3, 900L), merged[1]);
    }

    [Fact]
    public void MergeOrderedFragments_GapBetweenFragments_RefusesRatherThanSplice()
    {
        // A fragment covering VCN 5-6 is MISSING between these two — a real gap, not contiguous.
        var fragments = new (ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)[]
        {
            (0, 1, new[] { new DataRun(clustersInRun: 2, clusterOffset: 500) }),
            (5, 6, new[] { new DataRun(clustersInRun: 2, clusterOffset: 900) }),
        };

        var merged = WindowsRawVolumeReader.MergeOrderedFragments(fragments, out var gap);

        Assert.Null(merged); // refused, not spliced
        Assert.Equal(2UL, gap); // expected the next fragment to pick up at VCN 2
    }

    [Fact]
    public void MergeOrderedFragments_FirstFragmentNotAtVcnZero_RefusesRatherThanSplice()
    {
        var fragments = new (ulong StartVcn, ulong EndVcn, IReadOnlyList<DataRun> DataRuns)[]
        {
            (3, 4, new[] { new DataRun(clustersInRun: 2, clusterOffset: 500) }),
        };

        var merged = WindowsRawVolumeReader.MergeOrderedFragments(fragments, out var gap);

        Assert.Null(merged);
        Assert.Equal(0UL, gap);
    }

    // ---- Defect 3: ReadCapped must read the TAIL of the journal, not the head ----

    [Fact]
    public void ReadCapped_StreamLargerThanCap_ReadsFromTheTailNotTheHead()
    {
        var content = new byte[100];
        for (int i = 0; i < content.Length; i++) content[i] = (byte)i;
        using var stream = new MemoryStream(content);

        var (buffer, startOffset, totalLength) = UsnJrnlCollector.ReadCapped(
            stream, capBytes: 30, firstDataOffset: -1, CancellationToken.None);

        Assert.Equal(100, totalLength);
        Assert.Equal(70, startOffset); // Length(100) - cap(30)
        Assert.Equal(30, buffer.Length);
        Assert.Equal(content[70..100], buffer); // the LAST 30 bytes, not the first 30
    }

    [Fact]
    public void ReadCapped_KnownFirstDataOffsetPastTailStart_SkipsTheSparseHoleEntirely()
    {
        // The raw route knows exactly where the leading sparse hole ends (firstDataOffset). When that
        // is FURTHER into the file than a plain tail-of-cap read would reach, start there instead —
        // reading anything before it would only be known zeros.
        var content = new byte[100];
        for (int i = 0; i < content.Length; i++) content[i] = (byte)i;
        using var stream = new MemoryStream(content);

        var (buffer, startOffset, totalLength) = UsnJrnlCollector.ReadCapped(
            stream, capBytes: 30, firstDataOffset: 80, CancellationToken.None);

        Assert.Equal(100, totalLength);
        Assert.Equal(80, startOffset); // firstDataOffset(80) > tailStart(70), so it wins
        Assert.Equal(20, buffer.Length); // only 20 bytes remain after offset 80
        Assert.Equal(content[80..100], buffer);
    }

    [Fact]
    public void ReadCapped_StreamSmallerThanCap_ReadsTheWholeStreamFromTheStart()
    {
        var content = new byte[] { 1, 2, 3, 4, 5 };
        using var stream = new MemoryStream(content);

        var (buffer, startOffset, totalLength) = UsnJrnlCollector.ReadCapped(
            stream, capBytes: 1024, firstDataOffset: -1, CancellationToken.None);

        Assert.Equal(5, totalLength);
        Assert.Equal(0, startOffset); // no truncation — the whole (small) file fits under the cap
        Assert.Equal(content, buffer);
    }

    // ---- V4/V1 records are a deliberately-undecoded FORMAT, not corruption ----

    [Fact]
    public void ParseRecord_MajorVersion4_IsFlaggedUnsupportedNotCorrupt()
    {
        var buf = BuildUsnRecordV2(1, 1, 1, 1, 0, 0, 0, "x");
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4), 4); // well-formed header, V4 (write-range tracking)

        var entry = UsnJrnlCollector.ParseRecord(buf, 0, out int recordLength, out bool unsupportedVersion);

        Assert.Null(entry);
        Assert.True(unsupportedVersion);
        Assert.Equal(buf.Length, recordLength); // skips cleanly by its own declared length, not 8 bytes
    }

    [Fact]
    public void WalkBuffer_MajorVersion4Record_CountsSeparatelyFromCorruptSkips()
    {
        var v2 = BuildUsnRecordV2(1, 0, 1, 1, (uint)UsnJrnlCollector.UsnReason.FileCreate, 0, 0, "kept.txt");
        var v4 = BuildUsnRecordV2(2, 0, 2, 1, 0, 0, 0, "v4.txt");
        BinaryPrimitives.WriteUInt16LittleEndian(v4.AsSpan(4), 4);
        var buf = Concat(v2, v4);

        var entries = UsnJrnlCollector.WalkBuffer(buf, 1_000, out int skipped, out int unsupportedVersion);

        Assert.Equal(0, skipped); // NOT counted as corrupt
        Assert.Equal(1, unsupportedVersion);
        Assert.Single(entries);
        Assert.Equal("kept.txt", entries[0].FileName);
    }

    // ================================================================================================
    // W2 fix, round 2 (2026-08-21): $ATTRIBUTE_LIST entry hand-parser (EZ's own AttributeInformations
    // decode confirmed EMPTY on a real host against a genuine 136-byte resident list with real '$J'
    // entries — see docs/gateways/filesystem-system-artifacts.md). Synthetic content buffers only.
    // ================================================================================================

    /// <summary>Build one ATTRIBUTE_LIST_ENTRY: type(4)@0, entry length(2)@4, name len chars(1)@6,
    /// name offset(1)@7 (fixed at 0x1A here), starting VCN(8)@8, base file ref(8, low 48 = MFT entry,
    /// high 16 = sequence)@0x10, attribute id(2)@0x18, name (UTF-16)@0x1A. 8-byte aligned, matching
    /// real NTFS entries.</summary>
    private static byte[] BuildAttributeListEntry(uint attrType, string name, uint mftEntryNumber, ushort mftSequence = 1)
    {
        var nameBytes = Encoding.Unicode.GetBytes(name);
        int unpadded = 0x1A + nameBytes.Length;
        int length = (unpadded + 7) & ~7;
        var buf = new byte[length];
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0), attrType);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4), (ushort)length);
        buf[6] = (byte)name.Length;
        buf[7] = 0x1A;
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(8), 0); // starting VCN
        ulong baseRef = mftEntryNumber | ((ulong)mftSequence << 48);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(0x10), baseRef);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(0x18), 0); // attribute id
        nameBytes.CopyTo(buf.AsSpan(0x1A));
        return buf;
    }

    [Fact]
    public void ParseAttributeListEntries_RealShapedList_ParsesTypeNameAndEntryNumber()
    {
        // Mirrors the real host's $Extend\$UsnJrnl list: $STANDARD_INFORMATION (unnamed, base record),
        // $FILE_NAME (unnamed, base record), $Max and $J (both named, extension records).
        var si = BuildAttributeListEntry(0x10, string.Empty, mftEntryNumber: 40, mftSequence: 3);
        var fn = BuildAttributeListEntry(0x30, string.Empty, mftEntryNumber: 40, mftSequence: 3);
        var max = BuildAttributeListEntry(0x80, "$Max", mftEntryNumber: 40, mftSequence: 3);
        var j = BuildAttributeListEntry(0x80, "$J", mftEntryNumber: 41, mftSequence: 7);
        var content = Concat(si, fn, max, j);

        var entries = ParseEntries(content);

        Assert.Equal(4, entries.Count);
        var jEntry = Assert.Single(entries, e => e.Name == "$J");
        Assert.Equal(0x80u, jEntry.AttributeType);
        Assert.Equal(41u, jEntry.MftEntryNumber); // low 48 bits only — the 7 sequence-number bits are dropped
        var maxEntry = Assert.Single(entries, e => e.Name == "$Max");
        Assert.Equal(40u, maxEntry.MftEntryNumber);
    }

    [Fact]
    public void ParseAttributeListEntries_ZeroLengthEntry_StopsRatherThanLoopsForever()
    {
        var good = BuildAttributeListEntry(0x80, "$J", mftEntryNumber: 41);
        var zero = new byte[16]; // entryLength field (bytes 4-5) is 0
        var content = Concat(good, zero);

        var entries = ParseEntries(content);

        Assert.Single(entries); // the one good entry BEFORE the zero-length one is kept
        Assert.Equal("$J", entries[0].Name);
    }

    [Fact]
    public void ParseAttributeListEntries_EntryLengthPastBuffer_RefusesRatherThanReadOOB()
    {
        var good = BuildAttributeListEntry(0x80, "$J", mftEntryNumber: 41);
        var truncated = BuildAttributeListEntry(0x80, "$Max", mftEntryNumber: 40);
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(4), 60000); // declares far more than exists
        var content = Concat(good, truncated);

        var entries = ParseEntries(content);

        Assert.Single(entries);
        Assert.Equal("$J", entries[0].Name);
    }

    [Fact]
    public void ParseAttributeListEntries_EmptyContent_ReturnsEmptyNotNull()
    {
        var entries = ParseEntries(Array.Empty<byte>());

        Assert.Empty(entries);
    }

    // ParseAttributeListEntries lives on WindowsRawVolumeReader, not UsnJrnlCollector — thin wrapper
    // so the test names above stay readable without a fully-qualified call at every site.
    private static IReadOnlyList<WindowsRawVolumeReader.AttributeListEntry> ParseEntries(byte[] content) =>
        WindowsRawVolumeReader.ParseAttributeListEntries(content);

    // ================================================================================================
    // UsnJrnlCollector.FilterOperations — W-PATHLESS-ATTR / W-NCI (docs/ANALYSIS-WINDOWS-NOISE.md §2-3)
    // ================================================================================================

    private static UsnJrnlCollector.UsnOperation Op(
        string? path, UsnJrnlCollector.UsnReason reason, uint fileAttributes = 0, string fileName = "f.dat") =>
        new(1, 1, 1, fileName, path, 0, 0, (uint)reason, fileAttributes, 1);

    /// <summary>THE regression this rule exists not to repeat: docs/ANALYSIS-WINDOWS-NOISE.md §3 is a
    /// hard constraint that a pathless FileDelete is this artifact's ONLY surviving trace of a
    /// deletion once the MFT record describing it has been reused on an anti-forensics case. If this
    /// ever starts failing, W-PATHLESS-ATTR has been widened past what was approved.</summary>
    [Fact]
    public void A_pathless_FileDelete_survives_W_pathless_attr()
    {
        var (kept, pathlessAttrDropped, nciDropped) = UsnJrnlCollector.FilterOperations(
            new[] { Op(null, UsnJrnlCollector.UsnReason.FileDelete) }, filterServicing: true);

        Assert.Single(kept);
        Assert.Equal(0, pathlessAttrDropped);
        Assert.Equal(0, nciDropped);
    }

    // UsnReason is internal, so these two Theory methods take the raw uint bits (a public xUnit test
    // method cannot declare an internal parameter type) — each InlineData value is the enum cast at
    // compile time, which is still a legible constant at the call site below.
    [Theory]
    [InlineData((uint)UsnJrnlCollector.UsnReason.FileCreate)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.RenameOldName)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.RenameNewName)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.DataOverwrite)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.DataExtend)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.DataTruncation)]
    // SecurityChange is deliberately NOT in this list any more — see
    // A_pathless_security_only_operation_is_now_W_usn_acl_territory below for why, and for the
    // narrower guarantee that replaced it.
    [InlineData((uint)UsnJrnlCollector.UsnReason.StreamChange)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.EncryptionChange)]
    public void Every_pathless_operation_signal_reason_survives_W_pathless_attr(uint reasonBits)
    {
        var reason = (UsnJrnlCollector.UsnReason)reasonBits;
        var (kept, pathlessAttrDropped, _) = UsnJrnlCollector.FilterOperations(
            new[] { Op(null, reason | UsnJrnlCollector.UsnReason.Close) }, filterServicing: true);

        Assert.Single(kept);
        Assert.Equal(0, pathlessAttrDropped);
    }

    /// <summary>SecurityChange used to sit in the Theory above, because §3 of
    /// docs/ANALYSIS-WINDOWS-NOISE.md listed it among the reasons a pathless operation must never be
    /// dropped for. W-USN-ACL narrows that, and the narrowing is an ORDERING argument rather than a
    /// judgement call:
    ///
    ///   USN records are appended in USN order and the journal is trimmed from the OLDEST end. So if
    ///   an ACL stamp on object X is still in the journal, any LATER FileDelete on X is still in the
    ///   journal too — nothing between them can be selectively removed. "The delete rolled out but
    ///   the earlier SecurityChange survived" cannot happen within one journal.
    ///
    /// W-USN-ACL's third clause checks the whole journal for a delete or rename of that object, so
    /// every deletion story that exists to be caught IS caught, and what is left is an installer
    /// stamping permissions. The guarantee W-PATHLESS-ATTR gives is unchanged and still asserted
    /// here: it does not drop this row. A DIFFERENT, later rule does, and only with all three of its
    /// clauses satisfied.</summary>
    [Fact]
    public void A_pathless_security_only_operation_is_now_W_usn_acl_territory()
    {
        var tally = new UsnJrnlCollector.DecisionTally();
        var (kept, pathlessAttrDropped, _) = UsnJrnlCollector.FilterOperations(
            new[] { Op(null, UsnJrnlCollector.UsnReason.SecurityChange | UsnJrnlCollector.UsnReason.Close) },
            filterServicing: true, tally);

        Assert.Equal(0, pathlessAttrDropped);   // W-PATHLESS-ATTR's own promise is intact
        Assert.Equal(1, tally.AclStampDropped); // the removal is W-USN-ACL's, and counted as such
        Assert.Empty(kept);
    }

    [Theory]
    // The four measured real-host shapes, docs/ANALYSIS-WINDOWS-NOISE.md §2: HardLinkChange,Close
    // 5,913; IndexableChange,BasicInfoChange,Close 1,172; BasicInfoChange,Close 141; EaChange,Close 26.
    [InlineData((uint)UsnJrnlCollector.UsnReason.HardLinkChange)]
    [InlineData((uint)(UsnJrnlCollector.UsnReason.IndexableChange | UsnJrnlCollector.UsnReason.BasicInfoChange))]
    [InlineData((uint)UsnJrnlCollector.UsnReason.BasicInfoChange)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.EaChange)]
    public void A_pathless_pure_attribute_operation_is_dropped_by_W_pathless_attr(uint reasonBits)
    {
        var reason = (UsnJrnlCollector.UsnReason)reasonBits;
        var (kept, pathlessAttrDropped, _) = UsnJrnlCollector.FilterOperations(
            new[] { Op(null, reason | UsnJrnlCollector.UsnReason.Close) }, filterServicing: true);

        Assert.Empty(kept);
        Assert.Equal(1, pathlessAttrDropped);
    }

    [Fact]
    public void A_resolved_path_is_never_dropped_by_W_pathless_attr_however_boring_its_reason_mask()
    {
        // Path-free is the trigger, not the reason mask alone — a located record is always kept by
        // this rule (it may still be filtered by something else, but not by this one).
        var (kept, pathlessAttrDropped, _) = UsnJrnlCollector.FilterOperations(
            new[] { Op(@"Users\suspect\Documents\report.docx", UsnJrnlCollector.UsnReason.HardLinkChange) },
            filterServicing: true);

        Assert.Single(kept);
        Assert.Equal(0, pathlessAttrDropped);
    }

    [Fact]
    public void W_nci_drops_an_operation_carrying_the_not_content_indexed_attribute()
    {
        var (kept, _, nciDropped) = UsnJrnlCollector.FilterOperations(
            new[]
            {
                Op(@"Users\suspect\AppData\Local\Cache\thumb.db", UsnJrnlCollector.UsnReason.DataOverwrite,
                    (uint)FileAttributes.NotContentIndexed),
            },
            filterServicing: true);

        Assert.Empty(kept);
        Assert.Equal(1, nciDropped);
    }

    [Fact]
    public void An_operation_without_the_not_content_indexed_bit_survives_W_nci()
    {
        var (kept, _, nciDropped) = UsnJrnlCollector.FilterOperations(
            new[]
            {
                Op(@"Users\suspect\Documents\report.docx", UsnJrnlCollector.UsnReason.DataOverwrite,
                    (uint)FileAttributes.Archive),
            },
            filterServicing: true);

        Assert.Single(kept);
        Assert.Equal(0, nciDropped);
    }

    [Fact]
    public void An_operation_matching_both_rules_is_counted_once_under_the_first_rule_only()
    {
        // Sequential marginal counting (docs/ANALYSIS-WINDOWS-NOISE.md §2): W-PATHLESS-ATTR is checked
        // before W-NCI, so a row matching both is attributed to W-PATHLESS-ATTR alone.
        var op = Op(null, UsnJrnlCollector.UsnReason.HardLinkChange | UsnJrnlCollector.UsnReason.Close,
            (uint)FileAttributes.NotContentIndexed);

        var (kept, pathlessAttrDropped, nciDropped) = UsnJrnlCollector.FilterOperations(new[] { op }, filterServicing: true);

        Assert.Empty(kept);
        Assert.Equal(1, pathlessAttrDropped);
        Assert.Equal(0, nciDropped);
    }

    [Fact]
    public void The_keep_servicing_artifacts_opt_out_disables_both_new_rules()
    {
        var ops = new[]
        {
            Op(null, UsnJrnlCollector.UsnReason.HardLinkChange | UsnJrnlCollector.UsnReason.Close),
            Op(@"Users\suspect\Documents\report.docx", UsnJrnlCollector.UsnReason.DataOverwrite,
                (uint)FileAttributes.NotContentIndexed),
        };

        var (kept, pathlessAttrDropped, nciDropped) = UsnJrnlCollector.FilterOperations(ops, filterServicing: false);

        Assert.Equal(2, kept.Count);
        Assert.Equal(0, pathlessAttrDropped);
        Assert.Equal(0, nciDropped);
    }

    // ================================================================================================
    // W-VENDORROOT / W-APPXPKG on $UsnJrnl — operator decision 2026-09-21. Measured on the W12
    // real-host sweep: W-VENDORROOT 1,228 rows reached, 243 spared, 985 dropped; W-APPXPKG 472
    // reached, 280 spared, 192 dropped.
    // ================================================================================================

    [Theory]
    [InlineData(@"Program Files (x86)\Microsoft\EdgeCore\153.0.4234.1\msedge.dll")]
    [InlineData(@"Program Files\Vendor\App\payload.bin")]
    [InlineData(@"ProgramData\Microsoft\Windows Defender\Platform\mpengine.dll")]
    public void W_vendorroot_drops_an_update_write_under_a_vendor_payload_root(string path)
    {
        var decisions = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[] { Op(path, UsnJrnlCollector.UsnReason.DataExtend | UsnJrnlCollector.UsnReason.Close) },
            filterServicing: true, decisions);

        Assert.Empty(kept);
        Assert.Equal(1, decisions.VendorRootDropped);
    }

    /// <summary>The operator's reversal of 2026-09-21, pinned. An update WRITING under a vendor root
    /// is churn; the record of something being REMOVED or RENAMED there is the act this artifact
    /// uniquely preserves, and it is kept however stock the path looks. If this starts failing, the
    /// deletion exemption has been dropped.</summary>
    [Theory]
    [InlineData((uint)UsnJrnlCollector.UsnReason.FileDelete)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.RenameOldName)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.RenameNewName)]
    public void A_deletion_or_rename_under_a_vendor_root_survives_W_vendorroot(uint reasonBits)
    {
        var decisions = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[]
            {
                Op(@"Program Files (x86)\Microsoft\EdgeCore\152.0.1\msedge.dll",
                    (UsnJrnlCollector.UsnReason)reasonBits | UsnJrnlCollector.UsnReason.Close),
            },
            filterServicing: true, decisions);

        Assert.Single(kept);
        Assert.Equal(0, decisions.VendorRootDropped);
    }

    [Fact]
    public void W_appxpkg_drops_a_pathless_package_member_write()
    {
        var decisions = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[]
            {
                Op(null, UsnJrnlCollector.UsnReason.DataExtend | UsnJrnlCollector.UsnReason.Close,
                    fileName: "AppxBlockMap.xml"),
            },
            filterServicing: true, decisions);

        Assert.Empty(kept);
        Assert.Equal(1, decisions.AppxPkgDropped);
    }

    /// <summary>The same exemption on the name rule, and the sharper case of it: 280 of the 472 rows
    /// W-APPXPKG reached on the measured sweep were pathless FileDeletes — exactly the shape
    /// <see cref="A_pathless_FileDelete_survives_W_pathless_attr"/> exists to protect. They survive.</summary>
    [Theory]
    [InlineData((uint)UsnJrnlCollector.UsnReason.FileDelete)]
    [InlineData((uint)UsnJrnlCollector.UsnReason.RenameOldName)]
    public void A_pathless_deletion_or_rename_survives_W_appxpkg(uint reasonBits)
    {
        var decisions = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[]
            {
                Op(null, (UsnJrnlCollector.UsnReason)reasonBits | UsnJrnlCollector.UsnReason.Close,
                    fileName: "AppxBlockMap.xml"),
            },
            filterServicing: true, decisions);

        Assert.Single(kept);
        Assert.Equal(0, decisions.AppxPkgDropped);
    }

    [Fact]
    public void Neither_new_rule_touches_a_user_file_or_fires_under_the_opt_out()
    {
        var ops = new[]
        {
            Op(@"Users\suspect\Documents\ledger.xlsx", UsnJrnlCollector.UsnReason.DataExtend),
            Op(@"Users\suspect\Downloads\AppxManifest.xml", UsnJrnlCollector.UsnReason.DataExtend,
                fileName: "AppxManifest.xml"),
            Op(@"Program Files\Vendor\App\payload.bin", UsnJrnlCollector.UsnReason.DataExtend),
        };

        var onDecisions = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(ops, filterServicing: true, onDecisions);

        // The user's own Downloads copy survives: W-APPXPKG is confined to rows with NO resolved path,
        // because with a location in hand there is always a better signal than the file's name.
        Assert.Equal(2, kept.Count);
        Assert.Equal(@"Users\suspect\Downloads\AppxManifest.xml", kept[1].Path);
        Assert.Equal(1, onDecisions.VendorRootDropped);
        Assert.Equal(0, onDecisions.AppxPkgDropped);

        var offDecisions = new UsnJrnlCollector.DecisionTally();
        var (allKept, _, _) = UsnJrnlCollector.FilterOperations(ops, filterServicing: false, offDecisions);

        Assert.Equal(3, allKept.Count);
        Assert.Equal(0, offDecisions.VendorRootDropped);
        Assert.Equal(0, offDecisions.AppxPkgDropped);
    }

    // ================================================================================================
    // W-USN-ACL (U1) — an installer stamping a security descriptor, measured on the real W11 host
    // ================================================================================================

    private static UsnJrnlCollector.UsnOperation AclOp(
        string? path, UsnJrnlCollector.UsnReason reason, ulong fileRef, string fileName = "index.js") =>
        new(1, 1, fileRef, fileName, path, 0, 0, (uint)reason, 0, 1);

    private const UsnJrnlCollector.UsnReason SecOnly =
        UsnJrnlCollector.UsnReason.SecurityChange | UsnJrnlCollector.UsnReason.Close;

    /// <summary>The rule itself: pathless, SecurityChange and nothing else, object never deleted.</summary>
    [Fact]
    public void W_usn_acl_drops_a_pathless_security_only_operation()
    {
        var tally = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[] { AclOp(null, SecOnly, fileRef: 10) }, filterServicing: true, tally);

        Assert.Empty(kept);
        Assert.Equal(1, tally.AclStampDropped);
    }

    /// <summary>Clause 2. A security change on a file whose path DID resolve stays — a suspect taking
    /// ownership of a file to reach it is a real act, and pathlessness is the only thing separating
    /// that from an installer's bulk ACL sweep.</summary>
    [Fact]
    public void W_usn_acl_never_touches_a_security_change_that_resolved_a_path()
    {
        var tally = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[] { AclOp(@"Users\suspect\Documents\ledger.xlsx", SecOnly, fileRef: 11) },
            filterServicing: true, tally);

        Assert.Single(kept);
        Assert.Equal(0, tally.AclStampDropped);
    }

    /// <summary>Clause 1. SecurityChange alongside a data write is not an ACL stamp — the file's
    /// contents changed, which is an act on the object.</summary>
    [Fact]
    public void W_usn_acl_never_touches_a_security_change_that_also_wrote_data()
    {
        var tally = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[] { AclOp(null, SecOnly | UsnJrnlCollector.UsnReason.DataExtend, fileRef: 12) },
            filterServicing: true, tally);

        Assert.Single(kept);
        Assert.Equal(0, tally.AclStampDropped);
    }

    /// <summary>Clause 3, and the one a measurement forced. 3,136 of the 3,137 addressable
    /// non-SecurityChange pathless rows on the real host belong to an object the journal records being
    /// deleted. A rule that judges each row alone would keep "this file was deleted" — spared by
    /// operator decision — while discarding "this file was created and written at 02:14". So an ACL
    /// stamp on an object that is deleted ANYWHERE in the journal is kept, even though the row being
    /// judged satisfies the other two clauses on its own.</summary>
    [Fact]
    public void W_usn_acl_spares_an_acl_stamp_on_an_object_that_is_deleted_elsewhere()
    {
        var tally = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[]
            {
                AclOp(null, SecOnly, fileRef: 20, fileName: "evidence.docx"),
                AclOp(null, UsnJrnlCollector.UsnReason.FileDelete | UsnJrnlCollector.UsnReason.Close,
                      fileRef: 20, fileName: "evidence.docx"),
            },
            filterServicing: true, tally);

        Assert.Equal(2, kept.Count);
        Assert.Equal(0, tally.AclStampDropped);
    }

    /// <summary>The opt-out still governs this rule like the other five.</summary>
    [Fact]
    public void W_usn_acl_is_a_no_op_under_keep_servicing_artifacts()
    {
        var tally = new UsnJrnlCollector.DecisionTally();
        var (kept, _, _) = UsnJrnlCollector.FilterOperations(
            new[] { AclOp(null, SecOnly, fileRef: 30) }, filterServicing: false, tally);

        Assert.Single(kept);
        Assert.Equal(0, tally.AclStampDropped);
    }
}
