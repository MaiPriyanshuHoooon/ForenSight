using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// wip/mft-bulk-read: the FILE-record table walk (<see cref="MftDeletedCollector.ScanRunChunked"/>)
/// and the $MFT reassembly stream (<see cref="WindowsRawVolumeReader.OpenMftStream"/>/its internal
/// <c>RunStream</c>) both used to cost one seek+read PER RECORD or PER RUN — measured 29s for
/// deletedfiles and ~5 MB/s for the Lab-tier $MFT parse on a real 353k-record Windows 11 ARM host.
/// These tests prove: (1) the bulk-chunked walk yields byte-identical facts to the old per-record
/// walk, including a record straddling a chunk boundary and a run shorter than the volume declares,
/// and (2) the reassembly stream now serves large (&gt;=64 KiB) reads to its caller even when the
/// $MFT's own data runs are fragmented, by counting the underlying volume's Read calls.
/// </summary>
public sealed class MftBulkReadTests
{
    // ---- ScanRunChunked: bulk-chunked walk vs. the original per-record reference ------------------

    private static byte[] BuildMinimalFileRecord(uint entryNumber, string fileName, long parentRecord, bool inUse)
    {
        var rec = new byte[1024];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), (ushort)(inUse ? 0x01 : 0x00));
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), 1024);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(1022), 0x0001);

        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int fnContent = 66 + nameBytes.Length;
        int fnLen = (24 + fnContent + 7) & ~7;
        const int p = 0x38;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 4), (uint)fnLen);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + 0x10), (uint)fnContent);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(p + 0x14), 24);
        int c = p + 24;
        BinaryPrimitives.WriteInt64LittleEndian(rec.AsSpan(c), parentRecord);
        rec[c + 64] = (byte)fileName.Length;
        rec[c + 65] = 1;
        nameBytes.CopyTo(rec.AsSpan(c + 66));

        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(p + fnLen), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x18), (uint)(p + fnLen + 4));
        return rec;
    }

    /// <summary>The pre-existing behavior, byte for byte: one seek+read per record. Used only as the
    /// correctness oracle these tests hold the bulk-chunked walk to.</summary>
    private static List<(long RecordNumber, string? FileName)> ReferenceWalk(
        Stream vol, long runByteStart, long runByteLen, int recordSize, ref long scanned)
    {
        var results = new List<(long, string?)>();
        for (long off = 0; off + recordSize <= runByteLen; off += recordSize)
        {
            if (scanned++ >= 4_000_000)
                break;
            var raw = RawVolume.ReadAt(vol, runByteStart + off, recordSize);
            if (raw is null)
                break;
            var rec = MftDeletedCollector.ParseRecord(raw, scanned - 1);
            if (rec is not null)
                results.Add((rec.RecordNumber, rec.FileName));
        }
        return results;
    }

    private static List<(long RecordNumber, string? FileName)> ChunkedWalk(
        Stream vol, long runByteStart, long runByteLen, int recordSize, long chunkBytes, ref long scanned)
    {
        var results = new List<(long, string?)>();
        MftDeletedCollector.ScanRunChunked(vol, runByteStart, runByteLen, recordSize, chunkBytes,
            CancellationToken.None, ref scanned, new List<Fact>(),
            (rec, recordNumber) => results.Add((rec.RecordNumber, rec.FileName)));
        return results;
    }

    [Fact]
    public void ChunkedWalk_MatchesPerRecordReference_OnAContiguousRun()
    {
        const int recordCount = 40;
        var volume = new byte[recordCount * 1024];
        for (uint i = 0; i < recordCount; i++)
            BuildMinimalFileRecord(i, $"file{i}.txt", parentRecord: 5, inUse: i % 3 == 0).CopyTo(volume, (int)i * 1024);

        using var refStream = new MemoryStream(volume);
        long refScanned = 0;
        var expected = ReferenceWalk(refStream, 0, volume.Length, 1024, ref refScanned);

        using var chunkedStream = new MemoryStream(volume);
        long chunkedScanned = 0;
        // A real chunk size: comfortably bigger than every record, evenly divides 1024 (no straddle
        // in THIS test — the straddle case gets its own test below).
        var actual = ChunkedWalk(chunkedStream, 0, volume.Length, 1024, MftDeletedCollector.ChunkReadBytes, ref chunkedScanned);

        Assert.Equal(expected, actual);
        Assert.Equal(refScanned, chunkedScanned);
        Assert.Equal(recordCount, actual.Count);
    }

    /// <summary>wip/mft-bulk-read round 2: ParseRecord is now called in PARALLEL across each chunk's
    /// record slots (<see cref="MftDeletedCollector.ScanRunChunked"/>'s doc explains why that is safe —
    /// parsing has no shared state). The one thing parallelism can break that a single run would never
    /// catch is NON-DETERMINISM: a race that occasionally reorders or drops a result. This runs the
    /// SAME chunked walk over the SAME data three times (6,000 records, 16-KiB/16-slot chunks — 375
    /// separate <c>Parallel.For</c> batches, not the single-slot fast path), and asserts every run is
    /// not just equal in CONTENT but in the exact same ORDER, and matches the single-threaded reference
    /// oracle.</summary>
    [Fact]
    public void ChunkedWalk_ParallelParsePath_IsDeterministic_AcrossRepeatedRuns()
    {
        const int recordCount = 6000;
        const int chunkBytes = 16 * 1024; // 16 slots/chunk @ 1024B records — many chunks, real batches
        var volume = new byte[recordCount * 1024];
        for (uint i = 0; i < recordCount; i++)
        {
            // A mix of in-use and deleted records with varying parents, closer to a real $MFT's
            // variety than a uniform stream — a race in the sequential apply step (directories dict,
            // tally) is more likely to surface against varied input.
            var inUse = i % 3 != 0;
            BuildMinimalFileRecord(i, $"file{i}.dat", parentRecord: i % 7, inUse).CopyTo(volume, (int)i * 1024);
        }

        using var refStream = new MemoryStream(volume);
        long refScanned = 0;
        var expected = ReferenceWalk(refStream, 0, volume.Length, 1024, ref refScanned);

        var runs = new List<List<(long RecordNumber, string? FileName)>>();
        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var stream = new MemoryStream(volume);
            long scanned = 0;
            runs.Add(ChunkedWalk(stream, 0, volume.Length, 1024, chunkBytes, ref scanned));
            Assert.Equal(refScanned, scanned);
        }

        foreach (var run in runs)
            Assert.Equal(expected, run); // same content, same ORDER, every time
    }

    [Fact]
    public void ChunkedWalk_MatchesReference_WhenAChunkSizeSplitsARecordAcrossTheBoundary()
    {
        const int recordCount = 12;
        var volume = new byte[recordCount * 1024];
        for (uint i = 0; i < recordCount; i++)
            BuildMinimalFileRecord(i, $"straddle{i}.dat", parentRecord: 5, inUse: false).CopyTo(volume, (int)i * 1024);

        using var refStream = new MemoryStream(volume);
        long refScanned = 0;
        var expected = ReferenceWalk(refStream, 0, volume.Length, 1024, ref refScanned);

        using var chunkedStream = new MemoryStream(volume);
        long chunkedScanned = 0;
        // 1500 does NOT divide 1024 — every other chunk boundary lands mid-record, forcing the
        // carry-completion path on essentially every chunk.
        var actual = ChunkedWalk(chunkedStream, 0, volume.Length, 1024, 1500, ref chunkedScanned);

        Assert.Equal(expected, actual);
        Assert.Equal(recordCount, actual.Count);
    }

    [Fact]
    public void ChunkedWalk_MatchesReference_AcrossTwoFragmentedRuns_WithASharedScanCounter()
    {
        // Two separate "runs" backed by two separate byte regions of the SAME volume, at different
        // offsets — exactly what ReadMft's outer foreach does per data run, sharing one `scanned`
        // counter across both so record numbering stays global.
        const int recordsPerRun = 9;
        const long runBStart = 12_000;
        var volume = new byte[runBStart + recordsPerRun * 1024];
        for (uint i = 0; i < recordsPerRun; i++)
            BuildMinimalFileRecord(i, $"runA_{i}.txt", 5, false).CopyTo(volume, (int)i * 1024);
        for (uint i = 0; i < recordsPerRun; i++)
            BuildMinimalFileRecord(i, $"runB_{i}.txt", 5, false).CopyTo(volume, (int)(runBStart + i * 1024));

        using var refStream = new MemoryStream(volume);
        long refScanned = 0;
        var expected = ReferenceWalk(refStream, 0, recordsPerRun * 1024, 1024, ref refScanned);
        expected.AddRange(ReferenceWalk(refStream, runBStart, recordsPerRun * 1024, 1024, ref refScanned));

        using var chunkedStream = new MemoryStream(volume);
        long chunkedScanned = 0;
        // A tiny chunk size here too, so both the straddle path and the cross-run counter share are
        // exercised together.
        var actual = ChunkedWalk(chunkedStream, 0, recordsPerRun * 1024, 1024, 700, ref chunkedScanned);
        actual.AddRange(ChunkedWalk(chunkedStream, runBStart, recordsPerRun * 1024, 1024, 700, ref chunkedScanned));

        Assert.Equal(expected, actual);
        Assert.Equal(refScanned, chunkedScanned);
        Assert.Equal(recordsPerRun * 2, actual.Count);
    }

    [Fact]
    public void ChunkedWalk_StopsCleanly_WhenTheVolumeIsShorterThanTheDeclaredRun()
    {
        const int recordCount = 5;
        var volume = new byte[recordCount * 1024]; // the run below claims MORE than this
        for (uint i = 0; i < recordCount; i++)
            BuildMinimalFileRecord(i, $"short{i}.txt", 5, false).CopyTo(volume, (int)i * 1024);

        var declaredRunLen = (recordCount + 20) * 1024L; // 20 records past the real end of the volume

        using var refStream = new MemoryStream(volume);
        long refScanned = 0;
        var expected = ReferenceWalk(refStream, 0, declaredRunLen, 1024, ref refScanned);

        using var chunkedStream = new MemoryStream(volume);
        long chunkedScanned = 0;
        var actual = ChunkedWalk(chunkedStream, 0, declaredRunLen, 1024, MftDeletedCollector.ChunkReadBytes, ref chunkedScanned);

        Assert.Equal(expected, actual);
        Assert.Equal(recordCount, actual.Count); // only the records that actually exist on the volume
    }

    // ---- OpenMftStream/RunStream: bulk reassembly across fragmented + sparse runs -----------------

    private sealed class CountingStream : Stream
    {
        private readonly Stream _inner;
        public readonly List<int> ReadSizes = new();
        public CountingStream(Stream inner) => _inner = inner;
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = _inner.Read(buffer, offset, count);
            ReadSizes.Add(n);
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void Flush() => _inner.Flush();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static byte[] EncodeDataRun(ulong length, long offsetDelta)
    {
        var lenBytes = new List<byte>();
        var v = length;
        if (v == 0) lenBytes.Add(0);
        while (v != 0) { lenBytes.Add((byte)(v & 0xFF)); v >>= 8; }
        var offBytes = new List<byte>();
        if (offsetDelta != 0)
        {
            var d = offsetDelta;
            do { offBytes.Add((byte)(d & 0xFF)); d >>= 8; } while (d != 0 && d != -1);
            var last = offBytes[^1];
            if (d == 0 && (last & 0x80) != 0) offBytes.Add(0);
            else if (d == -1 && (last & 0x80) == 0) offBytes.Add(0xFF);
        }
        var result = new byte[1 + lenBytes.Count + offBytes.Count];
        result[0] = (byte)((offBytes.Count << 4) | lenBytes.Count);
        lenBytes.CopyTo(result, 1);
        offBytes.CopyTo(result, 1 + lenBytes.Count);
        return result;
    }

    private static byte[] EncodeDataRuns(params (ulong Length, long OffsetDelta)[] runs)
    {
        using var ms = new MemoryStream();
        foreach (var (len, delta) in runs)
            ms.Write(EncodeDataRun(len, delta));
        ms.WriteByte(0);
        return ms.ToArray();
    }

    private static byte[] BuildNonResidentDataAttribute(long endVcn, long allocatedSize, long actualSize, byte[] runBytes)
    {
        const int headerLen = 64;
        var padded = (headerLen + runBytes.Length + 7) & ~7;
        var attr = new byte[padded];
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(0), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(attr.AsSpan(4), (uint)padded);
        attr[8] = 1; // non-resident
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(16), 0);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(24), endVcn);
        BinaryPrimitives.WriteUInt16LittleEndian(attr.AsSpan(0x20), headerLen); // data-run offset — ReadData reads this
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(40), allocatedSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(48), actualSize);
        BinaryPrimitives.WriteInt64LittleEndian(attr.AsSpan(56), actualSize); // initialized size
        runBytes.CopyTo(attr.AsSpan(headerLen));
        return attr;
    }

    private static byte[] BuildMftRecordZero(byte[] dataAttribute)
    {
        var rec = new byte[1024];
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x04), 0x30);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x06), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x16), 0x01);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x1C), 1024);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.AsSpan(1022), 0x0001);
        dataAttribute.CopyTo(rec, 0x38);
        var end = 0x38 + dataAttribute.Length;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(end), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.AsSpan(0x18), (uint)(end + 4));
        return rec;
    }

    [Fact]
    public void OpenMftStream_ReassemblesFragmentedAndSparseRuns_WithLargeUnderlyingReads()
    {
        const int bytesPerSector = 512;
        const int bytesPerCluster = 4096;
        const long mftLcn = 2;

        // $MFT's own $DATA: a real run of 200 clusters (~800 KiB) at LCN 100, a SPARSE run of 30
        // clusters, then another real run of 200 clusters far away at LCN 5000 — deliberately
        // fragmented and non-contiguous, standing in for the real host's fragmented $MFT.
        const long run1Clusters = 200, sparseClusters = 30, run2Clusters = 200;
        const long run1Lcn = 100, run2Lcn = 5000;
        var runs = EncodeDataRuns(
            ((ulong)run1Clusters, run1Lcn),
            ((ulong)sparseClusters, 0),
            ((ulong)run2Clusters, run2Lcn - run1Lcn));
        var totalClusters = run1Clusters + sparseClusters + run2Clusters;
        var dataAttr = BuildNonResidentDataAttribute(totalClusters - 1,
            totalClusters * bytesPerCluster, totalClusters * bytesPerCluster, runs);
        var record0 = BuildMftRecordZero(dataAttr);

        var volumeSize = (run2Lcn + run2Clusters + 10) * bytesPerCluster;
        var volume = new byte[volumeSize];
        Array.Copy(record0, 0, volume, mftLcn * bytesPerCluster, record0.Length);

        // Deterministic, distinguishable content in each real run so reassembly can be verified byte
        // for byte (and to prove the sparse gap reads back as zeros, not garbage or a mismatch).
        var rnd = new Random(12345);
        var run1Bytes = new byte[run1Clusters * bytesPerCluster];
        rnd.NextBytes(run1Bytes);
        Array.Copy(run1Bytes, 0, volume, run1Lcn * bytesPerCluster, run1Bytes.Length);
        var run2Bytes = new byte[run2Clusters * bytesPerCluster];
        rnd.NextBytes(run2Bytes);
        Array.Copy(run2Bytes, 0, volume, run2Lcn * bytesPerCluster, run2Bytes.Length);

        var geometry = new NtfsBootSector(bytesPerSector, bytesPerCluster / bytesPerSector, bytesPerCluster, mftLcn, 1024);
        var counting = new CountingStream(new MemoryStream(volume));
        using var reader = WindowsRawVolumeReader.ForTesting(counting, geometry);

        var stream = reader.OpenMftStream();
        Assert.NotNull(stream);
        using var actual = new MemoryStream();
        stream!.CopyTo(actual);

        var expected = new byte[totalClusters * bytesPerCluster];
        run1Bytes.CopyTo(expected, 0);
        // sparse region stays zero
        run2Bytes.CopyTo(expected, (run1Clusters + sparseClusters) * bytesPerCluster);
        Assert.Equal(expected, actual.ToArray());

        // The whole point of wip/mft-bulk-read: despite the run list being fragmented into 3 pieces,
        // the caller must still see large reads from the volume — not one small read per record
        // (which, at ~1,600 non-sparse bytes moved per record, would mean hundreds of reads here), and
        // not one read per record-sized slice of a run. The FIRST logged read is record 0's own 1 KiB
        // bootstrap parse (MftDataRuns, to learn the run list at all) — unavoidable, one-time, and
        // unrelated to the bulk-content path this test is about, so it is excluded below.
        //
        // The bar is "almost all bytes arrive via >=64 KiB reads", not "every single read" — a run
        // boundary (or a sparse-hole boundary) can legitimately leave a short tail slice smaller than
        // the fill window, exactly like the last block of any chunked I/O scheme; that is harmless and
        // unrelated to the per-record defect this fix targets. What the OLD code could never produce
        // is what we see here: a small, bounded number of reads (not one per record) that are
        // overwhelmingly large.
        var bulkReads = counting.ReadSizes.Skip(1).Where(n => n > 0).ToList();
        Assert.NotEmpty(bulkReads);
        Assert.True(bulkReads.Count <= 20,
            $"expected a handful of bulk reads, not one per record/cluster slice — got {bulkReads.Count}: [{string.Join(", ", bulkReads)}]");
        var largeBytes = bulkReads.Where(n => n >= 64 * 1024).Sum();
        var totalBytes = bulkReads.Sum();
        Assert.True(largeBytes >= totalBytes * 0.9,
            $">= 64 KiB reads should carry the overwhelming majority of bytes moved — got {largeBytes}/{totalBytes} " +
            $"across reads [{string.Join(", ", bulkReads)}]");
    }
}
