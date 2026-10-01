using System.Buffers.Binary;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// wip/mft-bulk-read round 2: the real-host VM still showed a 29.2s gap after the read fix landed,
/// on a 908,066,816-byte $MFT (~887k record slots) where the read itself should cost ~2-3s at the
/// measured 394 MB/s tier — i.e. the walk moved from I/O-bound to CPU-bound. This is the local
/// benchmark that finds WHERE: it builds a synthetic $MFT at the same scale and drives
/// <see cref="MftDeletedCollector.ReadMft"/> directly (now <c>internal</c> for exactly this reason),
/// reading the read/parse-filter/hash split back via <see cref="MftDeletedCollector.MftWalkStats"/>
/// instead of parsing footprint text.
///
/// Default record count is small enough to run in every `dotnet test` pass (a correctness+timing
/// smoke test, not a load test); set the <c>MFT_BENCH_RECORDS</c> environment variable to scale it up
/// to the real host's ~887,000 for an actual benchmark run — that is what this class's own
/// investigation used (see the report for the numbers).
/// </summary>
public sealed class MftBulkReadBenchmarkTests
{
    private readonly ITestOutputHelper _output;
    public MftBulkReadBenchmarkTests(ITestOutputHelper output) => _output = output;

    private const int BytesPerSector = 512;
    private const int BytesPerCluster = 4096;
    private const int RecordSize = 1024;
    private const long MftLcn = 2;

    private static byte[] BuildBootSector(long mftLcn)
    {
        var boot = new byte[512];
        "NTFS    "u8.CopyTo(boot.AsSpan(0x03));
        BinaryPrimitives.WriteUInt16LittleEndian(boot.AsSpan(0x0B), BytesPerSector);
        boot[0x0D] = (byte)(BytesPerCluster / BytesPerSector);
        BinaryPrimitives.WriteInt64LittleEndian(boot.AsSpan(0x30), mftLcn);
        boot[0x40] = unchecked((byte)(sbyte)-10); // 2^10 = 1024-byte records
        return boot;
    }

    /// <summary>One FILE record: $STANDARD_INFORMATION + $FILE_NAME + $DATA (resident, or non-resident
    /// pointing at <paramref name="nonResidentLcn"/> for <paramref name="nonResidentClusters"/>
    /// clusters). Deliberately minimal — this benchmark is about the WALK's own CPU cost, not about
    /// exercising every attribute shape (the equivalence tests in MftBulkReadTests.cs already do that).</summary>
    private static void WriteRecord(Span<byte> rec, uint entryNumber, string fileName, long parentRecord,
        bool inUse, byte[]? residentBody, long nonResidentClusters, long nonResidentLcn,
        long? realSizeOverride = null)
    {
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x04), 0x30);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x06), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x16), (ushort)(inUse ? 0x01 : 0x00));
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x10), 1); // sequence
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(1022), 0x0001);

        // $STANDARD_INFORMATION @ 0x38 — fixed 72-byte attribute, content @ +24.
        const int siOff = 0x38, siLen = 72;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(siOff), 0x10);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(siOff + 4), siLen);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(siOff + 0x14), 24);
        BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(siOff + 24), DateTime.UtcNow.ToFileTimeUtc());

        // $FILE_NAME right after.
        var fnOff = siOff + siLen;
        var nameBytes = Encoding.Unicode.GetBytes(fileName);
        int fnContent = 66 + nameBytes.Length;
        int fnLen = (24 + fnContent + 7) & ~7;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(fnOff), 0x30);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(fnOff + 4), (uint)fnLen);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(fnOff + 0x10), (uint)fnContent);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(fnOff + 0x14), 24);
        var c = fnOff + 24;
        BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(c), parentRecord);
        rec[c + 64] = (byte)fileName.Length;
        rec[c + 65] = 1;
        nameBytes.CopyTo(rec.Slice(c + 66));

        // $DATA right after that.
        var dataOff = fnOff + fnLen;
        int dataLen;
        if (residentBody is not null)
        {
            dataLen = (24 + residentBody.Length + 7) & ~7;
            BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff), 0x80);
            BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff + 4), (uint)dataLen);
            rec[dataOff + 8] = 0; // resident
            BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff + 0x10), (uint)residentBody.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(dataOff + 0x14), 24);
            residentBody.CopyTo(rec.Slice(dataOff + 24));
        }
        else if (nonResidentClusters > 0)
        {
            var runBytes = EncodeDataRun((ulong)nonResidentClusters, nonResidentLcn);
            var runField = new byte[runBytes.Length + 1];
            runBytes.CopyTo(runField, 0); // terminator byte stays 0
            const int headerLen = 64;
            dataLen = (headerLen + runField.Length + 7) & ~7;
            BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff), 0x80);
            BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff + 4), (uint)dataLen);
            rec[dataOff + 8] = 1; // non-resident
            var allocatedSize = nonResidentClusters * BytesPerCluster; // always whole clusters
            var realSize = realSizeOverride ?? allocatedSize; // the TRUE byte count — may be < allocatedSize
            BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(dataOff + 0x20), headerLen); // run offset
            BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(dataOff + 0x28), allocatedSize);
            BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(dataOff + 0x30), realSize);
            runField.CopyTo(rec.Slice(dataOff + headerLen));
        }
        else
        {
            dataLen = 0; // no $DATA at all (rare on a real volume, fine for the majority in-use records)
        }

        var end = dataOff + dataLen;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(end), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(0x18), (uint)(end + 4));
    }

    private static byte[] EncodeDataRun(ulong length, long lcn)
    {
        var lenBytes = new List<byte>();
        var v = length;
        while (v != 0) { lenBytes.Add((byte)(v & 0xFF)); v >>= 8; }
        if (lenBytes.Count == 0) lenBytes.Add(0);
        var offBytes = new List<byte>();
        var d = lcn;
        do { offBytes.Add((byte)(d & 0xFF)); d >>= 8; } while (d != 0);
        if ((offBytes[^1] & 0x80) != 0) offBytes.Add(0); // keep it unambiguously positive
        var result = new byte[1 + lenBytes.Count + offBytes.Count];
        result[0] = (byte)((offBytes.Count << 4) | lenBytes.Count);
        lenBytes.CopyTo(result, 1);
        offBytes.CopyTo(result, 1 + lenBytes.Count);
        return result;
    }

    /// <summary>Builds a synthetic volume: <paramref name="recordCount"/> FILE-record slots starting at
    /// <c>MftLcn</c>, then a data region holding the non-resident content for the deleted records that
    /// get one. Roughly 1 in 200 records is deleted-with-a-name (matching the real host's ~578-in-887k
    /// ballpark within an order of magnitude); of those, half get ~2 KB of resident content and half
    /// get 256 KB of non-resident content, so both of TryHashContent's routes actually run.</summary>
    private static (byte[] Volume, long MftBytes) BuildSyntheticVolume(int recordCount)
    {
        const long dataStartLcn = 1_000_000; // comfortably clear of the $MFT region
        var mftBytes = (long)recordCount * RecordSize;
        var rnd = new Random(42);

        var nonResidentContentClusters = 64L; // 256 KiB
        var nonResidentSlots = recordCount / 400; // half of the ~1-in-200 deleted share
        var dataRegionBytes = nonResidentSlots * nonResidentContentClusters * BytesPerCluster;
        var volumeSize = MftLcn * BytesPerCluster + mftBytes + dataRegionBytes + BytesPerCluster;
        var volume = new byte[volumeSize];
        BuildBootSector(MftLcn).CopyTo(volume, 0);

        // Record 0 ($MFT's own record): one contiguous run covering every record slot.
        var mftClusters = (mftBytes + BytesPerCluster - 1) / BytesPerCluster;
        Span<byte> rec0 = volume.AsSpan((int)(MftLcn * BytesPerCluster), RecordSize);
        WriteMftSelfRecord(rec0, mftClusters, MftLcn);

        long nextDataLcn = dataStartLcn;
        for (uint i = 1; i < recordCount; i++)
        {
            var recOffset = (int)(MftLcn * BytesPerCluster + (long)i * RecordSize);
            var rec = volume.AsSpan(recOffset, RecordSize);
            var isDeleted = i % 200 == 0;
            if (!isDeleted)
            {
                WriteRecord(rec, i, $"file{i}.dat", 5, inUse: true, residentBody: null, 0, 0);
                continue;
            }

            if (i % 400 == 0)
            {
                // resident-content deleted record — must fit inside the 1024-byte record alongside
                // its $STANDARD_INFORMATION and $FILE_NAME attributes (~200 bytes leaves headroom).
                var body = new byte[200];
                rnd.NextBytes(body);
                WriteRecord(rec, i, $"deleted_small_{i}.txt", 5, inUse: false, residentBody: body, 0, 0);
            }
            else
            {
                // non-resident-content deleted record — real bytes live in the data region below
                var contentOffset = MftLcn * BytesPerCluster + mftBytes + (nextDataLcn - dataStartLcn) * BytesPerCluster;
                var content = volume.AsSpan((int)contentOffset, (int)(nonResidentContentClusters * BytesPerCluster));
                rnd.NextBytes(content);
                WriteRecord(rec, i, $"deleted_big_{i}.bin", 5, inUse: false, residentBody: null,
                    nonResidentContentClusters, nextDataLcn);
                nextDataLcn += nonResidentContentClusters;
            }
        }
        return (volume, mftBytes);
    }

    private static void WriteMftSelfRecord(Span<byte> rec, long mftClusters, long mftLcn)
    {
        "FILE"u8.CopyTo(rec);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x04), 0x30);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x06), 3);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x14), 0x38);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x16), 0x01);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(0x30), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(510), 0x0001);
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(1022), 0x0001);

        const int dataOff = 0x38, headerLen = 64;
        // $MFT's own $DATA is a single contiguous run at MftLcn, mftClusters long.
        var runBytes = EncodeDataRun((ulong)mftClusters, mftLcn);
        var runField = new byte[runBytes.Length + 1];
        runBytes.CopyTo(runField, 0);
        var dataLen = (headerLen + runField.Length + 7) & ~7;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff), 0x80);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(dataOff + 4), (uint)dataLen);
        rec[dataOff + 8] = 1;
        var actualSize = mftClusters * BytesPerCluster;
        BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(dataOff + 0x20), headerLen);
        BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(dataOff + 0x28), actualSize);
        BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(dataOff + 0x30), actualSize);
        runField.CopyTo(rec.Slice(dataOff + headerLen));

        var end = dataOff + dataLen;
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(end), 0xFFFFFFFF);
        BinaryPrimitives.WriteUInt32LittleEndian(rec.Slice(0x18), (uint)(end + 4));
    }

    [Fact]
    public void Benchmark_MftWalk_ReportsReadParseHashSplit()
    {
        var recordCount = int.TryParse(Environment.GetEnvironmentVariable("MFT_BENCH_RECORDS"), out var n)
            ? n
            : 25_000; // fast enough for every `dotnet test` pass; set MFT_BENCH_RECORDS to scale up

        var (volume, mftBytes) = BuildSyntheticVolume(recordCount);
        using var vol = new MemoryStream(volume);
        var context = new CollectionContext
        {
            TargetPath = "C:",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
        };
        var facts = new List<Fact>();
        var stats = new MftDeletedCollector.MftWalkStats();

        var wall = Stopwatch.StartNew();
        MftDeletedCollector.ReadMft("bench", vol, context, facts, CancellationToken.None, stats);
        wall.Stop();

        _output.WriteLine($"records={recordCount} mftBytes={mftBytes:N0}");
        _output.WriteLine($"scanned={stats.RecordsScanned:N0} bytesRead={stats.BytesRead:N0} chunkReads={stats.ChunkReadCount:N0}");
        _output.WriteLine($"read={stats.ReadElapsed.TotalMilliseconds:N1}ms parse(parallel)={stats.ParseElapsed.TotalMilliseconds:N1}ms " +
                           $"filter+fact-build(sequential)={stats.FilterElapsed.TotalMilliseconds:N1}ms hash={stats.HashElapsed.TotalMilliseconds:N1}ms " +
                           $"walkTotal={stats.TotalElapsed.TotalMilliseconds:N1}ms wall={wall.Elapsed.TotalMilliseconds:N1}ms " +
                           $"processorCount={Environment.ProcessorCount}");
        _output.WriteLine($"facts={facts.Count}");

        Assert.Equal(recordCount, stats.RecordsScanned);
        Assert.True(stats.BytesRead >= mftBytes);
    }

    // ---- wip/mft-bulk-read round 3: content-hash read shape ---------------------------------------

    private static CollectionContext NewContext() => new()
    {
        TargetPath = "C:",
        OutputDirectory = Path.GetTempPath(),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOs.Windows,
    };

    /// <summary>A minimal volume: $MFT's own record (entry 0) plus ONE deleted, NON-RESIDENT file
    /// record (entry 1) whose content lives in a separate region filled with known deterministic
    /// bytes, so the produced hash can be checked against an independently-computed digest and the
    /// read pattern that produced it can be inspected via a counting stream.</summary>
    private static (byte[] Volume, byte[] Content) BuildSingleNonResidentFileVolume(long contentClusters)
    {
        const int recordCount = 2; // record 0 ($MFT) + record 1 (the deleted file)
        var mftBytes = (long)recordCount * RecordSize;
        var mftClusters = (mftBytes + BytesPerCluster - 1) / BytesPerCluster;
        const long contentLcn = 200; // comfortably clear of the tiny (1-cluster) $MFT region here

        var volume = new byte[(contentLcn + contentClusters + 10) * BytesPerCluster];
        BuildBootSector(MftLcn).CopyTo(volume, 0);
        WriteMftSelfRecord(volume.AsSpan((int)(MftLcn * BytesPerCluster), RecordSize), mftClusters, MftLcn);

        var content = new byte[contentClusters * BytesPerCluster];
        new Random(777).NextBytes(content);
        Array.Copy(content, 0, volume, (int)(contentLcn * BytesPerCluster), content.Length);

        var fileRecOffset = (int)(MftLcn * BytesPerCluster + RecordSize); // entry 1
        WriteRecord(volume.AsSpan(fileRecOffset, RecordSize), 1, "deleted_evidence.bin", parentRecord: 5,
            inUse: false, residentBody: null, contentClusters, contentLcn);

        return (volume, content);
    }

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
            lock (ReadSizes) ReadSizes.Add(n); // hash workers may run on separate streams/threads
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override void Flush() => _inner.Flush();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>wip/mft-bulk-read round 3, "do not change what is hashed or the hash values": the
    /// digest a deleted non-resident file produces through the new large-aligned-read path must be
    /// EXACTLY what SHA256/MD5 over the known content bytes gives directly — proving the read-shape
    /// rewrite (RawVolume.ReadInto, one reused buffer, up to 4 MiB per call) moved the same bytes it
    /// always did, just faster.</summary>
    [Fact]
    public void A_cap_trip_still_resolves_paths_and_leaves_no_transient_markers()
    {
        var (volume, _, _) = BuildVolumeWithOddSizedFiles();
        using var vol = new MemoryStream(volume);
        var facts = new List<Fact>();

        MftDeletedCollector.ReadMft("captest", vol, NewContext(), facts, CancellationToken.None, factCap: 1);

        Assert.NotEmpty(facts);
        Assert.All(facts, f =>
        {
            Assert.DoesNotContain(f.Fields.Keys, k => k.StartsWith('_'));
            Assert.True(f.Fields.ContainsKey("content_state"));
        });
    }

    [Fact]
    public void NonResidentHash_MatchesIndependentlyComputedDigest()
    {
        var (volume, content) = BuildSingleNonResidentFileVolume(contentClusters: 50); // ~200 KiB
        using var vol = new MemoryStream(volume);
        var facts = new List<Fact>();

        MftDeletedCollector.ReadMft("hashtest", vol, NewContext(), facts, CancellationToken.None);

        var expectedSha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();
        var expectedMd5 = Convert.ToHexString(MD5.HashData(content)).ToLowerInvariant();

        var fact = Assert.Single(facts, f => f.Fields["file_name"] == "deleted_evidence.bin");
        Assert.Equal(expectedSha, fact.Fields["sha256"]);
        Assert.Equal(expectedMd5, fact.Fields["md5"]);
        Assert.Equal(content.Length.ToString(), fact.Fields["hashed_bytes"]);
        Assert.Equal("read back through the record's cluster runs", fact.Fields["hash_source"]);
    }

    /// <summary>The actual defect this round fixes: 578 kept facts on the real host cost 18.43s of a
    /// 23.26s walk (80%) because content hashing read ONE 4 KiB CLUSTER at a time via
    /// <c>RawVolume.ReadAt</c> — a fresh Seek plus a fresh array allocation per cluster, exactly the
    /// per-record-table pathology already fixed for the FILE-record walk, recurring here. This proves
    /// the fix: a content run spanning several MiB (2 hash-read chunks at the 4 MiB cap) moves through
    /// reads that are overwhelmingly &gt;=64 KiB, not 4 KiB.</summary>
    [Fact]
    public void NonResidentHash_ReadsInLargeAlignedChunks_ForAMultiClusterRun()
    {
        var (volume, content) = BuildSingleNonResidentFileVolume(contentClusters: 1500); // ~6 MiB, 2 hash-read chunks
        var counting = new CountingStream(new MemoryStream(volume));
        var facts = new List<Fact>();

        MftDeletedCollector.ReadMft("hashtest", counting, NewContext(), facts, CancellationToken.None);

        var fact = Assert.Single(facts, f => f.Fields["file_name"] == "deleted_evidence.bin");
        Assert.NotNull(fact.Fields["sha256"]); // the hash actually succeeded, not silently skipped

        var largeReads = counting.ReadSizes.Where(n => n >= 64 * 1024).ToList();
        Assert.NotEmpty(largeReads);
        Assert.True(largeReads.Sum() >= content.Length,
            $"expected the hash pass to move the full {content.Length:N0}-byte content through >=64 KiB " +
            $"reads, got {largeReads.Sum():N0} across [{string.Join(", ", largeReads)}]");
    }

    /// <summary>Bounded-parallel hashing (degree 4, one independent read-only stream per worker) must
    /// produce the SAME digest as the fully sequential path — parallelism changes WHEN a record's
    /// content is read, never the bytes hashed. Each "worker" here is a fresh MemoryStream over the
    /// SAME backing array (read-only, independent Position per instance — the same safety property a
    /// real FileStream opened read-only on the same volume path has).</summary>
    [Fact]
    public void NonResidentHash_ParallelPath_MatchesSequentialDigest()
    {
        var (volume, content) = BuildSingleNonResidentFileVolume(contentClusters: 50);
        var expectedSha = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

        using var vol = new MemoryStream(volume);
        var facts = new List<Fact>();
        MftDeletedCollector.ReadMft("hashtest", vol, NewContext(), facts, CancellationToken.None,
            openHashWorkerStream: () => new MemoryStream(volume));

        var fact = Assert.Single(facts, f => f.Fields["file_name"] == "deleted_evidence.bin");
        Assert.Equal(expectedSha, fact.Fields["sha256"]);
    }

    // ---- regression: 2026-09-28 real-host VM — unaligned reads on odd-sized files -----------------

    /// <summary>Simulates a raw Windows volume handle's alignment requirement: every read's OFFSET and
    /// LENGTH must be a multiple of the sector size, or the real device fails it with
    /// ERROR_INVALID_PARAMETER. `RawVolume.ReadAt`/`ReadInto` both catch `IOException` and degrade to
    /// null/short-read rather than propagate it, so this doesn't crash a test — it makes any unaligned
    /// read silently become a "could not read" failure, which then surfaces as a missing/incorrect hash
    /// the test's own assertions catch. That is deliberate: it exercises the SAME failure path the real
    /// bug took, instead of a synthetic-only exception a real host would never actually throw.</summary>
    private sealed class SectorAlignmentEnforcingStream : Stream
    {
        private readonly Stream _inner;
        private const int SectorSize = 512;
        public SectorAlignmentEnforcingStream(Stream inner) => _inner = inner;
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _inner.Length;
        public override long Position { get => _inner.Position; set => _inner.Position = value; }
        public override long Seek(long offset, SeekOrigin origin) => _inner.Seek(offset, origin);
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_inner.Position % SectorSize != 0)
                throw new IOException($"unaligned read OFFSET {_inner.Position} (not a multiple of {SectorSize}) " +
                    "— a real raw volume handle fails this with ERROR_INVALID_PARAMETER");
            if (count % SectorSize != 0)
                throw new IOException($"unaligned read LENGTH {count} (not a multiple of {SectorSize}) " +
                    "— a real raw volume handle fails this with ERROR_INVALID_PARAMETER");
            return _inner.Read(buffer, offset, count);
        }
        public override void Flush() => _inner.Flush();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>A volume with TWO deleted, non-resident files at the exact odd sizes the real-host
    /// regression named (`appsglobals.txt` 80,787 B, `settingsglobals.txt` 14,750 B — neither a
    /// multiple of the 512-byte sector size), so their content lands in a cluster whose tail is
    /// declared-but-unused padding, exactly like the ones that stopped hashing on the real VM.</summary>
    private static (byte[] Volume, byte[] SmallFileContent, byte[] BigFileContent) BuildVolumeWithOddSizedFiles()
    {
        const int recordCount = 3; // record 0 ($MFT) + 2 deleted files
        var mftBytes = (long)recordCount * RecordSize;
        var mftClusters = (mftBytes + BytesPerCluster - 1) / BytesPerCluster;
        const long smallLcn = 200, bigLcn = 400;
        const int smallSize = 14_750;  // settingsglobals.txt, real-host regression example
        const int bigSize = 80_787;    // appsglobals.txt, real-host regression example
        var smallClusters = (smallSize + BytesPerCluster - 1) / BytesPerCluster;
        var bigClusters = (bigSize + BytesPerCluster - 1) / BytesPerCluster;

        var volume = new byte[(bigLcn + bigClusters + 10) * BytesPerCluster];
        BuildBootSector(MftLcn).CopyTo(volume, 0);
        WriteMftSelfRecord(volume.AsSpan((int)(MftLcn * BytesPerCluster), RecordSize), mftClusters, MftLcn);

        var smallContent = new byte[smallSize];
        new Random(111).NextBytes(smallContent);
        Array.Copy(smallContent, 0, volume, (int)(smallLcn * BytesPerCluster), smallContent.Length);

        var bigContent = new byte[bigSize];
        new Random(222).NextBytes(bigContent);
        Array.Copy(bigContent, 0, volume, (int)(bigLcn * BytesPerCluster), bigContent.Length);

        WriteRecord(volume.AsSpan((int)(MftLcn * BytesPerCluster + RecordSize), RecordSize), 1,
            "settingsglobals.txt", parentRecord: 5, inUse: false, residentBody: null,
            smallClusters, smallLcn, realSizeOverride: smallSize);
        WriteRecord(volume.AsSpan((int)(MftLcn * BytesPerCluster + 2 * RecordSize), RecordSize), 2,
            "appsglobals.txt", parentRecord: 5, inUse: false, residentBody: null,
            bigClusters, bigLcn, realSizeOverride: bigSize);

        return (volume, smallContent, bigContent);
    }

    /// <summary>The regression itself: on the real host, a read shaped by `min(4 MiB, bytes remaining)`
    /// asked for exactly the file's own (odd) byte count on its last chunk — unaligned, and the raw
    /// volume handle rejected it. Wrapping the SAME synthetic volume this suite already trusts in
    /// <see cref="SectorAlignmentEnforcingStream"/> means any future regression of this exact class
    /// (an unaligned offset OR length reaching the volume) turns into a failed/missing hash here,
    /// exactly as it did on the real host — not a theoretical concern, a reproduction.</summary>
    [Fact]
    public void NonResidentHash_OddSizedFiles_HashCorrectly_ThroughASectorAlignmentEnforcingVolume()
    {
        var (volume, smallContent, bigContent) = BuildVolumeWithOddSizedFiles();
        using var vol = new SectorAlignmentEnforcingStream(new MemoryStream(volume));
        var facts = new List<Fact>();

        MftDeletedCollector.ReadMft("hashtest", vol, NewContext(), facts, CancellationToken.None);

        var smallFact = Assert.Single(facts, f => f.Fields["file_name"] == "settingsglobals.txt");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(smallContent)).ToLowerInvariant(), smallFact.Fields["sha256"]);
        Assert.Equal(Convert.ToHexString(MD5.HashData(smallContent)).ToLowerInvariant(), smallFact.Fields["md5"]);
        Assert.Equal(smallContent.Length.ToString(), smallFact.Fields["hashed_bytes"]);

        var bigFact = Assert.Single(facts, f => f.Fields["file_name"] == "appsglobals.txt");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bigContent)).ToLowerInvariant(), bigFact.Fields["sha256"]);
        Assert.Equal(Convert.ToHexString(MD5.HashData(bigContent)).ToLowerInvariant(), bigFact.Fields["md5"]);
        Assert.Equal(bigContent.Length.ToString(), bigFact.Fields["hashed_bytes"]);
    }

    /// <summary>Same regression, through the BOUNDED-PARALLEL hash path — each of the 4 workers gets
    /// its own <see cref="SectorAlignmentEnforcingStream"/>-wrapped view, so an alignment bug reachable
    /// only from a worker's stream (as opposed to the main sequential one) is caught too.</summary>
    [Fact]
    public void NonResidentHash_OddSizedFiles_HashCorrectly_ThroughTheParallelPath_WithSectorAlignmentEnforced()
    {
        var (volume, smallContent, bigContent) = BuildVolumeWithOddSizedFiles();
        using var vol = new SectorAlignmentEnforcingStream(new MemoryStream(volume));
        var facts = new List<Fact>();

        MftDeletedCollector.ReadMft("hashtest", vol, NewContext(), facts, CancellationToken.None,
            openHashWorkerStream: () => new SectorAlignmentEnforcingStream(new MemoryStream(volume)));

        var smallFact = Assert.Single(facts, f => f.Fields["file_name"] == "settingsglobals.txt");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(smallContent)).ToLowerInvariant(), smallFact.Fields["sha256"]);

        var bigFact = Assert.Single(facts, f => f.Fields["file_name"] == "appsglobals.txt");
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bigContent)).ToLowerInvariant(), bigFact.Fields["sha256"]);
    }

    /// <summary>The $MFT FILE-record table walk itself (<c>ScanRunChunked</c>) was ALREADY safe —
    /// record size and <c>ChunkReadBytes</c> are both sector-size multiples by construction — but the
    /// coordinator asked for this to be verified, not assumed. A larger record count here forces
    /// several real chunk reads (not just the single-chunk fast path), all through the same
    /// alignment-enforcing stream the hash-path regression tests use.</summary>
    [Fact]
    public void ScanRunChunked_FileRecordTableReads_AreSectorAligned()
    {
        var (volume, mftBytes) = BuildSyntheticVolume(recordCount: 20_000);
        using var vol = new SectorAlignmentEnforcingStream(new MemoryStream(volume));
        var facts = new List<Fact>();
        var stats = new MftDeletedCollector.MftWalkStats();

        MftDeletedCollector.ReadMft("hashtest", vol, NewContext(), facts, CancellationToken.None, stats);

        Assert.Equal(20_000, stats.RecordsScanned);
        Assert.True(stats.ChunkReadCount > 1, "expected more than one chunk read for 20,000 records");
        Assert.NotEmpty(facts); // the walk actually found and kept the deleted-with-content records
    }
}
