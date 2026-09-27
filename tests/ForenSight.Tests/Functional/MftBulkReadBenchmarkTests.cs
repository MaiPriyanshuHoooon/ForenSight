using System.Buffers.Binary;
using System.Diagnostics;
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
        bool inUse, byte[]? residentBody, long nonResidentClusters, long nonResidentLcn)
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
            var actualSize = nonResidentClusters * BytesPerCluster;
            BinaryPrimitives.WriteUInt16LittleEndian(rec.Slice(dataOff + 0x20), headerLen); // run offset
            BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(dataOff + 0x28), actualSize);
            BinaryPrimitives.WriteInt64LittleEndian(rec.Slice(dataOff + 0x30), actualSize);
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
}
