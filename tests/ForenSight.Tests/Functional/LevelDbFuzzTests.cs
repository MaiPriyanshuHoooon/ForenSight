using System.Diagnostics;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Hostile-input coverage for <see cref="LevelDb"/> (A3 crypto-wallet deep parse, Gateway #3):
/// every reader here runs over UNTRUSTED seized-media bytes, so a truncated/corrupt/adversarial
/// file must fail closed (empty or partial result), never throw out of the caller's stage, never
/// allocate unbounded, never hang. Synthetic byte arrays only — no real wallet data anywhere.
/// </summary>
public sealed class LevelDbFuzzTests
{
    // The inputs are tens of bytes (microseconds of work); the slack only absorbs a loaded suite, a real hang still trips it.
    private static readonly TimeSpan Bound = TimeSpan.FromSeconds(30);

    // Runs an action on a worker thread and fails the test (not hangs the suite) if it doesn't
    // return within Bound — the "hang is a real risk" case for a hostile length/offset field.
    private static T RunBounded<T>(Func<T> action)
    {
        // LongRunning = dedicated thread, so a starved thread pool under full-suite load cannot delay the start.
        var task = Task.Factory.StartNew(action, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        Assert.True(task.Wait(Bound), "operation did not return within the bound — possible hang on hostile input.");
        return task.Result;
    }

    // ---- .log write-ahead file: truncated / garbage frames ------------------------------------

    [Fact]
    public void ReadLogFile_truncated_mid_header_returns_no_records_not_a_throw()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.log");
        File.WriteAllBytes(path, new byte[] { 0x01, 0x02, 0x03 }); // shorter than the 7-byte header

        var ex = Record.Exception(() => RunBounded(() => LevelDb.ReadLogFile(path, maxRecords: 100)));

        Assert.Null(ex);
    }

    [Fact]
    public void ReadLogFile_record_length_pointing_past_end_of_block_stops_that_block_not_the_process()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.log");
        // 7-byte header claiming a 60000-byte payload (> block size, > file size) — hostile length.
        var frame = new byte[7];
        frame[4] = 0x60; frame[5] = 0xEA; // little-endian length = 0xEA60 = 60000
        frame[6] = 1; // FULL
        File.WriteAllBytes(path, frame);

        var result = RunBounded(() => LevelDb.ReadLogFile(path, maxRecords: 100));

        Assert.Empty(result);
    }

    [Fact]
    public void ReadLogFile_value_length_exceeding_the_batch_buffer_fails_closed()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.log");

        // WriteBatch: 8-byte seq + 4-byte count, then tag=put(1), varint key len=1, key byte,
        // then a varint VALUE length claiming 0x0FFFFFFF (huge) with zero actual bytes following.
        using var batch = new MemoryStream();
        batch.Write(new byte[12]);
        batch.WriteByte(1); // tag = put
        batch.WriteByte(1); batch.WriteByte((byte)'k'); // key len=1, "k"
        batch.Write(new byte[] { 0x88, 0x27 }); // varint(5000) — value length far exceeds the file
        var batchBytes = batch.ToArray();

        using var file = new MemoryStream();
        file.Write(new byte[4]); // crc, unverified
        file.Write(BitConverter.GetBytes((ushort)batchBytes.Length));
        file.WriteByte(1); // FULL
        file.Write(batchBytes);
        File.WriteAllBytes(path, file.ToArray());

        var result = RunBounded(() => LevelDb.ReadLogFile(path, maxRecords: 100));

        Assert.Empty(result); // value-length-exceeds-buffer must decline the record, not throw/hang
    }

    [Fact]
    public void ReadLogFile_over_the_file_size_cap_throws_InvalidDataException_which_the_caller_catches()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.log");
        using (var fs = new FileStream(path, FileMode.Create))
            fs.SetLength(LevelDb.MaxFileBytes + 1);

        Assert.Throws<InvalidDataException>(() => LevelDb.ReadLogFile(path, maxRecords: 100));
    }

    // ---- .ldb / .sst sorted-table file: footer / block-handle hostility -----------------------

    [Fact]
    public void ReadTableFile_shorter_than_the_48_byte_footer_returns_empty()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");
        File.WriteAllBytes(path, new byte[20]);

        var result = RunBounded(() => LevelDb.ReadTableFile(path, maxRecords: 100));

        Assert.Empty(result.Records);
    }

    [Fact]
    public void ReadTableFile_footer_with_garbage_magic_is_rejected()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");
        var data = new byte[64];
        // last 8 bytes are the magic slot — fill with garbage, not the real leveldb magic.
        for (var i = data.Length - 8; i < data.Length; i++)
            data[i] = 0xAB;
        File.WriteAllBytes(path, data);

        var result = RunBounded(() => LevelDb.ReadTableFile(path, maxRecords: 100));

        Assert.Empty(result.Records);
    }

    [Fact]
    public void ReadTableFile_block_handle_pointing_past_eof_is_rejected()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");

        // 64-byte file: footer's index handle points at offset=1000,size=100 — far past EOF.
        var data = new byte[64];
        var footer = new byte[48];
        var fp = 0;
        fp += WriteVarint64(footer, fp, 0); // metaOffset
        fp += WriteVarint64(footer, fp, 0); // metaSize
        fp += WriteVarint64(footer, fp, 1000); // indexOffset — past EOF
        fp += WriteVarint64(footer, fp, 100); // indexSize
        TableMagicBytes().CopyTo(footer, 40);
        footer.CopyTo(data, data.Length - 48);
        File.WriteAllBytes(path, data);

        var result = RunBounded(() => LevelDb.ReadTableFile(path, maxRecords: 100));

        Assert.Empty(result.Records); // ReadBlock's offset+size+5>data.Length bound must catch this
    }

    [Fact]
    public void ReadTableFile_restart_array_offset_out_of_range_is_rejected_not_indexed_OOB()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");

        // A 20-byte "block" whose trailing 4-byte restart COUNT claims 100,000,000 restarts —
        // 100,000,000*4 bytes of "restart array" wildly exceeds the 20-byte block, must degrade
        // to zero entries rather than compute a negative/OOB entriesEnd and index into it.
        var indexBlockRaw = new byte[20];
        BitConverter.GetBytes(100_000_000u).CopyTo(indexBlockRaw, indexBlockRaw.Length - 4);

        var data = BuildTableWithRawIndexBlock(indexBlockRaw);
        File.WriteAllBytes(path, data);

        var result = RunBounded(() => LevelDb.ReadTableFile(path, maxRecords: 100));

        Assert.Empty(result.Records);
    }

    [Fact]
    public void ReadTableFile_over_the_file_size_cap_throws_InvalidDataException_which_the_caller_catches()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");
        using (var fs = new FileStream(path, FileMode.Create))
            fs.SetLength(LevelDb.MaxFileBytes + 1);

        Assert.Throws<InvalidDataException>(() => LevelDb.ReadTableFile(path, maxRecords: 100));
    }

    // ---- Snappy raw-block decoder: adversarial preambles/copies --------------------------------

    [Fact]
    public void SnappyDecompress_preamble_claiming_a_huge_length_over_maxOutput_is_rejected()
    {
        // varint(10,000,000) as the declared length — comfortably positive, far above maxOutput.
        var input = new byte[5];
        var len = WriteVarint64(input, 0, 10_000_000);

        var result = RunBounded(() => LevelDb.SnappyDecompress(input[..len], maxOutput: 1024));

        Assert.Null(result);
    }

    [Fact]
    public void SnappyDecompress_self_referential_absurd_varint_preamble_fails_closed_not_hangs()
    {
        // 10 continuation bytes (max varint64 group count) all with the continuation bit set —
        // never a legitimate varint; TryReadVarint64's own 10-group bound must return false.
        var input = Enumerable.Repeat((byte)0xFF, 10).ToArray();

        var result = RunBounded(() => LevelDb.SnappyDecompress(input, maxOutput: 1024));

        Assert.Null(result);
    }

    [Fact]
    public void SnappyDecompress_copy_offset_pointing_before_output_start_after_some_literal_is_rejected()
    {
        // preamble varint(6): literal 'a' (1 byte, tag=0x00), THEN a copy whose offset (2) is
        // larger than outPos (1) at the moment it executes — reads before the output buffer start.
        byte[] input = { 0x06, 0x00, (byte)'a', 0x15, 0x02 };

        var result = RunBounded(() => LevelDb.SnappyDecompress(input, maxOutput: 1024));

        Assert.Null(result);
    }

    [Fact]
    public void SnappyDecompress_literal_length_byte_truncated_mid_stream_fails_closed()
    {
        // tag byte signals a literal needing 4 extra length bytes (len>=60 -> extraBytes=4,
        // i.e. tag>>2==63) but the input ends immediately after the tag.
        byte[] input = { 0x05, (byte)(63 << 2) };

        var result = RunBounded(() => LevelDb.SnappyDecompress(input, maxOutput: 1024));

        Assert.Null(result);
    }

    [Fact]
    public void SnappyDecompress_4byte_offset_copy_truncated_before_all_offset_bytes_fails_closed()
    {
        // tag selects the 4-byte-offset copy form (elementType==3) but only 2 bytes follow.
        byte[] input = { 0x08, 0x03, 0x01, 0x02 };

        var result = RunBounded(() => LevelDb.SnappyDecompress(input, maxOutput: 1024));

        Assert.Null(result);
    }

    // ---- ReadStore end-to-end over a directory of pure garbage ---------------------------------

    [Fact]
    public void ReadStore_over_a_directory_of_adversarial_files_never_throws_and_returns_within_the_bound()
    {
        using var dir = new TempDirectory();

        // A grab-bag: truncated log, garbage-magic table, wildly-oversized declared record
        // count, and a file that is pure random noise with a .ldb extension.
        File.WriteAllBytes(Path.Combine(dir.Path, "000001.log"), new byte[] { 1, 2, 3 });

        var badTable = new byte[64];
        new Random(42).NextBytes(badTable);
        File.WriteAllBytes(Path.Combine(dir.Path, "000002.ldb"), badTable);

        var hugeCount = new byte[16];
        BitConverter.GetBytes((ushort)0xFFFF).CopyTo(hugeCount, 4);
        hugeCount[6] = 1;
        File.WriteAllBytes(Path.Combine(dir.Path, "000003.log"), hugeCount);

        var (records, recordsRead, truncated, _, _, _) = RunBounded(() => LevelDb.ReadStore(dir.Path, maxRecords: 1000));

        Assert.NotNull(records); // fails closed: empty/partial, never an exception out of ReadStore
        Assert.True(recordsRead >= 0);
        Assert.False(truncated); // nothing here should ever reach the record cap
    }

    // ---- Security-audit regressions (PoC2-4: BLOCKING 3, BLOCKING 4, HIGH 5) -------------------

    /// <summary>PoC2 — offset+size on hostile varint64 longs overflowed and wrapped negative,
    /// so data[offset+size] indexed with a negative value and threw out of ReadStore entirely
    /// (which then wiped every OTHER File Category fact via ScanRunner's module-wide catch).</summary>
    [Fact]
    public void PoC2_table_block_handle_integer_overflow_fails_closed_not_throws()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");

        var data = new byte[128];
        var footer = new byte[48];
        var fp = 0;
        fp += WriteVarint64(footer, fp, 0);
        fp += WriteVarint64(footer, fp, 0);
        fp += WriteVarint64(footer, fp, 0x4000000000000000L); // indexOffset
        fp += WriteVarint64(footer, fp, 0x4000000000000000L); // indexSize — offset+size+5 overflows long
        TableMagicBytes().CopyTo(footer, 40);
        footer.CopyTo(data, data.Length - 48);
        File.WriteAllBytes(path, data);

        var ex1 = Record.Exception(() => LevelDb.ReadTableFile(path, 100));
        Assert.Null(ex1);

        var ex2 = Record.Exception(() => LevelDb.ReadStore(dir.Path, 100));
        Assert.Null(ex2);
    }

    /// <summary>PoC3 — a 4-byte Snappy literal length can decode to ~int.MaxValue, so pos+len /
    /// outPos+len (both int) overflow and wrap negative, passing the bounds guard before
    /// Span.Slice throws ArgumentOutOfRangeException.</summary>
    [Fact]
    public void PoC3_snappy_literal_length_overflow_fails_closed_not_throws()
    {
        var input = new List<byte> { 10, 0x04, (byte)'a', (byte)'b', 0xFC, 0xFE, 0xFF, 0xFF, 0x7F };

        var ex = Record.Exception(() => LevelDb.SnappyDecompress(input.ToArray(), 2 * 1024 * 1024));

        Assert.Null(ex);
    }

    /// <summary>PoC3b — the same overflow, reached through the real ReadStore path production
    /// actually calls, inside a genuine (if minimal) .ldb table.</summary>
    [Fact]
    public void PoC3b_snappy_overflow_reached_through_ReadStore_fails_closed()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");

        var snappy = new byte[] { 10, 0x04, (byte)'a', (byte)'b', 0xFC, 0xFE, 0xFF, 0xFF, 0x7F };
        using var ms = new MemoryStream();
        ms.Write(snappy);
        ms.WriteByte(1); // compression type = snappy
        ms.Write(new byte[4]); // crc

        var footer = new byte[48];
        var fp = 0;
        fp += WriteVarint64(footer, fp, 0);
        fp += WriteVarint64(footer, fp, 0);
        fp += WriteVarint64(footer, fp, 0); // indexOffset = 0
        fp += WriteVarint64(footer, fp, snappy.Length); // indexSize
        TableMagicBytes().CopyTo(footer, 40);
        ms.Write(footer);
        File.WriteAllBytes(path, ms.ToArray());

        var ex = Record.Exception(() => LevelDb.ReadStore(dir.Path, 100));

        Assert.Null(ex);
    }

    /// <summary>PoC4 — an index fanning thousands of handles at ONE huge-expanding, zero-entry
    /// Snappy block used to fully decompress it every single time (results.Count never advanced),
    /// measured at 88.3s for a 258KB file with the disclosure showing a clean empty store. The
    /// total-decompressed-bytes budget must now bound this to a small fraction of a second.</summary>
    [Fact]
    public void PoC4_index_fanout_amplification_completes_in_bounded_time()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "000001.ldb");

        const int expanded = 2 * 1024 * 1024;
        var payload = new List<byte> { 0x80, 0x80, 0x80, 0x01, 0x00, (byte)'A' }; // varint(2097152) + literal 'A'
        var produced = 1;
        while (produced < expanded)
        {
            var chunk = Math.Min(64, expanded - produced);
            payload.Add((byte)(((chunk - 1) << 2) | 2)); // 2-byte-offset copy
            payload.Add(1); payload.Add(0);
            produced += chunk;
        }
        var blockBytes = payload.ToArray(); // last 4 bytes ('A'*4) = a huge bogus restart count -> zero entries decoded

        using var ms = new MemoryStream();
        ms.Write(blockBytes);
        ms.WriteByte(1); // snappy
        ms.Write(new byte[4]); // crc
        var dataBlockSize = blockBytes.Length;

        var handle = new byte[20];
        var hp = 0;
        hp += WriteVarint64(handle, hp, 0);
        hp += WriteVarint64(handle, hp, dataBlockSize);
        var handleBytes = handle[..hp];

        var idxOffset = (int)ms.Length;
        using var idx = new MemoryStream();
        for (var i = 0; i < 20_000; i++)
        {
            idx.WriteByte(0); idx.WriteByte(1); idx.WriteByte((byte)handleBytes.Length);
            idx.WriteByte((byte)'k');
            idx.Write(handleBytes);
        }
        idx.Write(new byte[4]); // restart count = 0
        var idxBytes = idx.ToArray();
        ms.Write(idxBytes);
        ms.WriteByte(0); // uncompressed
        ms.Write(new byte[4]); // crc

        var footer = new byte[48];
        var fp = 0;
        fp += WriteVarint64(footer, fp, 0);
        fp += WriteVarint64(footer, fp, 0);
        fp += WriteVarint64(footer, fp, idxOffset);
        fp += WriteVarint64(footer, fp, idxBytes.Length);
        TableMagicBytes().CopyTo(footer, 40);
        ms.Write(footer);
        File.WriteAllBytes(path, ms.ToArray());

        var sw = Stopwatch.StartNew();
        var (records, _, _, _, blocksSkipped, _) = LevelDb.ReadStore(dir.Path, 5000);
        sw.Stop();

        Assert.True(sw.Elapsed.TotalSeconds < 5, $"amplification not bounded: {sw.Elapsed.TotalSeconds:F1}s");
        Assert.Empty(records);
        // The decompression-budget stop must be VISIBLE, not a silent "clean empty store".
        Assert.True(blocksSkipped > 0, "budget-exhausted blocks must be disclosed via blocksSkipped");
    }

    // ---- helpers --------------------------------------------------------------------------------
    private static byte[] TableMagicBytes() => new byte[] { 0x57, 0xFB, 0x80, 0x8B, 0x24, 0x75, 0x47, 0xDB };

    private static int WriteVarint64(byte[] buffer, int offset, long value)
    {
        var start = offset;
        var v = (ulong)value;
        while (v >= 0x80) { buffer[offset++] = (byte)((v & 0x7F) | 0x80); v >>= 7; }
        buffer[offset++] = (byte)v;
        return offset - start;
    }

    // Builds a minimal, otherwise-valid table file whose INDEX block is the caller-supplied raw
    // bytes (uncompressed, compression type 0) — isolates the restart-array bound in
    // DecodeBlockEntries from every other footer/handle check.
    private static byte[] BuildTableWithRawIndexBlock(byte[] indexBlockRaw)
    {
        // Layout: [indexBlockRaw][1-byte compressionType=0][4-byte crc, unverified][48-byte footer]
        using var ms = new MemoryStream();
        ms.Write(indexBlockRaw);
        ms.WriteByte(0); // compression type: none
        ms.Write(new byte[4]); // crc32, unverified by ReadBlock

        var footer = new byte[48];
        var fp = 0;
        fp += WriteVarint64(footer, fp, 0); // metaOffset
        fp += WriteVarint64(footer, fp, 0); // metaSize
        fp += WriteVarint64(footer, fp, 0); // indexOffset — the block starts at file offset 0
        fp += WriteVarint64(footer, fp, indexBlockRaw.Length); // indexSize
        TableMagicBytes().CopyTo(footer, 40);
        ms.Write(footer);

        return ms.ToArray();
    }
}
