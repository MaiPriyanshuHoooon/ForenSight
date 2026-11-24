namespace ForenSight.Modules.Common;

/// <summary>
/// A3 — Crypto-wallet deep parse, Browser Wallet Extensions half (docs/decisions/file-category.md
/// §5, Lab-Mode only). Minimal READ-ONLY LevelDB reader (.log WAL + .ldb/.sst tables) — never
/// opens the target read-write, never creates the LOCK file. Bounded everywhere; fails closed
/// per file/block, never throws out of a caller's stage.
/// </summary>
internal static class LevelDb
{
    public const int MaxFileBytes = 32 * 1024 * 1024;
    public const int MaxRecordsPerFile = 20_000;
    public const int MaxValueBytes = 512 * 1024;

    public sealed record KvRecord(byte[] Key, byte[] Value, bool Deleted, ulong Sequence);

    /// <summary>One LevelDB store directory read to a bounded snapshot of its live (non-deleted,
    /// highest-sequence-wins) key/value pairs. Sequence numbers are globally monotonic across
    /// every file in a store, so "highest sequence wins per key" is correct regardless of file
    /// decode order — unlike file name/mtime order, which a compaction can invert.</summary>
    public static (List<KvRecord> Records, int RecordsRead, bool Truncated, DateTime NewestFileUtc, int BlocksSkipped, int FilesSkipped) ReadStore(
        string directory, int maxRecords = MaxRecordsPerFile)
    {
        var live = new Dictionary<string, KvRecord>(StringComparer.Ordinal);
        var recordsRead = 0;
        var truncated = false;
        var blocksSkipped = 0;
        var filesSkipped = 0;
        var newest = DateTime.MinValue;

        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(directory, "*.log")
                .Concat(Directory.EnumerateFiles(directory, "*.ldb"))
                .Concat(Directory.EnumerateFiles(directory, "*.sst"))
                .OrderBy(FileSequenceNumber);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Whole directory unreadable (e.g. TCC/EPERM), not "one bad file" — caller words it for both.
            return (new List<KvRecord>(), 0, false, newest, 0, 1);
        }

        var retainedBytes = 0L;
        const long MaxTotalRetainedBytes = 64 * 1024 * 1024; // total-bytes budget — per-value cap alone still allows ~2.5GB resident

        foreach (var file in files)
        {
            // Gate on DISTINCT keys retained, not raw records decoded — a compacted table can hold
            // thousands of stale versions of a handful of keys, and gating on raw count would stop
            // before ever reaching a later file that holds the live value.
            if (live.Count >= maxRecords || retainedBytes >= MaxTotalRetainedBytes)
            {
                truncated = true;
                break;
            }

            try
            {
                var mtime = File.GetLastWriteTimeUtc(file);
                if (mtime > newest)
                    newest = mtime;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

            var ext = Path.GetExtension(file);
            List<KvRecord> recs;
            var fileBlocksSkipped = 0;
            try
            {
                if (string.Equals(ext, ".log", StringComparison.OrdinalIgnoreCase))
                    recs = ReadLogFile(file, MaxRecordsPerFile);
                else
                    (recs, fileBlocksSkipped) = ReadTableFile(file, MaxRecordsPerFile);
            }
            catch (Exception) // catch-all: a parser bug over adversarial bytes must never escape ReadStore
            {
                filesSkipped++; // fail closed on this one file, but COUNT it — never silent
                continue;
            }

            blocksSkipped += fileBlocksSkipped;
            recordsRead += recs.Count;
            if (recs.Count >= MaxRecordsPerFile)
                truncated = true; // this file's own raw decode hit its cap mid-file

            foreach (var rec in recs)
            {
                var key = Convert.ToBase64String(rec.Key);
                if (live.TryGetValue(key, out var prev))
                {
                    if (rec.Sequence < prev.Sequence)
                        continue;
                    // ponytail: T3 — replacement delta isn't re-checked against MaxTotalRetainedBytes (only new-key insertion is gated above); bounded to ~2x budget (~96MB) worst case, not a defect.
                    retainedBytes += rec.Value.Length - prev.Value.Length;
                    live[key] = rec;
                }
                else if (retainedBytes + rec.Value.Length > MaxTotalRetainedBytes)
                {
                    truncated = true; // budget exhausted — drop this new key, keep updating existing ones
                }
                else
                {
                    retainedBytes += rec.Value.Length;
                    live[key] = rec;
                }
            }
        }

        var result = live.Values.Where(r => !r.Deleted).ToList();
        return (result, recordsRead, truncated, newest, blocksSkipped, filesSkipped);
    }

    // "000003.log" / "000018.ldb" — the numeric prefix is creation order, NOT recency; only
    // used to pick a replay order, never to decide which version of a key wins (sequence does).
    private static long FileSequenceNumber(string path) =>
        long.TryParse(Path.GetFileNameWithoutExtension(path), out var n) ? n : 0;

    // ---- .log write-ahead file ----------------------------------------------------------------
    // 32 KiB blocks, each holding physical records (7-byte header: 4-byte CRC unverified, 2-byte
    // length, 1-byte type FULL/FIRST/MIDDLE/LAST), fragments reassembled across MIDDLE/LAST into
    // one WriteBatch: 8-byte base sequence, 4-byte count, then per-entry a 1-byte put/delete tag
    // + varint-prefixed key (+ value if put). Entry i in a batch gets sequence base+i.
    private const int BlockSize = 32 * 1024;

    public static List<KvRecord> ReadLogFile(string path, int maxRecords)
    {
        var results = new List<KvRecord>();
        using var stream = OpenReadOnly(path);
        var data = BoundedFileReader.ReadAllBytesCapped(stream, MaxFileBytes);

        var fragment = new List<byte>();
        var pos = 0;
        while (pos < data.Length && results.Count < maxRecords)
        {
            var blockEnd = Math.Min(pos + BlockSize, data.Length);
            var blockPos = pos;
            while (blockPos + 7 <= blockEnd)
            {
                // crc32 (4 bytes, unverified) skipped; length + type follow.
                var length = data[blockPos + 4] | (data[blockPos + 5] << 8);
                var type = data[blockPos + 6];
                var payloadStart = blockPos + 7;
                if (type == 0 || length < 0 || payloadStart + length > data.Length || payloadStart + length > blockEnd)
                    break; // trailing zero padding / truncated record — stop this block, not the file

                var payload = data.AsSpan(payloadStart, length);
                if (type == 1) // FULL
                {
                    DecodeWriteBatch(payload, results, maxRecords);
                }
                else if (type == 2) // FIRST
                {
                    fragment.Clear();
                    fragment.AddRange(payload.ToArray());
                }
                else if (type == 3 && fragment.Count > 0) // MIDDLE
                {
                    fragment.AddRange(payload.ToArray());
                }
                else if (type == 4 && fragment.Count > 0) // LAST
                {
                    fragment.AddRange(payload.ToArray());
                    DecodeWriteBatch(fragment.ToArray(), results, maxRecords);
                    fragment.Clear();
                }

                blockPos = payloadStart + length;
                if (results.Count >= maxRecords)
                    break;
            }
            pos = blockEnd;
        }

        return results;
    }

    private static void DecodeWriteBatch(ReadOnlySpan<byte> batch, List<KvRecord> results, int maxRecords)
    {
        if (batch.Length < 12)
            return; // shorter than the fixed 8-byte seq + 4-byte count header — corrupt fragment
        var baseSequence = BitConverter.ToUInt64(batch[..8]); // WriteBatch base sequence number
        var offset = 12; // skip 8-byte sequence number + 4-byte count
        var entryIndex = 0UL;
        while (offset < batch.Length && results.Count < maxRecords)
        {
            var tag = batch[offset];
            offset += 1;
            if (tag != 0 && tag != 1)
                break; // unrecognized tag — stop decoding this batch rather than guess

            if (!TryReadVarintPrefixed(batch, ref offset, out var key))
                break;

            byte[] value = Array.Empty<byte>();
            if (tag == 1 && !TryReadVarintPrefixed(batch, ref offset, out value!))
                break;

            // Entry i within one WriteBatch carries sequence (base + i) — this IS the sequence
            // number the ReadStore dedupe compares across files (blocking #1/#2 fix).
            results.Add(new KvRecord(key!, Cap(value!), Deleted: tag == 0, baseSequence + entryIndex));
            entryIndex++;
        }
    }

    private static bool TryReadVarintPrefixed(ReadOnlySpan<byte> data, ref int offset, out byte[]? value)
    {
        value = null;
        if (!TryReadVarint32(data, ref offset, out var len))
            return false;
        if (len < 0 || offset + len > data.Length)
            return false;
        value = data.Slice(offset, len).ToArray();
        offset += len;
        return true;
    }

    // ---- .ldb / .sst sorted-table file ---------------------------------------------------------
    // 48-byte footer: metaindex BlockHandle + index BlockHandle (varint64 pairs, zero-padded to 40
    // bytes), then the 8-byte magic 0xdb4775248b80fb57. Index entries map to data-block handles;
    // each data block holds InternalKey (user key + 8-byte sequence<<8|type tag) -> value, with
    // shared/unshared key-prefix compression, Snappy-compressed by default in Chrome builds.
    private static readonly byte[] TableMagic = { 0x57, 0xFB, 0x80, 0x8B, 0x24, 0x75, 0x47, 0xDB };

    public static (List<KvRecord> Records, int BlocksSkipped) ReadTableFile(string path, int maxRecords)
    {
        var results = new List<KvRecord>();
        var blocksSkipped = 0;
        using var stream = OpenReadOnly(path);
        var data = BoundedFileReader.ReadAllBytesCapped(stream, MaxFileBytes);
        if (data.Length < 48)
            return (results, blocksSkipped);

        var footer = data.AsSpan(data.Length - 48, 48);
        if (!footer.Slice(40, 8).SequenceEqual(TableMagic))
            return (results, blocksSkipped); // not a real leveldb table — degrade to empty, never guess

        var fp = 0;
        if (!TryReadVarint64(footer, ref fp, out var metaOffset) || !TryReadVarint64(footer, ref fp, out var metaSize))
            return (results, blocksSkipped);
        if (!TryReadVarint64(footer, ref fp, out var indexOffset) || !TryReadVarint64(footer, ref fp, out var indexSize))
            return (results, blocksSkipped);
        _ = (metaOffset, metaSize); // filter/meta block intentionally never read — not needed for kv extraction

        var indexBlock = ReadBlock(data, indexOffset, indexSize);
        if (indexBlock is null)
            return (results, blocksSkipped + 1);

        var dataHandles = new List<(long Offset, long Size)>();
        foreach (var (_, handleValue) in DecodeBlockEntries(indexBlock))
        {
            var hp = 0;
            if (TryReadVarint64(handleValue, ref hp, out var dOff) && TryReadVarint64(handleValue, ref hp, out var dSize))
                dataHandles.Add((dOff, dSize));
        }

        // Total-decompressed-bytes budget — a zero-entry block never advances results.Count, so index fan-out alone can't bound the work.
        var totalDecompressed = 0L;
        const long MaxDecompressedBytesPerFile = 32 * 1024 * 1024;

        foreach (var (dOff, dSize) in dataHandles)
        {
            if (results.Count >= maxRecords)
                break;
            if (totalDecompressed >= MaxDecompressedBytesPerFile)
            {
                blocksSkipped++; // decompression budget exhausted — remaining handles never opened
                continue;
            }

            var block = ReadBlock(data, dOff, dSize);
            if (block is null)
            {
                blocksSkipped++;
                continue;
            }
            totalDecompressed += block.Length;

            foreach (var (internalKey, value) in DecodeBlockEntries(block))
            {
                if (results.Count >= maxRecords)
                    break;
                if (internalKey.Length < 8)
                    continue; // shorter than the mandatory 8-byte sequence/type tag — corrupt entry

                var tag = BitConverter.ToUInt64(internalKey, internalKey.Length - 8);
                var valueType = (byte)(tag & 0xff);
                var sequence = tag >> 8;
                var userKey = internalKey[..^8];
                results.Add(new KvRecord(userKey, Cap(value), Deleted: valueType == 0, sequence));
            }
        }

        return (results, blocksSkipped);
    }

    // Reads one block via its BlockHandle, strips the 1-byte compression type + 4-byte CRC
    // trailer (unverified), Snappy-decompresses if flagged; null (caller counts as skipped) for
    // zstd/unknown compression or an offset/size that doesn't fit the file buffer.
    private static byte[]? ReadBlock(byte[] data, long offset, long size)
    {
        // Bound size first, then subtract — offset+size+5 on two hostile longs can overflow and wrap negative.
        if (offset < 0 || size < 0 || size > data.Length || offset > data.Length - size - 5)
            return null;

        var blockData = data.AsSpan((int)offset, (int)size);
        var compressionType = data[offset + size];

        return compressionType switch
        {
            0 => blockData.ToArray(),
            1 => SnappyDecompress(blockData, MaxValueBytes * 4),
            _ => null, // zstd(2) or unknown — not supported
        };
    }

    // Decodes a Block's shared/unshared key-prefix entry stream into raw (key, value) pairs; the
    // trailing restart array is only needed for binary-search seek, never for a full linear scan.
    private static List<(byte[] Key, byte[] Value)> DecodeBlockEntries(byte[] block)
    {
        var results = new List<(byte[] Key, byte[] Value)>();
        if (block.Length < 4)
            return results;

        var numRestarts = BitConverter.ToUInt32(block, block.Length - 4);
        var restartArrayBytes = checked((long)numRestarts * 4);
        var entriesEnd = block.Length - 4 - restartArrayBytes;
        if (entriesEnd < 0 || entriesEnd > block.Length)
            return results; // hostile/corrupt restart count — degrade to no entries, never index OOB

        var pos = 0;
        byte[] prevKey = Array.Empty<byte>();
        var span = block.AsSpan(0, (int)entriesEnd);
        var guard = 0;
        while (pos < span.Length && guard++ < MaxRecordsPerFile)
        {
            if (!TryReadVarint32(span, ref pos, out var shared) ||
                !TryReadVarint32(span, ref pos, out var nonShared) ||
                !TryReadVarint32(span, ref pos, out var valLen))
                break;

            if (shared < 0 || shared > prevKey.Length || nonShared < 0 || valLen < 0 ||
                pos + nonShared + valLen > span.Length)
                break; // bounds violation on untrusted bytes — stop, never read past the buffer

            var key = new byte[shared + nonShared];
            Array.Copy(prevKey, 0, key, 0, shared);
            span.Slice(pos, nonShared).CopyTo(key.AsSpan(shared));
            pos += nonShared;

            var value = span.Slice(pos, valLen).ToArray();
            pos += valLen;

            prevKey = key;
            results.Add((key, value)); // capped once by the caller (ReadTableFile), not here too
        }
        return results;
    }

    // ---- varints (LevelDB/protobuf-style base-128, little-endian group order) -----------------
    private static bool TryReadVarint32(ReadOnlySpan<byte> data, ref int offset, out int value)
    {
        if (!TryReadVarint64(data, ref offset, out var v64) || v64 > uint.MaxValue)
        {
            value = 0;
            return false;
        }
        value = (int)v64;
        return true;
    }

    private static bool TryReadVarint64(ReadOnlySpan<byte> data, ref int offset, out long value)
    {
        value = 0;
        var shift = 0;
        for (var i = 0; i < 10; i++) // 10 groups is the max for a 64-bit varint
        {
            if (offset >= data.Length)
                return false;
            var b = data[offset++];
            value |= (long)(b & 0x7F) << shift;
            if ((b & 0x80) == 0)
                return true;
            shift += 7;
        }
        return false; // never a legitimate varint this long — untrusted-input guard
    }

    private static byte[] Cap(byte[] value) => value.Length > MaxValueBytes ? value[..MaxValueBytes] : value;

    private static FileStream OpenReadOnly(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

    // ---- Snappy (raw "block format", not the framed stream format) — hand-rolled per the
    // gateway's offline-mirror-provisioning constraint; every copy offset/length is bounds-
    // checked against the output buffer since this decodes untrusted seized-media bytes.
    internal static byte[]? SnappyDecompress(ReadOnlySpan<byte> input, int maxOutput)
    {
        var pos = 0;
        if (!TryReadVarint32(input, ref pos, out var declaredLength) || declaredLength < 0 || declaredLength > maxOutput)
            return null;

        var output = new byte[declaredLength];
        var outPos = 0;

        while (pos < input.Length && outPos < declaredLength)
        {
            var tag = input[pos++];
            var elementType = tag & 0x3;

            if (elementType == 0) // literal
            {
                var len = tag >> 2;
                if (len >= 60)
                {
                    var extraBytes = len - 59; // 60/61/62/63 => 1/2/3/4 length bytes follow
                    if (extraBytes > 4 || pos + extraBytes > input.Length)
                        return null;
                    len = 0;
                    for (var i = 0; i < extraBytes; i++)
                        len |= input[pos + i] << (8 * i);
                    pos += extraBytes;
                }
                len += 1;
                // Subtract from the bounded buffer lengths, never add — pos+len/outPos+len can overflow int for a hostile 4-byte length.
                if (len < 0 || len > input.Length - pos || len > output.Length - outPos)
                    return null;
                input.Slice(pos, len).CopyTo(output.AsSpan(outPos));
                pos += len;
                outPos += len;
            }
            else // copy
            {
                int length, offset;
                if (elementType == 1) // 1-byte offset, length 4..11
                {
                    length = ((tag >> 2) & 0x7) + 4;
                    if (pos + 1 > input.Length)
                        return null;
                    offset = ((tag & 0xE0) << 3) | input[pos];
                    pos += 1;
                }
                else if (elementType == 2) // 2-byte offset
                {
                    length = (tag >> 2) + 1;
                    if (pos + 2 > input.Length)
                        return null;
                    offset = input[pos] | (input[pos + 1] << 8);
                    pos += 2;
                }
                else // 4-byte offset
                {
                    length = (tag >> 2) + 1;
                    if (pos + 4 > input.Length)
                        return null;
                    offset = input[pos] | (input[pos + 1] << 8) | (input[pos + 2] << 16) | (input[pos + 3] << 24);
                    pos += 4;
                }

                if (offset <= 0 || offset > outPos || length < 0 || outPos + length > output.Length)
                    return null; // hostile/corrupt offset or length — bail rather than read/write OOB

                // Overlapping copies are legal (Snappy's RLE-style back-reference) — byte-by-byte.
                var src = outPos - offset;
                for (var i = 0; i < length; i++)
                    output[outPos + i] = output[src + i];
                outPos += length;
            }
        }

        return outPos == declaredLength ? output : output.AsSpan(0, outPos).ToArray();
    }
}
