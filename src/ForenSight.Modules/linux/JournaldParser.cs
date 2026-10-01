using System.Buffers.Binary;
using System.Text;
using K4os.Compression.LZ4;
using ZstdSharp;

namespace ForenSight.Modules.Linux;

/// Parser for systemd's binary journal format (https://systemd.io/JOURNAL_FILE_FORMAT/) — walks objects
/// forward, resolves each ENTRY's fields from earlier DATA objects, and decodes LZ4/ZSTD payloads (XZ is
/// counted as unsupported). Pure function, no I/O; every declared size is bounds-checked before use.
internal static class JournaldParser
{
    private static ReadOnlySpan<byte> Magic => "LPKSHHRH"u8;

    private const int HeaderSizeFieldOffset = 88;
    private const int ArenaSizeFieldOffset = 96;
    private const int IncompatibleFlagsOffset = 12;
    private const int MinHeaderBytes = HeaderSizeFieldOffset + 8; // need at least through header_size

    private const int ObjectHeaderSize = 16; // type(1)+flags(1)+reserved(6)+size(8)
    private const int DataFixedRegular = 64; // through n_entries, before payload
    private const int DataFixedCompact = 72; // + tail_entry_array_offset(4) + n_entries(4)
    private const int EntryFixed = 64;        // through xor_hash, before items[]
    private const int EntryItemSizeRegular = 16; // object_offset(8)+hash(8)
    private const int EntryItemSizeCompact = 4;   // object_offset(4) only

    // Hard cap regardless of what the file claims — a real journal runs to low millions at most.
    internal const int MaxEntries = 500_000;

    // Caps the object walk too, so a file packed with 16-byte objects cannot burn CPU.
    private const int MaxObjectsWalked = 3_000_000;

    // Decompression-bomb cap: a declared/decoded size above this is refused before allocating.
    internal const int MaxDecompressedSize = 16 * 1024 * 1024;

    [Flags]
    private enum IncompatibleFlags : uint
    {
        CompressedXz = 0x01,
        CompressedLz4 = 0x02,
        KeyedHash = 0x04,
        CompressedZstd = 0x08,
        Compact = 0x10,
    }

    // Per-object DATA compression flags — a DIFFERENT bit namespace from the header's
    // IncompatibleFlags above: here ZSTD is 0x04, not 0x08 (systemd journal-def.h).
    [Flags]
    private enum DataObjectFlags : byte
    {
        Xz = 0x01,
        Lz4 = 0x02,
        Zstd = 0x04,
    }

    private enum ObjectType : byte
    {
        Unused = 0,
        Data = 1,
        Field = 2,
        Entry = 3,
        DataHashTable = 4,
        FieldHashTable = 5,
        EntryArray = 6,
        Tag = 7,
    }

    internal sealed record JournalEntry(
        ulong Seqnum, ulong RealtimeUsec, ulong MonotonicUsec, string BootIdHex,
        IReadOnlyDictionary<string, string> Fields, int UnresolvedFieldsSkipped);

    // Per-reason compression accounting so a report can tell "nothing was compressed" from "could not read it".
    internal sealed record ParseResult(
        IReadOnlyList<JournalEntry> Entries, bool Truncated, bool CompactMode,
        int Lz4Decoded, int ZstdDecoded,
        int XzUnsupportedSkipped, int OverCapSkipped, int DecodeFailedSkipped, int UnknownFlagBitsSkipped,
        int CorruptObjectsSkipped, bool EntryCapHit);

    /// <summary>Parse a whole journal file's bytes. Returns null if the file does not start with the
    /// journal magic or has an internally-impossible <c>header_size</c> — FAIL CLOSED, same posture
    /// as an unrecognized FsEvents/Shimcache signature: no trustworthy structure to walk at all.</summary>
    /// <summary>journalctl-style field match: an entry is kept when one of its <see cref="Fields"/> values
    /// is accepted by <see cref="Accept"/>.</summary>
    internal sealed record JournalMatch(string[] Fields, Func<string, string, bool> Accept)
    {
        public byte[][] Prefixes { get; } = Fields.Select(f => Encoding.UTF8.GetBytes(f + "=")).ToArray();
    }

    /// <param name="match">When set, only entries carrying an accepted field are materialised, and an
    /// uncompressed DATA object is decoded only when such an entry references it — the bulk of a journal
    /// (every other entry's MESSAGE) is never turned into strings.</param>
    internal static ParseResult? Parse(byte[] buf, JournalMatch? match = null)
    {
        if (buf.Length < MinHeaderBytes)
            return null;
        if (!buf.AsSpan(0, 8).SequenceEqual(Magic))
            return null;

        uint incompatFlags = BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan(IncompatibleFlagsOffset, 4));
        bool compact = ((IncompatibleFlags)incompatFlags & IncompatibleFlags.Compact) != 0;

        ulong headerSize = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(HeaderSizeFieldOffset, 8));
        if (headerSize < (ulong)MinHeaderBytes || headerSize > (ulong)buf.Length)
            return null; // hostile/impossible header_size — no trustworthy start-of-arena offset

        ulong arenaSize = buf.Length >= ArenaSizeFieldOffset + 8
            ? BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan(ArenaSizeFieldOffset, 8))
            : 0;
        long walkEnd = arenaSize > 0 && headerSize + arenaSize <= (ulong)buf.Length
            ? (long)(headerSize + arenaSize)
            : buf.Length; // degrade to the physical file length if arena_size looks wrong/absent

        var dataObjects = new Dictionary<ulong, (string Key, string Value)>();
        var matchedObjects = new HashSet<ulong>();
        var plainObjects = new Dictionary<ulong, (int Start, int Length)>(); // decoded on first use (match mode)
        var entries = new List<JournalEntry>();
        bool truncated = false;
        bool entryCapHit = false;
        int corruptSkipped = 0;
        int lz4Decoded = 0, zstdDecoded = 0;
        int xzUnsupportedSkipped = 0, overCapSkipped = 0, decodeFailedSkipped = 0, unknownFlagBitsSkipped = 0;

        // One decompressor reused for every ZSTD object in this file.
        using var zstd = new Decompressor();

        // Local functions keep the DATA case a single dispatch instead of two copies of the decode shape.
        byte[]? DecodeLz4(ReadOnlySpan<byte> payload)
        {
            // systemd's compress_blob_lz4 writes a le64 uncompressed size, then a raw LZ4 block (not a frame).
            if (payload.Length < 8)
            {
                decodeFailedSkipped++;
                return null;
            }
            ulong declared = BinaryPrimitives.ReadUInt64LittleEndian(payload[..8]);
            if (declared > MaxDecompressedSize)
            {
                overCapSkipped++;
                return null;
            }
            var dest = new byte[declared];
            int written;
            try
            {
                written = LZ4Codec.Decode(payload[8..], dest);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                decodeFailedSkipped++;
                return null;
            }
            if (written != (int)declared)
            {
                // Decoded length disagrees with the prefix — never trust a partial result as field text.
                decodeFailedSkipped++;
                return null;
            }
            return dest;
        }

        byte[]? DecodeZstd(ReadOnlySpan<byte> payload)
        {
            // compress_blob_zstd writes a plain zstd frame; its header carries the content size, and ZSTD's
            // unknown/error sentinels exceed the cap, so an untrustworthy size is refused like an oversized one.
            ulong declared;
            try
            {
                declared = Decompressor.GetDecompressedSize(payload);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                decodeFailedSkipped++;
                return null;
            }
            if (declared > MaxDecompressedSize)
            {
                overCapSkipped++;
                return null;
            }
            var dest = new byte[declared];
            int written;
            try
            {
                written = zstd.Unwrap(payload, dest);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                decodeFailedSkipped++;
                return null;
            }
            if (written != (int)declared)
            {
                decodeFailedSkipped++;
                return null;
            }
            return dest;
        }

        long pos = (long)headerSize;
        int objectsWalked = 0;

        while (pos + ObjectHeaderSize <= walkEnd && objectsWalked < MaxObjectsWalked && !entryCapHit)
        {
            objectsWalked++;
            byte type = buf[pos];
            byte flags = buf[pos + 1];
            ulong size = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)pos + 8, 8));

            // Bounds-check in ULONG arithmetic — `size` is attacker-controlled and can be up to
            // ulong.MaxValue. Casting it to `long` first (as an earlier version of this check did)
            // can produce a NEGATIVE long for a huge size (e.g. 0x8000_0000_7FFF_FFFF), which makes
            // `pos + (long)size` wrap negative and silently defeats the `> buf.Length` guard — the
            // walk would then proceed to truncate `size` to `int` and read past the real buffer via
            // AsSpan, throwing instead of failing closed. The loop guard above (`pos + ObjectHeaderSize
            // <= walkEnd <= buf.Length`) already keeps `pos` within [0, buf.Length), so
            // `buf.Length - pos` is always non-negative and safe to compare against `size` in ulong.
            if (size < ObjectHeaderSize || size > (ulong)(buf.Length - pos))
            {
                // Cannot trust where the NEXT object begins — stop here, keep everything already
                // parsed. Same "stop but keep prior" posture as FsEventsParser's page-size check.
                truncated = true;
                break;
            }

            long objStart = pos;
            long objEnd = pos + (long)size;

            switch ((ObjectType)type)
            {
                case ObjectType.Data:
                {
                    int payloadOffset = compact ? DataFixedCompact : DataFixedRegular;
                    if ((long)size < payloadOffset)
                    {
                        // Declared shorter than this object type's own fixed region — corrupt.
                        // Isolate: don't add to the offset map (any ENTRY referencing it later
                        // degrades to "unresolved", not a misread).
                        corruptSkipped++;
                        break;
                    }
                    int payloadLen = (int)size - payloadOffset;
                    var payload = buf.AsSpan((int)objStart + payloadOffset, payloadLen);

                    byte[]? decoded;
                    switch ((DataObjectFlags)flags)
                    {
                        case 0:
                            // Uncompressed — short fields fall below journald's compression threshold.
                            if (match is not null && !StartsWithAny(payload, match.Prefixes))
                            {
                                plainObjects[(ulong)objStart] = ((int)objStart + payloadOffset, payloadLen);
                                break;
                            }
                            var (keyPlain, valuePlain) = SplitKeyValue(payload);
                            dataObjects[(ulong)objStart] = (keyPlain, valuePlain);
                            if (match?.Accept(keyPlain, valuePlain) == true) matchedObjects.Add((ulong)objStart);
                            break;

                        case DataObjectFlags.Xz:
                            // No XZ codec: journald picks XZ only when built without lz4 and zstd (pre-v246).
                            xzUnsupportedSkipped++;
                            break;

                        case DataObjectFlags.Lz4:
                            decoded = DecodeLz4(payload);
                            if (decoded is not null)
                            {
                                lz4Decoded++;
                                var (keyLz4, valueLz4) = SplitKeyValue(decoded);
                                dataObjects[(ulong)objStart] = (keyLz4, valueLz4);
                            if (match?.Accept(keyLz4, valueLz4) == true) matchedObjects.Add((ulong)objStart);
                            }
                            break;

                        case DataObjectFlags.Zstd:
                            decoded = DecodeZstd(payload);
                            if (decoded is not null)
                            {
                                zstdDecoded++;
                                var (keyZstd, valueZstd) = SplitKeyValue(decoded);
                                dataObjects[(ulong)objStart] = (keyZstd, valueZstd);
                            if (match?.Accept(keyZstd, valueZstd) == true) matchedObjects.Add((ulong)objStart);
                            }
                            break;

                        default:
                            // Unknown or multiple codec bits — ambiguous, so refuse rather than guess.
                            unknownFlagBitsSkipped++;
                            break;
                    }
                    break;
                }

                case ObjectType.Entry:
                {
                    if ((long)size < EntryFixed)
                    {
                        corruptSkipped++;
                        break;
                    }
                    if (entries.Count >= MaxEntries)
                    {
                        entryCapHit = true;
                        break;
                    }

                    int itemSize = compact ? EntryItemSizeCompact : EntryItemSizeRegular;
                    int itemsBytes = (int)size - EntryFixed;
                    int itemsCount = itemSize > 0 ? itemsBytes / itemSize : 0;
                    long itemsStart = objStart + EntryFixed;
                    ulong ItemOffset(int i) => compact
                        ? BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan((int)(itemsStart + (long)i * itemSize), 4))
                        : BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)(itemsStart + (long)i * itemSize), 8));
                    if (match is not null)
                    {
                        bool any = false;
                        for (int i = 0; i < itemsCount && !any; i++)
                            any = matchedObjects.Contains(ItemOffset(i));
                        if (!any)
                            break;
                    }

                    ulong seqnum = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)objStart + 16, 8));
                    ulong realtime = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)objStart + 24, 8));
                    ulong monotonic = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)objStart + 32, 8));
                    string bootIdHex = Convert.ToHexString(buf.AsSpan((int)objStart + 40, 16));

                    var fields = new Dictionary<string, string>();
                    int fieldUnresolvedSkipped = 0;
                    for (int i = 0; i < itemsCount; i++)
                    {
                        ulong dataOffset = ItemOffset(i);

                        if (dataObjects.TryGetValue(dataOffset, out var kv))
                            fields[kv.Key] = kv.Value;
                        else if (plainObjects.Remove(dataOffset, out var loc))
                        {
                            kv = SplitKeyValue(buf.AsSpan(loc.Start, loc.Length));
                            dataObjects[dataOffset] = kv;
                            fields[kv.Key] = kv.Value;
                        }
                        else
                            // Skipped or corrupt DATA object — same "field missing" disclosure either way.
                            fieldUnresolvedSkipped++;
                    }

                    entries.Add(new JournalEntry(seqnum, realtime, monotonic, bootIdHex, fields,
                        fieldUnresolvedSkipped));
                    break;
                }

                default:
                    // OBJECT_UNUSED / FIELD / *_HASH_TABLE / ENTRY_ARRAY / TAG: not needed for a
                    // sequential entry walk (they only accelerate random-access lookups). Also
                    // covers any future/unrecognized type byte — advanced past, not decoded.
                    break;
            }

            long next = objEnd;
            if (next % 8 != 0)
                next += 8 - (next % 8); // objects are padded to 8-byte alignment
            pos = next;
        }

        return new ParseResult(entries, truncated, compact, lz4Decoded, zstdDecoded,
            xzUnsupportedSkipped, overCapSkipped, decodeFailedSkipped, unknownFlagBitsSkipped,
            corruptSkipped, entryCapHit);
    }

    private static bool StartsWithAny(ReadOnlySpan<byte> payload, byte[][] prefixes)
    {
        foreach (var p in prefixes)
            if (payload.StartsWith(p))
                return true;
        return false;
    }

    // Splits a DATA object's KEY=value payload — shared by the plaintext and decoded paths.
    private static (string Key, string Value) SplitKeyValue(ReadOnlySpan<byte> payload)
    {
        string text = Encoding.UTF8.GetString(payload);
        int eq = text.IndexOf('=');
        string key = eq >= 0 ? text[..eq] : "_UNSTRUCTURED";
        string value = eq >= 0 ? text[(eq + 1)..] : text;
        return (key, value);
    }
}
