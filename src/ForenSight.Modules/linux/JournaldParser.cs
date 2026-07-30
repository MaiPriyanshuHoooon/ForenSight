using System.Buffers.Binary;
using System.Text;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Hand-rolled parser for systemd's binary journal file format
/// (<c>/var/log/journal/&lt;machine-id&gt;/*.journal</c>) — Gateway #15 phase-3b
/// (docs/gateways/filesystem-system-artifacts.md §1.3 row "journald / syslog"). Unlike Apple's
/// Spotlight/Unified-Logs (deferred in phase-2b), this format has a REAL public spec —
/// https://systemd.io/JOURNAL_FILE_FORMAT/ — verified against directly (not a reverse-engineering
/// blog). Per §6.3's "hand-roll where the format is bounded/documented and no vetted library
/// exists" carve-out (no journald-parsing library is in the offline NuGet mirror — the reference
/// implementations are systemd itself, plaso, and a couple of Python/Rust tools, not a NuGet-shaped
/// ecosystem gap).
///
/// TRIAGE DECISION (this phase): build the UNCOMPRESSED-only path. Per-object compression
/// (XZ/LZ4/ZSTD, applied by journald ABOVE a size threshold — short human-readable messages are
/// typically BELOW it and land here uncompressed) cannot be decoded: .NET's <c>System.IO.Compression</c>
/// covers GZip/Deflate/Brotli/ZLib only, and no XZ/LZ4/ZSTD codec is available offline. A compressed
/// DATA object's flags byte is checked BEFORE its payload is touched — compressed objects are
/// counted and disclosed, never guessed at or misread as garbage (the same "refuse rather than
/// return wrong bytes" discipline as <c>WindowsRawVolumeReader</c>'s compressed-$DATA refusal and
/// <c>FsEventsParser</c>'s unrecognized-magic fail-close). This gets REAL partial evidentiary value
/// (every uncompressed field, which in practice is most of MESSAGE/PRIORITY/_PID/_COMM/etc. on a
/// typical journal) without a blocked dependency.
///
/// Structure (per the spec): a fixed header, then a sequence of length-prefixed OBJECTS packed
/// back-to-back (padded to 8-byte alignment), walked SEQUENTIALLY start-to-end — the data/field
/// hash tables and entry-array chain exist to make random-access lookups fast, but a bounded
/// forward-only forensic walk doesn't need them: every DATA object a later ENTRY references is
/// always written to the file BEFORE that ENTRY (append-only writer), so a simple
/// offset-&gt;decoded-DATA dictionary built as we walk is sufficient to resolve every ENTRY's fields.
///
/// Both the "regular" and newer "compact" (<c>HEADER_INCOMPATIBLE_COMPACT</c>, 32-bit object
/// offsets) on-disk variants are supported — detected from the header's <c>incompatible_flags</c>
/// and branched on, rather than silently misreading a compact-mode file as regular (which would
/// desync every subsequent object boundary).
///
/// Parser hardening (§4.3 — this is attacker-controlled seized-device data): every object's
/// declared <c>size</c> is checked against the remaining buffer BEFORE it is trusted to place the
/// next object — an object whose size runs past the buffer, or is smaller than its own fixed
/// header region for its type, is REJECTED without ever reading past its own declared frame (no
/// reliance on a thrown exception to catch an out-of-bounds read — the bounds check happens first).
/// A single corrupt/hostile object's CONTENT is isolated (skipped, not decoded) without losing the
/// walk position for objects that came before it; an object whose declared SIZE cannot be trusted
/// at all (runs past the buffer) stops the walk (no reliable resync point — same "stop but keep
/// prior" posture <c>FsEventsParser</c> already established for its page-level failures), never
/// silently continuing at a fabricated offset.
///
/// Pure function, no I/O — unit-testable against synthetic byte arrays (see LinuxArtifactsLabTests).
/// </summary>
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

    /// <summary>Bounded regardless of any attacker-controlled length/count field — mirrors
    /// FsEventsParser.MaxRecords / UsnJrnlCollector.MaxRecords' "cap no matter what the file claims"
    /// discipline. A real journal file runs to low thousands-to-low-millions of entries.</summary>
    internal const int MaxEntries = 500_000;

    // Defensive cap on the number of OBJECTS walked (not just entries) — guards against a hostile
    // file packing millions of minimum-size (16-byte) objects to burn CPU in a forward scan even
    // though the entry count itself never grows past MaxEntries.
    private const int MaxObjectsWalked = 3_000_000;

    [Flags]
    private enum IncompatibleFlags : uint
    {
        CompressedXz = 0x01,
        CompressedLz4 = 0x02,
        KeyedHash = 0x04,
        CompressedZstd = 0x08,
        Compact = 0x10,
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

    internal sealed record ParseResult(
        IReadOnlyList<JournalEntry> Entries, bool Truncated, bool CompactMode,
        int CompressedDataObjectsSkipped, int CorruptObjectsSkipped, bool EntryCapHit);

    /// <summary>Parse a whole journal file's bytes. Returns null if the file does not start with the
    /// journal magic or has an internally-impossible <c>header_size</c> — FAIL CLOSED, same posture
    /// as an unrecognized FsEvents/Shimcache signature: no trustworthy structure to walk at all.</summary>
    internal static ParseResult? Parse(byte[] buf)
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
        var entries = new List<JournalEntry>();
        bool truncated = false;
        bool entryCapHit = false;
        int compressedSkipped = 0;
        int corruptSkipped = 0;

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
                    if (flags != 0)
                    {
                        // Compressed (XZ=1 / LZ4=2 / ZSTD=4 bit). No offline codec — disclose and
                        // skip, never guess at the compressed bytes as if they were plain text.
                        compressedSkipped++;
                        break;
                    }
                    int payloadLen = (int)size - payloadOffset;
                    var payload = buf.AsSpan((int)objStart + payloadOffset, payloadLen);
                    string text = Encoding.UTF8.GetString(payload);
                    int eq = text.IndexOf('=');
                    string key = eq >= 0 ? text[..eq] : "_UNSTRUCTURED";
                    string value = eq >= 0 ? text[(eq + 1)..] : text;
                    dataObjects[(ulong)objStart] = (key, value);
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

                    ulong seqnum = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)objStart + 16, 8));
                    ulong realtime = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)objStart + 24, 8));
                    ulong monotonic = BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)objStart + 32, 8));
                    string bootIdHex = Convert.ToHexString(buf.AsSpan((int)objStart + 40, 16));

                    int itemSize = compact ? EntryItemSizeCompact : EntryItemSizeRegular;
                    int itemsBytes = (int)size - EntryFixed;
                    int itemsCount = itemSize > 0 ? itemsBytes / itemSize : 0;

                    var fields = new Dictionary<string, string>();
                    int fieldUnresolvedSkipped = 0;
                    long itemsStart = objStart + EntryFixed;
                    for (int i = 0; i < itemsCount; i++)
                    {
                        long itemPos = itemsStart + (long)i * itemSize;
                        ulong dataOffset = compact
                            ? BinaryPrimitives.ReadUInt32LittleEndian(buf.AsSpan((int)itemPos, 4))
                            : BinaryPrimitives.ReadUInt64LittleEndian(buf.AsSpan((int)itemPos, 8));

                        if (dataObjects.TryGetValue(dataOffset, out var kv))
                            fields[kv.Key] = kv.Value;
                        else
                            fieldUnresolvedSkipped++; // either a compressed DATA object (never
                                                       // stored — see the file-level compressedSkipped
                                                       // counter) or a genuinely unresolved/corrupt
                                                       // reference — both are the same "field missing"
                                                       // disclosure to the caller.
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

        return new ParseResult(entries, truncated, compact, compressedSkipped, corruptSkipped, entryCapHit);
    }
}
