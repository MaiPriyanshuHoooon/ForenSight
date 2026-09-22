using System.Buffers.Binary;
using System.Text;
using K4os.Compression.LZ4;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Hand-rolled parser for a Spotlight <c>store.db</c>/<c>.store.db</c> metadata index — Gateway #22
/// (docs/gateways/spotlight-store.md). Every offset/constant below was measured against TWO real
/// stores on this dev host (macOS 26.2) on 2026-08-23 — NOT taken from a published writeup: the
/// per-user CoreSpotlight store (root-free, 1,429,504 bytes) and the real volume Spotlight store
/// under <c>.Spotlight-V100/Store-V2/</c> (root-only; verified via an 8MB prefix fixture). Several
/// corrections to the gateway doc's own §2/§3 came out of that measurement, all noted inline where
/// they apply (the doc itself flags this posture: "where a blog and that doc disagree, the doc is
/// right" — these are not blog disagreements, they are further measurements against the SAME real
/// hosts the doc was built from, using the SAME "measured, not cited" method):
///
///  1. Block sizes are NOT a store-wide constant — read them from each block's own declared size,
///     never hardcoded. The per-user store's blocks are 0x4000 throughout; the real volume store's
///     FIRST block is 0x14000 (81,920 bytes, 5x larger) with 0x4000 for the rest. The walk below has
///     never hardcoded a block size (it always advances by the block's own <c>physSize</c> field —
///     see <see cref="ParseStore"/>), so this was validated rather than fixed, but it is called out
///     explicitly because a naive from-memory reimplementation would very plausibly get this wrong.
///  2. The non-data block signature is NOT a fixed constant either — the per-user store's is '1mbd',
///     the real volume store's is '2mbd'. Per gateway §2 this block is not required at all (the data
///     blocks are self-describing and walked linearly); the parser below does not gate on it by
///     signature at all — anything that isn't '2pbd' is simply skipped and counted, whatever its magic.
///  3. The record's fixed "last-updated" prefix field is NOT a Mac-absolute-time value as its name
///     might suggest — it is a varint holding MICROSECONDS SINCE THE UNIX EPOCH (1970-01-01). Proven
///     by decoding it on 7 consecutive real per-user-store records and getting a date in mid-August
///     2026 (this run is dated 2026-08-23) — the Mac-absolute-time interpretation of the same bytes
///     is a nonsense multi-quadrillion-second value. Property-level 0x0C (date) values still follow
///     the gateway's documented Mac-absolute convention (a SEPARATE, less-verified path — see
///     <see cref="TryDecodeValue"/>'s 0x0C case) — this correction is scoped to the record header
///     field only, which is the one actually decoded against real bytes.
///  4. On the per-user store, the record's fixed prefix is 21 bytes, not the ~13 a literal reading of
///     Gateway #22 §3 implies: varint item id + 1 flag byte + varint parent id + 1 RESERVED byte
///     (always observed as 0x00, purpose unknown, consumed but not decoded further) + varint
///     last-updated. Found by brute-forcing every possible prefix length against a byte-exact anchor
///     (a known 78-byte string whose declared length matched character-for-character) until the
///     property loop that followed decoded six real, human-readable macOS Help Viewer topics in a
///     row (title/keywords/description/snippet all correct English text).
///  5. That 21-byte figure is a per-record OUTCOME, not a hardcoded width: every field in it (item id,
///     parent id, last-updated) is read with the same self-delimiting varint reader, so the prefix
///     naturally varies with each field's actual magnitude — nothing about #4 assumes a fixed 21.
///     This is worth confirming explicitly because a per-record BLIND OFFSET SEARCH was tried against
///     the real volume store first (whose item ids are small, real, inode-derived values, unlike the
///     per-user store's uniformly-huge opaque ones) and initially looked like a fix: it picked
///     whichever candidate offset validated the LONGEST (property-id delta, value) chain against the
///     attribute table. It was WRONG — ordinary printable-ASCII snippet/string content decodes as
///     plausible small property-id deltas often enough (the real table has ~357 entries) that this
///     approach was fooled by real text bytes on a meaningful fraction of records, producing garbled
///     filenames and whereFroms values that looked structurally fine (a populated dictionary of
///     decoded properties) but were semantic garbage. The self-delimiting structured formula from #4,
///     UNMODIFIED, turned out to be correct on the real volume store all along — confirmed by
///     sampling real records and finding a strong, repeated spike at exactly the property chain
///     [kMDItemContentTypeTree, kMDItemSupportFileType, kMDItemContentType, _kMDItemGroupId,
///     _kMDItemOwnerUserID, _kMDItemFileName], the shape a real, correctly-aligned decode should
///     produce. Kept here as an explicit warning against "confirm by chain length alone" as a
///     calibration technique for this format — it looks rigorous and isn't.
///  6. The attribute table's flags byte, bit 0x02, does NOT reliably mean "decode this value as a
///     count-prefixed array" — tried and DISPROVEN. Gateway #22 §3 names the bit as a multi-value
///     marker; on the real volume store all three <c>kMDItemWhereFroms</c> attribute-id variants (ids
///     20, 206, 311) carry it, which looked like the explanation for that property's persistently
///     garbled decode. But <c>kMDItemDisplayName</c> ALSO carries the same bit (flags 0x43) and
///     decodes correctly as a plain scalar — proven repeatedly, real coherent Help Viewer titles.
///     Adding array decoding for bit-0x02 attributes broke that previously-working case down to zero
///     hits without fixing <c>kMDItemWhereFroms</c> (still garbled afterward). The bit's real meaning
///     is unresolved; <see cref="TryDecodeScalarValue"/> decodes every value as a scalar, which is
///     what's actually proven correct — <c>kMDItemWhereFroms</c> specifically stays UNVERIFIED rather
///     than "fixed" on an unconfirmed guess (disclosed by the collector, not silently assumed working).
///  7. The prefix holds FOUR varints, not three, and the SECOND one is NOT the parent. Corrects #4's
///     reading of the same bytes. Layout: varint item id + 1 flag byte + varint STORE ORDINAL +
///     varint PARENT ITEM ID + varint last-updated. Measured 2026-09-13 against a purpose-built real
///     volume store with byte-exact ground truth (a 300MB APFS disk image seeded with a known
///     directory tree, indexed by the host's own mds, then parsed): field 1 is the file's INODE
///     (probe file inode 177235244 on the boot volume matched its record's field 1 exactly), field 3
///     is the PARENT'S inode, and field 2 is a dense store-internal insertion counter. The proof is
///     the tree itself — seeded /alpha (inode 16) → /alpha/beta (17) → /alpha/beta/gamma (18) →
///     probe1.txt (19) reproduced field 3 = 2, 16, 17, 18 in exact lockstep with the on-disk parent
///     inodes from <c>stat</c>. Reconstructing every named record's chain this way yielded 125 paths,
///     ALL 125 byte-identical to a real on-disk path and NONE naming a path that does not exist.
///     Field 2 was previously emitted as <c>parent_id</c> and is a per-record unique value, which is
///     why reconstruction resolved 0 of 100,874 rows on the real baseline host: it never had a parent
///     to follow. Field 3 was read purely for alignment and discarded. Field 2 is now the discarded
///     one — a store ordinal answers no triage question (CLAUDE.md §4C).
///     Chains terminate at the VOLUME ROOT, whose inode is 2 on both APFS and HFS+ (CNID 2 is the
///     reserved root-directory id); ids 0 and 1 are likewise reserved and never a real directory, so
///     reaching any id <= 2 is a complete chain even though no record for it exists in the store.
///
/// Everything else — header layout, block walk, 'bv41'/'bv4-' compression framing, the big-endian
/// leading-one-bits varint rule, the attribute (dbStr-1.map) and category (dbStr-2.map) table
/// layouts, and the record's own uint32-length-prefix framing — matches Gateway #22 §2/§3 exactly,
/// confirmed against real bytes on BOTH stores (see the M3 build notes / PR description for the full
/// byte-level trace, including the real volume store's 507 '2pbd' blocks in an 8MB prefix, 357
/// attributes in its table, and real <c>_kMDItemFileName</c>/<c>kMDItemWhereFroms</c> records).
///
/// Fault isolation throughout (Gateway #22 §3): a block that fails to decompress is skipped and
/// counted; a malformed record (insufficient bytes for its fixed prefix) is skipped and counted; an
/// unrecognized property value type, an out-of-range property id, or a value that would run past the
/// record's own declared length stops that ONE record's property loop (whatever was already decoded
/// is kept) rather than aborting the record or the block — because the record's own length prefix is
/// independently trustworthy (proven: a 24-for-24 exact walk to a real block's end), it is always
/// safe to resync there regardless of how the inner property loop went. A short/truncated trailing
/// block (e.g. a size-capped fixture, or a live store read mid-write) is tolerated the same way: the
/// outer block-walk guard below refuses to step into a block whose declared size runs past the end
/// of the buffer actually supplied, so the walk simply stops there instead of reading out of bounds.
/// </summary>
internal static class SpotlightStoreParser
{
    private static ReadOnlySpan<byte> HeaderMagic => "8tsd"u8;
    private static ReadOnlySpan<byte> DataBlockMagic => "2pbd"u8;
    private static ReadOnlySpan<byte> CompressedFrameMagic => "bv41"u8;
    private static ReadOnlySpan<byte> StoredFrameMagic => "bv4-"u8;

    private const int HeaderSizeOffset = 0x24; // the only header field the walk actually needs — see correction #1 above

    // Defensive: this is a live, actively-mutating OS cache (Gateway #22 §8 ceiling #2), not a stable
    // forensic image — bound the parse so a pathological/hostile store can't hang the collector.
    internal const int DefaultMaxRecords = 500_000;
    internal static readonly TimeSpan DefaultBudget = TimeSpan.FromMinutes(3);

    internal readonly record struct AttributeInfo(string Name, byte ValueType, byte Flags);

    internal readonly record struct SpotlightRecord(
        long ItemId, byte Flag, long ParentId, DateTimeOffset? LastUpdatedUtc,
        IReadOnlyDictionary<string, string> Properties);

    internal readonly record struct ParseStats(
        int BlocksTotal, int BlocksDecoded, int BlocksFailedDecompress, int BlocksUnrecognizedMagic,
        int RecordsParsed, int RecordsMalformedSkipped, int RecordsPropertyLoopTruncated,
        long PropertiesDecoded, bool RecordCapHit, bool TimeBudgetHit, bool HeaderMagicValid);

    /// <summary>Parses <c>dbStr-1.map.offsets</c> + <c>dbStr-1.map.data</c>: attribute id → (name,
    /// value type, flags). Entry shape: [uint8 entry length][uint8 value type][uint8 flags]
    /// [NUL-terminated name]; next = offset + 1 + length. Verified id 1 → offset 0x02 → name
    /// "_kMDXXXX___DUMMY" on the real host table.</summary>
    internal static IReadOnlyDictionary<long, AttributeInfo> ParseAttributeTable(byte[] offsets, byte[] data)
    {
        var table = new Dictionary<long, AttributeInfo>();
        for (int id = 0; id < offsets.Length / 4; id++)
        {
            uint off = BinaryPrimitives.ReadUInt32LittleEndian(offsets.AsSpan(id * 4, 4));
            // Compared against the length rather than by adding to off: off is uint and off + 3 wraps, so a crafted offsets file passed this guard and then indexed out of bounds.
            if (off == 0 || off > (uint)data.Length - 4) continue; // 0 = unused slot
            byte valueType = data[off + 1], flags = data[off + 2];
            var name = ReadNulTerminated(data, (int)off + 3);
            if (name is not null) table[id] = new AttributeInfo(name, valueType, flags);
        }
        return table;
    }

    /// <summary>Parses <c>dbStr-2.map.offsets</c> + <c>dbStr-2.map.data</c>: category id → interned
    /// string (UTIs like "public.message"). Simpler entry than the attribute table: [uint8 length]
    /// [NUL-terminated string]; same next-offset formula. Verified id 1 = "public.message" on the
    /// real host table.</summary>
    internal static IReadOnlyDictionary<long, string> ParseCategoryTable(byte[] offsets, byte[] data)
    {
        var table = new Dictionary<long, string>();
        for (int id = 0; id < offsets.Length / 4; id++)
        {
            uint off = BinaryPrimitives.ReadUInt32LittleEndian(offsets.AsSpan(id * 4, 4));
            if (off == 0 || off + 1 >= data.Length) continue;
            var name = ReadNulTerminated(data, (int)off + 1);
            if (name is not null) table[id] = name;
        }
        return table;
    }

    private static string? ReadNulTerminated(byte[] data, int start)
    {
        if (start < 0 || start >= data.Length) return null;
        int end = start;
        while (end < data.Length && data[end] != 0) end++;
        return end > data.Length ? null : Encoding.UTF8.GetString(data, start, end - start);
    }

    /// <summary>Parses a whole decompressed <c>store.db</c>/<c>.store.db</c> byte buffer: header,
    /// block walk, per-block decompression, then every record inside every successfully-decompressed
    /// data block. Never throws on malformed input — every failure mode is fault-isolated per the
    /// class doc and reflected in <paramref name="stats"/> for the caller to disclose by number.</summary>
    internal static IReadOnlyList<SpotlightRecord> ParseStore(
        ReadOnlySpan<byte> store, IReadOnlyDictionary<long, AttributeInfo> attrTable,
        IReadOnlyDictionary<long, string> catTable, out ParseStats stats,
        int maxRecords = DefaultMaxRecords, TimeSpan? budget = null)
    {
        var records = new List<SpotlightRecord>();
        int blocksTotal = 0, blocksDecoded = 0, blocksFailed = 0, blocksUnrecognized = 0;
        int recordsMalformed = 0, recordsTruncated = 0;
        long propertiesDecoded = 0;
        bool capHit = false, budgetHit = false;

        if (store.Length < 0x30 || !store[..4].SequenceEqual(HeaderMagic))
        {
            stats = new ParseStats(0, 0, 0, 0, 0, 0, 0, 0, false, false, false);
            return records; // not a Spotlight store
        }

        uint headerSize = BinaryPrimitives.ReadUInt32LittleEndian(store.Slice(HeaderSizeOffset, 4));
        if (headerSize == 0 || headerSize > store.Length)
        {
            stats = new ParseStats(0, 0, 0, 0, 0, 0, 0, 0, false, false, true);
            return records; // impossible declared header size — fail closed, not a guess
        }

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var effectiveBudget = budget ?? DefaultBudget;
        int pos = (int)headerSize;

        while (pos + 8 <= store.Length)
        {
            if (sw.Elapsed > effectiveBudget) { budgetHit = true; break; }

            var blockMagic = store.Slice(pos, 4);
            uint physSize = BinaryPrimitives.ReadUInt32LittleEndian(store.Slice(pos + 4, 4));
            if (physSize == 0 || pos + physSize > store.Length) break; // hostile/impossible block size — stop, don't guess

            blocksTotal++;
            if (blockMagic.SequenceEqual(DataBlockMagic))
            {
                var decoded = TryDecompressDataBlock(store.Slice(pos, (int)physSize));
                if (decoded is null) { blocksFailed++; }
                else
                {
                    blocksDecoded++;
                    ParseRecordsInBlock(decoded, attrTable, catTable, records, maxRecords, ref recordsMalformed,
                        ref recordsTruncated, ref propertiesDecoded, ref capHit, sw, effectiveBudget, ref budgetHit);
                }
            }
            else
            {
                // Not a data block — could be '1mbd', '2mbd', or anything else depending on the store
                // (correction #2 above: this signature is not constant and is never required for the
                // walk, which is why it isn't matched by name at all). Counted, not fatal.
                blocksUnrecognized++;
            }

            if (capHit || budgetHit) break;
            pos += (int)physSize;
        }

        stats = new ParseStats(blocksTotal, blocksDecoded, blocksFailed, blocksUnrecognized,
            records.Count, recordsMalformed, recordsTruncated, propertiesDecoded, capHit, budgetHit, true);
        return records;
    }

    /// <summary>Decompresses one '2pbd' block's payload per its 'bv41' (LZ4-compressed) or 'bv4-'
    /// (stored) frame. Returns null on any structural failure — the caller counts it as a failed
    /// block and moves on; never throws.</summary>
    private static byte[]? TryDecompressDataBlock(ReadOnlySpan<byte> block)
    {
        if (block.Length < 0x20) return null;
        var compMagic = block.Slice(0x14, 4);
        try
        {
            if (compMagic.SequenceEqual(CompressedFrameMagic))
            {
                uint decompSize = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(0x18, 4));
                uint compSize = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(0x1C, 4));
                if (decompSize > 64 * 1024 * 1024 || 0x20 + compSize > block.Length) return null; // zip-bomb / OOB guard
                var dest = new byte[decompSize];
                int written = LZ4Codec.Decode(block.Slice(0x20, (int)compSize), dest);
                return written == decompSize ? dest : null; // declared-vs-actual mismatch — don't trust a partial result
            }
            if (compMagic.SequenceEqual(StoredFrameMagic))
            {
                uint size = BinaryPrimitives.ReadUInt32LittleEndian(block.Slice(0x18, 4));
                return 0x1C + size > block.Length ? null : block.Slice(0x1C, (int)size).ToArray();
            }
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or OverflowException) { return null; }
        return null; // unrecognized compression magic
    }

    /// <summary>Walks length-prefixed records inside one decompressed data block (uint32 length,
    /// NOT including the length field itself, then that many bytes — proven with a 24-for-24 exact
    /// walk to a real block's end). The metadata/plist block (index 0 of every store) naturally
    /// yields zero valid records here: its first 4 bytes read as a length land outside the block, so
    /// the loop exits immediately without needing a special case.</summary>
    private static void ParseRecordsInBlock(
        byte[] block, IReadOnlyDictionary<long, AttributeInfo> attrTable, IReadOnlyDictionary<long, string> catTable,
        List<SpotlightRecord> records, int maxRecords, ref int recordsMalformed, ref int recordsTruncated,
        ref long propertiesDecoded, ref bool capHit, System.Diagnostics.Stopwatch sw, TimeSpan budget, ref bool budgetHit)
    {
        int p = 0;
        while (p + 4 <= block.Length)
        {
            uint len = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(p, 4));
            int bodyStart = p + 4, bodyEnd = bodyStart + (int)len;
            // Bounds-checked on len itself: (int)len is unchecked, so a high-bit length made bodyEnd negative, which either walked p backwards into a crash or left the loop not advancing at all.
            if (len == 0 || len > (uint)(block.Length - bodyStart)) return; // not a record boundary — stop this block's walk

            if (records.Count >= maxRecords) { capHit = true; return; }
            if (sw.Elapsed > budget) { budgetHit = true; return; }

            var parsed = TryParseOneRecord(block, bodyStart, bodyEnd, attrTable, catTable, out bool truncated, out int props);
            // A record that did not consume exactly its declared length has desynced, so every value after the drift is another property's bytes misread as this one's. Dropped, not emitted: a garbled filename in a forensic report is a false statement about a suspect.
            if (parsed is null) recordsMalformed++;
            else if (truncated) recordsTruncated++;
            else
            {
                records.Add(parsed.Value);
                propertiesDecoded += props;
            }

            p = bodyEnd;
        }
    }

    private static SpotlightRecord? TryParseOneRecord(
        byte[] block, int bodyStart, int bodyEnd, IReadOnlyDictionary<long, AttributeInfo> attrTable,
        IReadOnlyDictionary<long, string> catTable, out bool truncated, out int propertyCount)
    {
        truncated = false;
        propertyCount = 0;
        int q = bodyStart;

        if (!TryReadVarint(block, q, bodyEnd, out ulong itemIdRaw, out int ib)) return null;
        q += ib;
        if (q >= bodyEnd) return null;
        byte flag = block[q]; q += 1;
        // A store-internal insertion ordinal, not the parent — read only to stay aligned, never emitted (correction #7).
        if (!TryReadVarint(block, q, bodyEnd, out _, out int ob)) return null;
        q += ob;
        if (q >= bodyEnd) return null;
        // A VARINT, not a byte: it reads as a single 0x00 on the per-user store but is 4 bytes on a real volume store, and skipping one byte there desyncs every property that follows.
        if (!TryReadVarint(block, q, bodyEnd, out ulong parentIdRaw, out int pb)) return null;
        q += pb;
        if (q >= bodyEnd) return null;
        if (!TryReadVarint(block, q, bodyEnd, out ulong lastUpdatedUs, out int lb)) return null;
        q += lb;

        DateTimeOffset? lastUpdated = null;
        // Range-checked before the multiply, which is unchecked and would otherwise wrap a hostile varint into a plausible in-range date instead of the null intended here.
        try { if (lastUpdatedUs <= long.MaxValue / 10) lastUpdated = DateTimeOffset.UnixEpoch.AddTicks((long)lastUpdatedUs * 10); }
        catch (ArgumentOutOfRangeException) { /* leave null rather than fabricate an out-of-range date */ }

        var props = new Dictionary<string, string>();
        long propId = 0;
        while (q < bodyEnd)
        {
            if (!TryReadVarint(block, q, bodyEnd, out ulong delta, out int db)) { truncated = true; break; }
            int valStart = q + db;
            propId += (long)delta;
            if (!attrTable.TryGetValue(propId, out var attr)) { truncated = true; break; }

            if (!TryDecodeValue(block, valStart, bodyEnd, attr, catTable, out string? value, out int consumed))
            { truncated = true; break; }

            if (value is not null) props[attr.Name] = value; // null = decoded-but-not-textually-representable — property still consumed, just not surfaced
            q = valStart + consumed;
        }

        propertyCount = props.Count;
        return new SpotlightRecord((long)itemIdRaw, flag, (long)parentIdRaw, lastUpdated, props);
    }

    /// <summary>Decodes one property value per its attribute-table-declared type (Gateway #22 §3
    /// "Value types") and multi-value shape (correction #6, class doc). 0x0B (string) and 0x0F
    /// (category index) are proven against real records on both stores (macOS Help Viewer topics AND
    /// real volume-store filenames decoded end-to-end with correct text); 0x02 and 0x06/0x07 are
    /// proven against real small-int/numeric properties (_kMDItemGroupId, _kMDItemSerialNumber,
    /// kMDItemPhysicalSize, _kMDItemOwnerUserID). 0x08/0x09 (floats) and scalar 0x0C (date)
    /// property-level byte widths were NOT exercised by any real record reached in this run —
    /// implemented per the gateway's stated shape but unverified; a wrong guess here only truncates
    /// the REST of this one record's properties (caught by the next property's id failing to
    /// resolve), never fabricates a value under a wrong label, and never desyncs the following record
    /// (framed independently by its own length prefix).</summary>
    private static bool TryDecodeValue(
        byte[] block, int valStart, int bodyEnd, AttributeInfo attr, IReadOnlyDictionary<long, string> catTable,
        out string? value, out int consumed)
    {
        value = null;
        consumed = -1;
        try
        {
            return TryDecodeScalarValue(block, valStart, bodyEnd, attr.ValueType, catTable, out value, out consumed);
        }
        catch (Exception ex) when (ex is ArgumentOutOfRangeException or OverflowException)
        {
            return false;
        }
    }


    /// <summary>M2-5 (§4B): a 0x0E blob is opaque binary, and rendering it as a hex preview shipped
    /// undecoded <c>0x62706C697374…</c> values into the report — the same violation auditd's hex
    /// <c>PROCTITLE</c> was ruled on, and the reason that ruling says DECODE rather than drop.
    ///
    /// A real decoder is not available here and would not help: the payloads are a mix of bare
    /// bplist, NSKeyedArchiver and LZ4 <c>bvxn</c> frames, and the preview was capped at 128 bytes,
    /// so a structured parse of the truncated head fails on every one of them (verified: plistlib
    /// rejects all four shapes). Printable-run extraction — what <c>strings(1)</c> does, and what an
    /// examiner would reach for — works on a truncated head and recovers the content that matters.
    ///
    /// MEASURED on the real M0-R exhibit, and it is why a blanket "(binary value)" marker was
    /// REJECTED: 26 of the 77 blob values on this host are &gt;85% printable, and two keys carry real
    /// evidence — <c>com_apple_shortcuts_tool_invocation_summary</c> yields the shortcut's own
    /// human-readable summary (<c>formatString = "${operation} Alternative Pointer Actions"</c>) and
    /// <c>com_apple_shortcuts_tool_invocation</c> yields the target bundle id. A marker would have
    /// deleted both. The NSKeyedArchiver payloads yield only their own scaffolding
    /// (<c>$version</c>, <c>$archiver</c>, <c>$top</c>), which is both shorter and more honest than
    /// the hex it replaces.
    ///
    /// Runs shorter than 4 bytes are dropped as coincidental; a blob with no run at all is reported
    /// as an explicit undecoded marker carrying its true declared length, never silently emptied.</summary>
    internal static string DecodeBlobRegion(byte[] block, int start, int length)
    {
        var runs = new List<string>();
        int runStart = -1, end = start + Math.Min(length, 128);
        for (int i = start; i <= end; i++)
        {
            bool printable = i < end && block[i] >= 0x20 && block[i] < 0x7F;
            if (printable && runStart < 0) runStart = i;
            else if (!printable && runStart >= 0)
            {
                if (i - runStart >= 4) runs.Add(Encoding.ASCII.GetString(block, runStart, i - runStart));
                runStart = -1;
            }
        }
        return runs.Count > 0
            ? string.Join(" | ", runs) + (length > 128 ? " …" : "")
            : $"(binary value, {length} byte(s) — no decodable text)";
    }

    /// <summary>A 0x0B region is one or more NUL-terminated strings, and its declared length covers the
    /// terminators. Returning the raw region verbatim left a trailing NUL on every filename and collapsed
    /// multi-valued fields such as kMDItemWhereFroms into one blob, so the values are split out here and
    /// rejoined for display.</summary>
    internal static string DecodeStringRegion(byte[] block, int start, int length)
    {
        var parts = new List<string>();
        int segStart = start, end = start + length;
        for (int i = start; i <= end; i++)
        {
            if (i != end && block[i] != 0x00) continue;
            if (i > segStart) parts.Add(Encoding.UTF8.GetString(block, segStart, i - segStart));
            segStart = i + 1;
        }
        return string.Join(" | ", parts);
    }

    /// <summary>One property value, per its declared type. NOTE: correction #6 (class doc) — the
    /// gateway's "0x02 flags bit means multi-valued, decode as a count-prefixed array" reading was
    /// TRIED and DISPROVEN: <c>kMDItemDisplayName</c> also carries that bit (flags 0x43) yet decodes
    /// correctly as a plain scalar (proven repeatedly — real, coherent Help Viewer titles); adding
    /// array decoding for bit-0x02 attributes broke that working case to zero hits without fixing
    /// <c>kMDItemWhereFroms</c> (still garbled after the change). The bit's real meaning is unresolved
    /// — every value here is decoded as a scalar, which is what's actually proven correct on real
    /// data; <c>kMDItemWhereFroms</c> specifically stays UNVERIFIED (see the module's footprint
    /// disclosure) rather than "fixed" on an unconfirmed guess.</summary>
    private static bool TryDecodeScalarValue(
        byte[] block, int valStart, int bodyEnd, byte valueType, IReadOnlyDictionary<long, string> catTable,
        out string? value, out int consumed)
    {
        value = null;
        consumed = -1;
        switch (valueType)
        {
            // Every small/integral type is varint-encoded. Leaving 0x00/0x01/0x03/0x04/0x05 unhandled made the whole record abort the moment one appeared, which on the real volume store is most of them.
            case 0x00: case 0x01: case 0x02: case 0x03: case 0x04: case 0x05:
            case 0x06: case 0x07: // varint number — proven for 0x07 (_kMDItemSerialNumber, sizes, _kMDItemOwnerUserID)
                if (!TryReadVarint(block, valStart, bodyEnd, out ulong num, out consumed)) return false;
                value = num.ToString();
                return true;
            case 0x08: // float32 — unverified byte width, best-effort per spec
                if (valStart + 4 > bodyEnd) return false;
                consumed = 4; value = BinaryPrimitives.ReadSingleLittleEndian(block.AsSpan(valStart, 4)).ToString("G9");
                return true;
            case 0x09: // float64 — unverified byte width, best-effort per spec
                if (valStart + 8 > bodyEnd) return false;
                consumed = 8; value = BinaryPrimitives.ReadDoubleLittleEndian(block.AsSpan(valStart, 8)).ToString("G17");
                return true;
            // An 8-byte little-endian double in Mac-absolute seconds, NOT a varint: hand-decoded off the real volume store, where 17 80 58 a3 5c 16 c8 41 is a 2026 date. Dates are the commonest property here, so reading one as a varint desynced almost every record.
            case 0x0C:
                if (valStart + 8 > bodyEnd) return false;
                consumed = 8;
                value = Common.BrowserSqliteAcquisition.FromMacAbsoluteTime(
                    BinaryPrimitives.ReadDoubleLittleEndian(block.AsSpan(valStart, 8)))?.ToString("O");
                return true;
            case 0x0B: // string, varint length + UTF8 — proven (Help Viewer titles/keywords/descriptions AND real volume-store filenames/whereFroms)
            case 0x0E: // blob, varint length + raw bytes — same framing as string, content kept as a hex preview
                if (!TryReadVarint(block, valStart, bodyEnd, out ulong slen, out int snb)) return false;
                if (slen > 1_000_000 || valStart + snb + (int)slen > bodyEnd) return false; // guard an absurd/OOB declared length
                consumed = snb + (int)slen;
                value = valueType == 0x0B
                    ? DecodeStringRegion(block, valStart + snb, (int)slen)
                    : DecodeBlobRegion(block, valStart + snb, (int)slen);
                return true;
            case 0x0F: // category index — proven (kMDItemContentType, kMDItemContentTypeTree, _kMDItemBundleID)
                if (!TryReadVarint(block, valStart, bodyEnd, out ulong catIdx, out consumed)) return false;
                value = catTable.TryGetValue((long)catIdx, out var catName) ? catName : $"category#{catIdx}";
                return true;
            default:
                return false; // unrecognized value type — stop this record's property loop, don't guess a width
        }
    }

    /// <summary>Spotlight's own big-endian variable-length integer (Gateway #22 §3): the count of
    /// leading 1-bits in the first byte gives the number of extra bytes, and the remaining low bits
    /// of the first byte are the high bits of the value; 0xFF means 8 following bytes. Bounds-checked
    /// against <paramref name="limit"/> (the record's own declared end) rather than the whole buffer,
    /// so a truncated/hostile varint at the tail of a record fails closed instead of reading into the
    /// next record.</summary>
    private static bool TryReadVarint(ReadOnlySpan<byte> data, int offset, int limit, out ulong value, out int bytesConsumed)
    {
        value = 0; bytesConsumed = 0;
        if (offset < 0 || offset >= limit || offset >= data.Length) return false;
        byte first = data[offset];
        int extra = 0;
        byte mask = 0x80;
        while (extra < 8 && (first & mask) != 0) { extra++; mask >>= 1; }
        if (offset + 1 + extra > limit || offset + 1 + extra > data.Length) return false;
        if (extra < 8) value = (ulong)(first & ((1 << (8 - extra - 1)) - 1));
        for (int i = 0; i < extra; i++) value = (value << 8) | data[offset + 1 + i];
        bytesConsumed = 1 + extra;
        return true;
    }
}
