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
///     is unresolved; <see cref="TryDecodeValue"/> decodes every value as a scalar, which is
///     what's actually proven correct — <c>kMDItemWhereFroms</c> specifically stays UNVERIFIED rather
///     than "fixed" on an unconfirmed guess (disclosed by the collector, not silently assumed working).
///  6b. SUPERSEDED (2026-10-09, docs/PLAN-SYSTEM-NOISE-FILTERING.md §12): bit 0x02 IS a real multi-value marker, but only for numeric and date types; for strings it changes nothing, so the test in #6 (run on a string) could not have shown it. See TryDecodeValue for the full per-type table, now matching Khatri's spotlight_parser and libyal's format notes.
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
///  8. (2026-10-09) A 0x0E blob with flags 0x80 declares a length ONE BYTE LONGER than the bytes that follow, so every property after it was one byte out; that single rule took the per-user CoreSpotlight stores from 86% and 33% of records dropped to 1 each (the store's own plist record). Float32 is 0x09 and float64 is 0x0A (0x08 is a varint); localized strings carry a \x16\x02 marker plus a language code; Kind resolves through dbStr-5 and the content-type tree through dbStr-4.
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

    private const int MaxAncestors = 4_000_000; // hard cap on the shared (item -> parent, name) map
    private const long MaxAncestorChars = 256L * 1024 * 1024; // char budget for the shared name map
    private const int MaxFileNameBytes = 255; // APFS/HFS+ name limit; longer is a desync, not a name
    private const int MaxListIds = 4096; // ids kept per dbStr-4/5 list
    private const int MaxTableIds = 4_000_000; // total ids per dbStr-4/5 table
    private const int MaxTableStringChars = 4096; // one attribute/category string
    private const long MaxTableStringBytes = 64L * 1024 * 1024; // total string bytes per attribute/category table

    /// <summary>What the table parsers had to cut to stay bounded; the collector discloses non-zero counts.</summary>
    internal sealed class TableDiagnostics
    {
        public int ListsCapped, StringsCapped;
        public bool IdBudgetHit, StringBudgetHit;
        public bool Any => ListsCapped > 0 || StringsCapped > 0 || IdBudgetHit || StringBudgetHit;
    }

    /// <param name="RecordsParsed">Records retained with a full, length-exact property list.</param>
    /// <param name="RecordsPropertyLoopTruncated">Records DROPPED because their property list could not be decoded to its declared length (their header and any name decoded before the failure still feed the ancestor map).</param>
    /// <param name="RecordsWalked">Every record header the walk reached, retained or not.</param>
    /// <param name="RecordsDiscarded">Records decoded in full and then deliberately not retained by the caller's filter (system-owned).</param>
    /// <param name="TruncationCauses">Where the dropped records stopped: "attribute (type, flags)" to count.</param>
    /// <param name="RecordsPastCap">Records walked in name-only mode after the retention cap: NOT evaluated for ownership and never emitted.</param>
    /// <param name="PastCapTruncated">Past-cap records that desynced before their name (kept out of RecordsPropertyLoopTruncated).</param>
    /// <param name="AncestorCapHit">The ancestor map reached its hard cap, so later records are missing from it.</param>
    /// <param name="BlocksCutShort">Blocks whose walk ended on a zero or oversized record length, so the rest of that block was not walked.</param>
    internal readonly record struct ParseStats(
        int BlocksTotal, int BlocksDecoded, int BlocksFailedDecompress, int BlocksUnrecognizedMagic,
        int RecordsParsed, int RecordsMalformedSkipped, int RecordsPropertyLoopTruncated,
        long PropertiesDecoded, bool RecordCapHit, bool TimeBudgetHit, bool HeaderMagicValid,
        int RecordsWalked = 0, int RecordsDiscarded = 0, int AncestorsRecorded = 0,
        IReadOnlyDictionary<string, int>? TruncationCauses = null,
        int RecordsPastCap = 0, int PastCapTruncated = 0, bool AncestorCapHit = false, int BlocksCutShort = 0);

    /// <summary>The two index tables a flag-selected category reference resolves through (dbStr-4 and dbStr-5).</summary>
    internal sealed record IndexTables(IReadOnlyDictionary<long, int[]>? TreeIndex, IReadOnlyDictionary<long, int[]>? KindIndex)
    {
        internal readonly Dictionary<int, string> KindCache = new(), TreeCache = new(); // decoded value per index id, so repeats share one string
    }

    private const int MaxTreeNames = 64, MaxTreeChars = 16 * 1024, MaxCacheEntries = 100_000;

    [ThreadStatic] internal static Action<byte[], int, uint>? CutShortProbe; // test-only hook: (block, offset, length read) at each cut-short block walk

    private const string LocalizationMarker = "\u0016\u0002";

    /// <summary>Cuts a value at the first <c>\x16\x02</c> localization marker and keeps the left side. Deliberately not a "marker plus two characters" regex: language codes here run to <c>en_GB</c>, <c>as-IN</c> and <c>kab</c>.</summary>
    internal static string CutLocalization(string s)
    {
        int i = s.IndexOf(LocalizationMarker, StringComparison.Ordinal);
        return i < 0 ? s : s[..i];
    }

    /// <summary>Parses <c>dbStr-1.map.offsets</c> + <c>dbStr-1.map.data</c>: attribute id → (name,
    /// value type, flags). Entry shape: [uint8 entry length][uint8 value type][uint8 flags]
    /// [NUL-terminated name]; next = offset + 1 + length. Verified id 1 → offset 0x02 → name
    /// "_kMDXXXX___DUMMY" on the real host table.</summary>
    internal static IReadOnlyDictionary<long, AttributeInfo> ParseAttributeTable(byte[] offsets, byte[] data, TableDiagnostics? diag = null)
    {
        var table = new Dictionary<long, AttributeInfo>();
        var byOffset = new Dictionary<uint, AttributeInfo?>(); // entries sharing an offset decode once
        long budget = MaxTableStringBytes;
        for (int id = 0; id < offsets.Length / 4; id++)
        {
            uint off = BinaryPrimitives.ReadUInt32LittleEndian(offsets.AsSpan(id * 4, 4));
            // Compared against the length rather than by adding to off: off is uint and off + 3 wraps, so a crafted offsets file passed this guard and then indexed out of bounds. The length is checked first because (uint)data.Length - 4 underflows below 4 bytes.
            if (off == 0 || data.Length < 4 || off > (uint)data.Length - 4) continue; // 0 = unused slot
            if (!byOffset.TryGetValue(off, out var info))
            {
                var name = budget > 0 ? ReadNulTerminated(data, (int)off + 3, diag) : null;
                if (budget <= 0 && diag is not null) diag.StringBudgetHit = true;
                info = name is null ? null : new AttributeInfo(name, data[off + 1], data[off + 2]);
                budget -= name?.Length ?? 0;
                byOffset[off] = info;
            }
            if (info is not null) table[id] = info.Value;
        }
        return table;
    }

    /// <summary>Parses <c>dbStr-2.map.offsets</c> + <c>dbStr-2.map.data</c>: category id → interned
    /// string (UTIs like "public.message"). Simpler entry than the attribute table: [uint8 length]
    /// [NUL-terminated string]; same next-offset formula. Verified id 1 = "public.message" on the
    /// real host table.</summary>
    internal static IReadOnlyDictionary<long, string> ParseCategoryTable(byte[] offsets, byte[] data, TableDiagnostics? diag = null)
    {
        var table = new Dictionary<long, string>();
        var byOffset = new Dictionary<uint, string?>(); // entries sharing an offset decode once
        long budget = MaxTableStringBytes;
        for (int id = 0; id < offsets.Length / 4; id++)
        {
            uint off = BinaryPrimitives.ReadUInt32LittleEndian(offsets.AsSpan(id * 4, 4));
            if (off == 0 || off >= data.Length) continue; // 0 = unused slot
            if (!byOffset.TryGetValue(off, out var name))
            {
                // The entry length is a Spotlight varint, so the name starts after however many bytes it took (a 1-byte assumption broke every name over 127 bytes).
                if (budget <= 0) { if (diag is not null) diag.StringBudgetHit = true; continue; }
                name = TryReadVarint(data, (int)off, data.Length, out _, out int lb) ? ReadNulTerminated(data, (int)off + lb, diag) : null;
                budget -= name?.Length ?? 0;
                byOffset[off] = name;
            }
            if (name is not null) table[id] = name;
        }
        return table;
    }

    /// <summary>Parses <c>dbStr-4</c> (category-id lists, the content-type tree) or <c>dbStr-5</c> (localized-string id lists, the Kind). Entry: [little-endian 7-bit entry size][Spotlight varint list byte-length][1 padding byte, dbStr-5 only][that many bytes of int32 ids]. Both references (Khatri, libyal) agree on the shape.</summary>
    internal static IReadOnlyDictionary<long, int[]> ParseIndexTable(byte[] offsets, byte[] data, bool hasExtraByte, TableDiagnostics? diag = null)
    {
        var table = new Dictionary<long, int[]>();
        var byOffset = new Dictionary<uint, int[]>(); // entries sharing an offset share one array
        long idBudget = MaxTableIds;
        for (int id = 1; id < offsets.Length / 4; id++) // slot 0 is the file header word, not an entry
        {
            uint off = BinaryPrimitives.ReadUInt32LittleEndian(offsets.AsSpan(id * 4, 4));
            if (off == 0) continue; // unused slot, consistent with the other tables
            if (off == 1 || off >= data.Length) continue;
            if (byOffset.TryGetValue(off, out var shared)) { table[id] = shared; continue; }
            if (idBudget <= 0) { if (diag is not null) diag.IdBudgetHit = true; break; }
            int pos = (int)off, b = 0;
            while (pos + b < data.Length && (data[pos + b] & 0x80) != 0 && b < 8) b++; // little-endian 7-bit size varint, value unused
            pos += b + 1;
            if (!TryReadVarint(data, pos, data.Length, out ulong listBytes, out int lb)) continue;
            pos += lb + (hasExtraByte ? 1 : 0);
            long count = (long)Math.Min(listBytes, (ulong)Math.Max(0, data.Length - pos)) / 4;
            if (count > MaxListIds) { count = MaxListIds; if (diag is not null) diag.ListsCapped++; }
            if (count <= 0) { table[id] = byOffset[off] = Array.Empty<int>(); continue; }
            var ids = new int[count];
            for (int i = 0; i < count; i++) ids[i] = BinaryPrimitives.ReadInt32LittleEndian(data.AsSpan(pos + i * 4, 4));
            idBudget -= count;
            table[id] = byOffset[off] = ids;
        }
        return table;
    }

    private static string? ReadNulTerminated(byte[] data, int start, TableDiagnostics? diag = null)
    {
        if (start < 0 || start >= data.Length) return null;
        int end = start, limit = (int)Math.Min(data.Length, (long)start + MaxTableStringChars);
        while (end < limit && data[end] != 0) end++;
        if (end == limit && limit < data.Length && data[end] != 0 && diag is not null) diag.StringsCapped++; // cut at the cap, not at a terminator
        return Encoding.UTF8.GetString(data, start, end - start);
    }

    /// <summary>Parses a whole decompressed <c>store.db</c>/<c>.store.db</c> byte buffer: header,
    /// block walk, per-block decompression, then every record inside every successfully-decompressed
    /// data block. Never throws on malformed input — every failure mode is fault-isolated per the
    /// class doc and reflected in <paramref name="stats"/> for the caller to disclose by number.</summary>
    internal static IReadOnlyList<SpotlightRecord> ParseStore(
        ReadOnlySpan<byte> store, IReadOnlyDictionary<long, AttributeInfo> attrTable,
        IReadOnlyDictionary<long, string> catTable, out ParseStats stats,
        int maxRecords = DefaultMaxRecords, TimeSpan? budget = null, IndexTables? indexes = null,
        Dictionary<long, (long ParentId, string Name)>? ancestors = null, Func<IReadOnlyDictionary<string, string>, bool>? discard = null,
        HashSet<long>? untrustedNames = null, HashSet<long>? discardedIds = null)
    {
        var records = new List<SpotlightRecord>();
        int blocksTotal = 0, blocksDecoded = 0, blocksFailed = 0, blocksUnrecognized = 0;
        int recordsMalformed = 0, recordsTruncated = 0;
        long propertiesDecoded = 0;
        bool capHit = false, budgetHit = false;
        var ctx = new WalkContext(attrTable, catTable, indexes, records, maxRecords, ancestors, discard,
            System.Diagnostics.Stopwatch.StartNew(), budget ?? DefaultBudget) { UntrustedNames = untrustedNames, DiscardedIds = discardedIds };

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

        var sw = ctx.Clock;
        var effectiveBudget = ctx.Budget;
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
                    ctx.FirstBlock = blocksTotal == 1;
                    ParseRecordsInBlock(decoded, ctx, ref recordsMalformed, ref recordsTruncated,
                        ref propertiesDecoded, ref capHit, ref budgetHit);
                }
            }
            else
            {
                // Not a data block — could be '1mbd', '2mbd', or anything else depending on the store
                // (correction #2 above: this signature is not constant and is never required for the
                // walk, which is why it isn't matched by name at all). Counted, not fatal.
                blocksUnrecognized++;
            }

            if (budgetHit) break; // the retention cap only stops retaining; the walk goes on for the path map
            pos += (int)physSize;
        }

        stats = new ParseStats(blocksTotal, blocksDecoded, blocksFailed, blocksUnrecognized,
            records.Count, recordsMalformed, recordsTruncated, propertiesDecoded, capHit, budgetHit, true,
            ctx.Walked, ctx.Discarded, ctx.AncestorsRecorded, ctx.Causes, ctx.PastCap, ctx.PastCapTruncated, ctx.AncestorCapHit, ctx.BlocksCutShort);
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

    private sealed record WalkContext(
        IReadOnlyDictionary<long, AttributeInfo> Attrs, IReadOnlyDictionary<long, string> Cats, IndexTables? Indexes,
        List<SpotlightRecord> Records, int MaxRecords, Dictionary<long, (long ParentId, string Name)>? Ancestors,
        Func<IReadOnlyDictionary<string, string>, bool>? Discard, System.Diagnostics.Stopwatch Clock, TimeSpan Budget)
    {
        public readonly Dictionary<string, int> Causes = new();
        public long AncestorChars;
        public bool FirstBlock;
        public HashSet<long>? UntrustedNames { get; init; }
        public HashSet<long>? DiscardedIds { get; init; }
        public int Walked, Discarded, AncestorsRecorded, PastCap, PastCapTruncated, BlocksCutShort;
        public bool AncestorCapHit;
    }

    /// <summary>Walks length-prefixed records inside one decompressed data block (uint32 length,
    /// NOT including the length field itself, then that many bytes — proven with a 24-for-24 exact
    /// walk to a real block's end). The metadata/plist block (index 0 of every store) naturally
    /// yields zero valid records here: its first 4 bytes read as a length land outside the block, so
    /// the loop exits immediately without needing a special case.
    ///
    /// EVERY record is walked, whatever the retention cap says: a record past the cap, a record the caller discards and a record whose property list cannot be finished all still contribute their (item, parent, name) to the ancestor list, because the directory above a user's file is routinely one of exactly those.</summary>
    private static void ParseRecordsInBlock(
        byte[] block, WalkContext ctx, ref int recordsMalformed, ref int recordsTruncated,
        ref long propertiesDecoded, ref bool capHit, ref bool budgetHit)
    {
        int p = 0;
        while (p + 4 <= block.Length)
        {
            uint len = BinaryPrimitives.ReadUInt32LittleEndian(block.AsSpan(p, 4));
            int bodyStart = p + 4, bodyEnd = bodyStart + (int)len;
            // Bounds-checked on len itself: (int)len is unchecked, so a high-bit length made bodyEnd negative, which either walked p backwards into a crash or left the loop not advancing at all.
            if (len == 0 || len > (uint)(block.Length - bodyStart)) { if (!ctx.FirstBlock) { ctx.BlocksCutShort++; CutShortProbe?.Invoke(block, p, len); } return; } // not a record boundary — stop this block's walk, counted (the store's first block is its metadata block and is not)

            if (ctx.Clock.Elapsed > ctx.Budget) { budgetHit = true; return; }

            // Past the retention cap the walk goes on in name-only mode: it stops decoding once the file name is known.
            bool retain = ctx.Records.Count < ctx.MaxRecords;
            if (!retain) capHit = true;

            var parsed = TryParseOneRecord(block, bodyStart, bodyEnd, ctx, nameOnly: !retain, out bool truncated, out int props, out string? cause, out bool nameFirst);
            if (parsed is null) recordsMalformed++;
            else
            {
                ctx.Walked++;
                if (!retain) ctx.PastCap++;
                var rec = parsed.Value;
                if (ctx.Ancestors is not null && rec.Properties.TryGetValue("_kMDItemFileName", out var nm) && nm.Length > 0)
                    RecordAncestor(ctx, rec.ItemId, rec.ParentId, nm, untrusted: (truncated || !retain) && !nameFirst); // a name-only record never saw the rest of its properties, so only a first-property name is proven
                if (truncated)
                {
                    // A record that did not consume exactly its declared length has desynced, so every value after the drift is another property's bytes misread as this one's. Its facts are dropped (a garbled filename in a forensic report is a false statement about a suspect) but only its header and the name decoded before the stop are kept, for the ancestor map.
                    if (!retain) ctx.PastCapTruncated++;
                    else
                    {
                        recordsTruncated++;
                        var key = ctx.Causes.Count < 64 || ctx.Causes.ContainsKey(cause ?? "?") ? cause ?? "?" : "(other)";
                        ctx.Causes[key] = ctx.Causes.GetValueOrDefault(key) + 1;
                    }
                }
                else if (retain)
                {
                    if (ctx.Discard is not null && ctx.Discard(rec.Properties)) { ctx.Discarded++; ctx.DiscardedIds?.Add(rec.ItemId); }
                    else { ctx.Records.Add(rec); propertiesDecoded += props; }
                }
            }

            p = bodyEnd;
        }
    }

    private static SpotlightRecord? TryParseOneRecord(
        byte[] block, int bodyStart, int bodyEnd, WalkContext ctx, bool nameOnly,
        out bool truncated, out int propertyCount, out string? cause, out bool nameFirst)
    {
        truncated = false;
        propertyCount = 0;
        cause = null;
        nameFirst = false;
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
        int seen = 0;
        while (q < bodyEnd)
        {
            // Checked inside the loop too: one hostile record must not outlive the budget.
            if ((seen & 63) == 63 && ctx.Clock.Elapsed > ctx.Budget) { truncated = true; cause = "(parse time budget reached)"; break; }
            if (!TryReadVarint(block, q, bodyEnd, out ulong delta, out int db)) { truncated = true; cause = "(property id ran past the record end)"; break; }
            int valStart = q + db;
            // Ids only ever ascend within a record, so a zero step after the first property is a desync, not a repeat.
            if (seen > 0 && delta == 0) { truncated = true; cause = "(zero property-id step)"; break; }
            propId += (long)delta;
            if (!ctx.Attrs.TryGetValue(propId, out var attr)) { truncated = true; cause = delta == 0 ? "(zero property-id step)" : "(undeclared property id)"; break; }

            string? value; int consumed; bool ok;
            try { ok = TryDecodeValue(block, valStart, bodyEnd, attr, ctx.Cats, ctx.Indexes, out value, out consumed); }
            catch (Exception ex) when (ex is ArgumentOutOfRangeException or OverflowException) { ok = false; value = null; consumed = -1; }
            if (!ok) { truncated = true; cause = $"{attr.Name} (type 0x{attr.ValueType:X2}, flags 0x{attr.Flags:X2})"; break; }

            // A name that is not a plausible file name is another property's bytes misread as this one: desync, never a fact and never an ancestor.
            if (value is not null && attr.Name == "_kMDItemFileName" && !IsPlausibleFileName(value))
            { truncated = true; cause = "(implausible file name)"; break; }
            if (value is not null && attr.Name == "_kMDItemFileName" && seen == 0) nameFirst = true;
            seen++;

            if (value is not null) props[attr.Name] = value; // null = decoded-but-not-textually-representable — property still consumed, just not surfaced
            q = valStart + consumed;
            if (nameOnly && attr.Name == "_kMDItemFileName") break; // header and name are all the ancestor map needs
        }

        propertyCount = props.Count;
        return new SpotlightRecord((long)itemIdRaw, flag, (long)parentIdRaw, lastUpdated, props);
    }

    internal static bool IsPlausibleFileName(string name)
    {
        if (name.Length == 0 || name is "." or ".." || name.Contains('/')) return false;
        if (Encoding.UTF8.GetByteCount(name) > MaxFileNameBytes) return false;
        foreach (var ch in name) if (ch == '\uFFFD' || char.IsControl(ch)) return false;
        return true;
    }

    private static void RecordAncestor(WalkContext ctx, long itemId, long parentId, string name, bool untrusted)
    {
        var map = ctx.Ancestors!;
        if (map.TryGetValue(itemId, out _))
        {
            // First generation wins, but a name trusted here replaces one a desynced record supplied earlier.
            if (!untrusted && ctx.UntrustedNames?.Remove(itemId) == true) map[itemId] = (parentId, name);
            return;
        }
        if (map.Count >= MaxAncestors || ctx.AncestorChars + name.Length > MaxAncestorChars) { ctx.AncestorCapHit = true; return; }
        ctx.AncestorChars += name.Length;
        map[itemId] = (parentId, name);
        if (untrusted) ctx.UntrustedNames?.Add(itemId);
        ctx.AncestorsRecorded++;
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
            if (i > segStart)
            {
                // Localized variants carry a \x16\x02 marker plus a language code; only the text before it is the value.
                var part = CutLocalization(Encoding.UTF8.GetString(block, segStart, i - segStart));
                if (part.Length > 0) parts.Add(part);
            }
            segStart = i + 1;
        }
        return string.Join(" | ", parts);
    }

    /// <summary>A localized string (flags &amp; 3 == 3, e.g. Kind and display name): one NUL-separated element per language, each ending <c>\x16\x02&lt;language&gt;</c>. The elements are translations of ONE value, not a list, so exactly one is returned: the English one (language "en", else any "en_*"), else the first element that has text. mdls shows the same choice for Kind. The leading elements can carry an empty or "Base" code and hold an internal pasteboard type name (for example NSStringPboardType), which is why "first element" alone is wrong.</summary>
    internal static string DecodeLocalizedStringRegion(byte[] block, int start, int length)
    {
        var elements = new List<(string Text, string? Lang)>(); // Lang null = no marker on that element
        int segStart = start, end = start + length;
        for (int i = start; i <= end; i++)
        {
            if (i != end && block[i] != 0x00) continue;
            if (i > segStart)
            {
                var raw = Encoding.UTF8.GetString(block, segStart, i - segStart);
                int m = raw.IndexOf(LocalizationMarker, StringComparison.Ordinal);
                var text = m < 0 ? raw : raw[..m];
                if (text.Length > 0) elements.Add((text, m < 0 ? null : raw[(m + LocalizationMarker.Length)..]));
            }
            segStart = i + 1;
        }
        if (elements.Count == 0) return "";
        // Only a region whose elements carry the marker is a set of translations; without it the elements are a real list.
        if (!elements.Any(e => e.Lang is not null)) return DecodeStringRegion(block, start, length);
        foreach (var e in elements) if (e.Lang == "en") return e.Text;
        foreach (var e in elements) if (e.Lang is not null && (e.Lang.StartsWith("en_", StringComparison.Ordinal) || e.Lang.StartsWith("en-", StringComparison.Ordinal))) return e.Text;
        return elements[0].Text;
    }

    /// <summary>Decodes one property value per its attribute-table type AND flags, following the two
    /// published references (Khatri's spotlight_parser, libyal dtformats), which agree with each other.
    /// The flags bit 0x02 is real: it turns a numeric or date value into a counted list, and is a
    /// no-op for strings, which is why an earlier test that probed it on <c>kMDItemDisplayName</c> (a
    /// string) wrongly concluded it meant nothing.
    ///
    /// Types: 0x00/0x02 one varint; 0x06 one varint, multi two; 0x07 one varint, multi a varint n then
    /// n&gt;&gt;3 varints; 0x08 one varint, multi four; 0x09 float32 (multi: byte-count varint, count/4);
    /// 0x0A float64 (multi: byte-count varint, count/8); 0x0C Cocoa date (multi: byte-count, count/8);
    /// 0x0B length-prefixed NUL-separated strings; 0x0E blob; 0x0F category reference chosen by flags.
    ///
    /// Failure to decode stops this one record's property loop; it never fabricates a value. The caller catches range/overflow exceptions from hostile lengths.</summary>
    private const int MaxListValues = 4096; // a hostile count must not allocate or loop unbounded

    private static bool TryReadVarints(byte[] block, int start, int bodyEnd, int count, out string value, out int consumed)
    {
        value = ""; consumed = 0;
        var parts = new string[count];
        for (int i = 0; i < count; i++)
        {
            if (!TryReadVarint(block, start + consumed, bodyEnd, out ulong v, out int n)) return false;
            consumed += n;
            parts[i] = v.ToString();
        }
        value = string.Join(" | ", parts);
        return true;
    }

    private static bool TryDecodeValue(
        byte[] block, int valStart, int bodyEnd, AttributeInfo attr, IReadOnlyDictionary<long, string> catTable,
        IndexTables? indexes, out string? value, out int consumed)
    {
        value = null;
        consumed = -1;
        bool multi = (attr.Flags & 0x02) != 0;
        switch (attr.ValueType)
        {
            // Every small/integral type is varint-encoded. Leaving 0x00/0x01/0x03/0x04/0x05 unhandled made the whole record abort the moment one appeared, which on the real volume store is most of them.
            case 0x00: case 0x01: case 0x02: case 0x03: case 0x04: case 0x05:
                if (!TryReadVarint(block, valStart, bodyEnd, out ulong num, out consumed)) return false;
                value = num.ToString();
                return true;
            case 0x06:
                return TryReadVarints(block, valStart, bodyEnd, multi ? 2 : 1, out value!, out consumed);
            case 0x07:
            {
                if (!multi)
                {
                    if (!TryReadVarint(block, valStart, bodyEnd, out ulong n7, out consumed)) return false;
                    value = ((long)n7).ToString();
                    return true;
                }
                if (!TryReadVarint(block, valStart, bodyEnd, out ulong header, out int hb)) return false;
                ulong cnt = header >> 3;
                if (cnt > MaxListValues) return false;
                if (!TryReadVarints(block, valStart + hb, bodyEnd, (int)cnt, out var list, out int lb)) return false;
                value = list; consumed = hb + lb;
                return true;
            }
            case 0x08: // four varints when multi-valued, else one: NOT a float (an earlier build read a 4-byte float here and desynced every record carrying one)
                return TryReadVarints(block, valStart, bodyEnd, multi ? 4 : 1, out value!, out consumed);
            case 0x09: // float32
                return TryDecodeFixedWidth(block, valStart, bodyEnd, 4, multi, out value, out consumed,
                    (b, o) => BinaryPrimitives.ReadSingleLittleEndian(b.AsSpan(o, 4)).ToString("G9", System.Globalization.CultureInfo.InvariantCulture));
            case 0x0A: // float64
                return TryDecodeFixedWidth(block, valStart, bodyEnd, 8, multi, out value, out consumed,
                    (b, o) => BinaryPrimitives.ReadDoubleLittleEndian(b.AsSpan(o, 8)).ToString("G17", System.Globalization.CultureInfo.InvariantCulture));
            // An 8-byte little-endian double in Mac-absolute seconds, NOT a varint: hand-decoded off the real volume store, where 17 80 58 a3 5c 16 c8 41 is a 2026 date. Multi-valued (kMDItemUsedDates) is a byte-count varint then that many dates.
            case 0x0C:
                return TryDecodeFixedWidth(block, valStart, bodyEnd, 8, multi, out value, out consumed,
                    (b, o) => Common.BrowserSqliteAcquisition.FromMacAbsoluteTime(BinaryPrimitives.ReadDoubleLittleEndian(b.AsSpan(o, 8)))?.ToString("O") ?? "");
            case 0x0B: // string, varint length + UTF8 — proven (Help Viewer titles/keywords/descriptions AND real volume-store filenames/whereFroms)
            case 0x0E: // blob, varint length + raw bytes — same framing as string, content kept as a printable-run preview
                if (!TryReadVarint(block, valStart, bodyEnd, out ulong slen, out int snb)) return false;
                if (slen > 1_000_000) return false; // guard an absurd declared length
                // A binary-only blob (flags 0x80) declares a length ONE BYTE LONGER than the bytes that follow it (Khatri: "len is one byte less"). Consuming the declared length put every later property of the record one byte out; the decrement comes BEFORE the bounds check or a blob that is the last property fails it.
                if (attr.ValueType == 0x0E && (attr.Flags & 0x80) != 0)
                {
                    if (slen == 0) return false;
                    slen--;
                }
                if (valStart + snb + (int)slen > bodyEnd) return false; // OOB declared length
                consumed = snb + (int)slen;
                value = attr.ValueType == 0x0B
                    ? ((attr.Flags & 3) == 3
                        ? DecodeLocalizedStringRegion(block, valStart + snb, (int)slen)
                        : DecodeStringRegion(block, valStart + snb, (int)slen))
                    : DecodeBlobRegion(block, valStart + snb, (int)slen);
                return true;
            case 0x0F:
                return TryDecodeCategory(block, valStart, bodyEnd, attr, catTable, indexes, out value, out consumed);
            default:
                return false; // unrecognized value type — stop this record's property loop, don't guess a width
        }
    }

    private static bool TryDecodeFixedWidth(
        byte[] block, int valStart, int bodyEnd, int width, bool multi, out string? value, out int consumed,
        Func<byte[], int, string> render)
    {
        value = null; consumed = -1;
        if (!multi)
        {
            if (valStart + width > bodyEnd) return false;
            consumed = width; value = render(block, valStart);
            return true;
        }
        if (!TryReadVarint(block, valStart, bodyEnd, out ulong byteCount, out int hb)) return false;
        ulong n = byteCount / (ulong)width;
        if (n > MaxListValues || valStart + hb + (long)n * width > bodyEnd) return false;
        var parts = new List<string>((int)n);
        for (int i = 0; i < (int)n; i++) { var r = render(block, valStart + hb + i * width); if (r.Length > 0) parts.Add(r); }
        consumed = hb + (int)n * width; value = string.Join(" | ", parts);
        return true;
    }

    /// <summary>Picks one Kind from a dbStr-5 list of translations: the "en" entry, else the first "en_*"/"en-*", else the first resolvable entry. The leading empty-suffix and "Base" entries hold the unlocalized key (NSStringPboardType), so first-wins alone is wrong.</summary>
    private static string PickKind(int[] ids, IReadOnlyDictionary<long, string> catTable)
    {
        string? firstAny = null, enRegional = null;
        foreach (var id in ids)
        {
            if (id < 0 || !catTable.TryGetValue(id, out var cat)) continue;
            int m = cat.IndexOf(LocalizationMarker, StringComparison.Ordinal);
            var text = m < 0 ? cat : cat[..m];
            firstAny ??= text;
            if (m < 0 || text.Length == 0) continue;
            var lang = cat[(m + LocalizationMarker.Length)..];
            if (lang == "en") return text;
            if (enRegional is null && (lang.StartsWith("en_", StringComparison.Ordinal) || lang.StartsWith("en-", StringComparison.Ordinal))) enRegional = text;
        }
        return enRegional ?? firstAny ?? "";
    }

    /// <summary>Type 0x0F. The attribute's flags choose the table: <c>flags &amp; 3 == 3</c> resolves through dbStr-5 to the first localized string (Kind); <c>flags &amp; 2</c> through dbStr-4 to a LIST of categories (the content-type tree); anything else is a direct category lookup. Resolving all three through the category table, as an earlier build did, returned an index id as if it were a category id, which made Kind a pure function of content type. The signed value -16777217 (0xFEFFFFFF) is Spotlight's explicit "empty".</summary>
    private static bool TryDecodeCategory(
        byte[] block, int valStart, int bodyEnd, AttributeInfo attr, IReadOnlyDictionary<long, string> catTable,
        IndexTables? indexes, out string? value, out int consumed)
    {
        value = null;
        if (!TryReadVarint(block, valStart, bodyEnd, out ulong raw, out consumed)) return false;
        // The signed value -16777217 is Spotlight's "empty", in its 32-bit form and in its sign-extended 64-bit form.
        if (raw == 0xFEFFFFFFUL || unchecked((long)raw) == -16777217L) { value = ""; return true; }
        if (raw > uint.MaxValue) { value = $"category#{raw}"; return true; } // does not fit the 32-bit reference space — report, don't guess
        int idx = unchecked((int)(uint)raw);
        if (idx < 0) { value = $"category#{raw}"; return true; }

        // The flags choose the table. A missing table yields no value: falling through to the direct lookup would read an index id as a category id.
        if ((attr.Flags & 3) == 3)
        {
            if (indexes?.KindIndex is not { } kinds) { value = null; return true; }
            if (indexes.KindCache.TryGetValue(idx, out var cachedKind)) { value = cachedKind; return true; }
            value = "";
            if (kinds.TryGetValue(idx, out var ids)) value = PickKind(ids, catTable);
            if (indexes.KindCache.Count < MaxCacheEntries) indexes.KindCache[idx] = value;
            return true;
        }
        if ((attr.Flags & 2) != 0)
        {
            if (indexes?.TreeIndex is not { } trees) { value = null; return true; }
            if (indexes.TreeCache.TryGetValue(idx, out var cachedTree)) { value = cachedTree; return true; }
            var names = new List<string>();
            int chars = 0; bool cut = false;
            if (trees.TryGetValue(idx, out var ids))
                foreach (var id in ids)
                    if (id >= 0 && catTable.TryGetValue(id, out var cat))
                    {
                        if (names.Count >= MaxTreeNames || chars + cat.Length > MaxTreeChars) { cut = true; break; } // bounded join, marked below
                        names.Add(cat); chars += cat.Length + 3;
                    }
            value = string.Join(" | ", names) + (cut ? " | (list truncated)" : "");
            if (indexes.TreeCache.Count < MaxCacheEntries) indexes.TreeCache[idx] = value;
            return true;
        }
        value = catTable.TryGetValue(idx, out var direct) ? direct : $"category#{raw}";
        return true;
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
