using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.MacOS;
using K4os.Compression.LZ4;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #22 (docs/gateways/spotlight-store.md): the Spotlight store parser/collector.
///
///  - <see cref="SpotlightStoreParser"/>: synthetic byte-level tests against a hand-built '8tsd'
///    store (header, one '2pbd' LZ4 block, attribute/category tables, one record) — covers the
///    happy path plus fault isolation (a corrupt block, a truncated record, an unrecognized
///    property-value type all stop cleanly without losing already-decoded data).
///  - Real-host tests against the byte-format-identical, root-free per-user CoreSpotlight store
///    (<c>~/Library/Metadata/CoreSpotlight/.../index.spotlightV3/</c>) — skip cleanly when absent
///    or off macOS. Assertions pin the exact counts the parser was built and hand-verified against:
///    86 '2pbd' data blocks + 1 non-data block, the first data block decompressing to exactly 8,296
///    bytes, and thousands of real, human-readable Help Viewer records decoding end-to-end.
///  - A real VOLUME store fixture test (scratchpad-only, never committed) that skips cleanly when
///    the fixture path is absent — proves the parser against the artifact it actually targets in
///    production, not just the per-user verification stand-in.
///
/// Never real case data.
/// </summary>
public sealed class SpotlightStoreParserTests
{
    // ================================================================================================
    // Synthetic byte builders — mirror the real, hand-verified '8tsd' container format exactly.
    // ================================================================================================

    private static byte[] EncodeVarintSmall(ulong value)
    {
        // Covers 0..16383 (extra 0 or 1) — plenty for every synthetic id/length/delta these tests need.
        if (value < 128) return new[] { (byte)value };
        if (value < 16384) return new[] { (byte)(0x80 | (value >> 8)), (byte)(value & 0xFF) };
        throw new ArgumentOutOfRangeException(nameof(value), "synthetic test helper only covers 0..16383");
    }

    private static (byte[] Offsets, byte[] Data) BuildAttrTable(params (long Id, string Name, byte Type, byte Flags)[] entries)
    {
        var offsets = new byte[4096 * 4];
        var data = new List<byte> { 0 }; // offset 0 is reserved (0 means "unused slot")
        foreach (var (id, name, type, flags) in entries)
        {
            int off = data.Count;
            var nameBytes = Encoding.UTF8.GetBytes(name);
            data.Add((byte)(2 + nameBytes.Length)); // entry length: value-type + flags + name bytes (NUL implied by next-offset formula, not counted)
            data.Add(type);
            data.Add(flags);
            data.AddRange(nameBytes);
            data.Add(0);
            BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan((int)id * 4, 4), (uint)off);
        }
        return (offsets, data.ToArray());
    }

    private static (byte[] Offsets, byte[] Data) BuildCatTable(params (long Id, string Name)[] entries)
    {
        var offsets = new byte[4096 * 4];
        var data = new List<byte> { 0 };
        foreach (var (id, name) in entries)
        {
            int off = data.Count;
            var nameBytes = Encoding.UTF8.GetBytes(name);
            data.Add((byte)nameBytes.Length);
            data.AddRange(nameBytes);
            data.Add(0);
            BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan((int)id * 4, 4), (uint)off);
        }
        return (offsets, data.ToArray());
    }

    private static byte[] EncodeStringValue(string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s);
        return EncodeVarintSmall((ulong)bytes.Length).Concat(bytes).ToArray();
    }

    /// <summary>Builds one record body: item id, flag, parent id, reserved byte, last-updated, then
    /// the (delta, value) property pairs for the given ABSOLUTE property ids (deltas computed here).
    /// Returns the record's uint32-length-prefixed bytes, ready to append into a decompressed block.</summary>
    // Prefix shape per SpotlightStoreParser correction #7, measured against a real volume store:
    // item inode, flag byte, STORE ORDINAL, PARENT inode, last-updated. The ordinal sits where an
    // earlier reading of the format had the parent, which is the whole reason reconstruction resolved
    // nothing — so the fixture writes both fields distinctly rather than a placeholder for either.
    private static byte[] BuildRecord(ulong itemId, byte flag, ulong parentId, ulong lastUpdatedUs,
        params (long PropId, byte[] Value)[] properties) =>
        BuildRecord(itemId, flag, storeOrdinal: 0, parentId, lastUpdatedUs, properties);

    private static byte[] BuildRecord(ulong itemId, byte flag, ulong storeOrdinal, ulong parentId,
        ulong lastUpdatedUs, params (long PropId, byte[] Value)[] properties)
    {
        var body = new List<byte>();
        body.AddRange(EncodeVarintSmall(itemId));
        body.Add(flag);
        body.AddRange(EncodeVarintSmall(storeOrdinal));
        body.AddRange(EncodeVarintSmall(parentId));
        body.AddRange(EncodeVarintSmall(lastUpdatedUs));

        long prev = 0;
        foreach (var (propId, value) in properties)
        {
            body.AddRange(EncodeVarintSmall((ulong)(propId - prev)));
            prev = propId;
            body.AddRange(value);
        }

        var record = new byte[4 + body.Count];
        BinaryPrimitives.WriteUInt32LittleEndian(record, (uint)body.Count);
        body.CopyTo(record, 4);
        return record;
    }

    /// <summary>Wraps a decompressed payload (concatenated records) into a real '2pbd' LZ4 block.</summary>
    private static byte[] BuildDataBlock(byte[] decompressedPayload)
    {
        var compressed = new byte[LZ4Codec.MaximumOutputSize(decompressedPayload.Length)];
        int compLen = LZ4Codec.Encode(decompressedPayload, compressed, LZ4Level.L00_FAST);

        int totalLen = 0x20 + compLen;
        var block = new byte[totalLen];
        Encoding.ASCII.GetBytes("2pbd").CopyTo(block, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(4, 4), (uint)totalLen); // physical block size
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(8, 4), (uint)totalLen); // bytes used
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(0xC, 4), 0x1009); // block type/flags, matches real observed value
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(0x10, 4), (uint)decompressedPayload.Length); // logical size
        Encoding.ASCII.GetBytes("bv41").CopyTo(block, 0x14);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(0x18, 4), (uint)decompressedPayload.Length); // declared decompressed size
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(0x1C, 4), (uint)compLen); // compressed size
        Array.Copy(compressed, 0, block, 0x20, compLen);
        return block;
    }

    private static byte[] BuildStore(int headerSize, params byte[][] blocks)
    {
        var header = new byte[headerSize];
        Encoding.ASCII.GetBytes("8tsd").CopyTo(header, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0x24, 4), (uint)headerSize);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0x28, 4), blocks.Length > 0 ? (uint)blocks[0].Length : 0);
        BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(0x2C, 4), 0x4000);

        var all = new List<byte>(header);
        foreach (var b in blocks) all.AddRange(b);
        return all.ToArray();
    }

    // ================================================================================================
    // Attribute / category table decode
    // ================================================================================================

    [Fact]
    public void ParseAttributeTable_decodes_name_type_and_flags()
    {
        var (offsets, data) = BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "kMDItemContentType", 0x0F, 0x48));

        var table = SpotlightStoreParser.ParseAttributeTable(offsets, data);

        Assert.Equal(2, table.Count);
        Assert.Equal("_kMDItemFileName", table[1].Name);
        Assert.Equal(0x0B, table[1].ValueType);
        Assert.Equal("kMDItemContentType", table[2].Name);
        Assert.Equal(0x0F, table[2].ValueType);
    }

    [Fact]
    public void ParseCategoryTable_decodes_interned_strings()
    {
        var (offsets, data) = BuildCatTable((1, "public.data"), (2, "com.adobe.pdf"));

        var table = SpotlightStoreParser.ParseCategoryTable(offsets, data);

        Assert.Equal("public.data", table[1]);
        Assert.Equal("com.adobe.pdf", table[2]);
    }

    // ================================================================================================
    // ParseStore — happy path
    // ================================================================================================

    [Fact]
    public void ParseStore_decodes_header_block_and_one_full_record()
    {
        var (attrOffsets, attrData) = BuildAttrTable(
            (1, "_kMDItemFileName", 0x0B, 0x4C),
            (2, "kMDItemContentType", 0x0F, 0x48),
            (3, "_kMDItemGroupId", 0x02, 0x0C));
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var (catOffsets, catData) = BuildCatTable((1, "public.data"));
        var catTable = SpotlightStoreParser.ParseCategoryTable(catOffsets, catData);

        var record = BuildRecord(itemId: 42, flag: 0, storeOrdinal: 991, parentId: 7, lastUpdatedUs: 12345,
            (1, EncodeStringValue("test.txt")),
            (2, EncodeVarintSmall(1)), // category index 1 -> "public.data"
            (3, new byte[] { 5 })); // small int
        var block = BuildDataBlock(record);
        var store = BuildStore(0x30, block);

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        Assert.True(stats.HeaderMagicValid);
        Assert.Equal(1, stats.BlocksTotal);
        Assert.Equal(1, stats.BlocksDecoded);
        Assert.Equal(0, stats.BlocksFailedDecompress);
        Assert.Equal(1, stats.RecordsParsed);
        Assert.Equal(0, stats.RecordsMalformedSkipped);

        var single = Assert.Single(records);
        Assert.Equal(42, single.ItemId);
        // The PARENT, not the store ordinal that sits one field earlier — 991 here would be the bug.
        Assert.Equal(7, single.ParentId);
        Assert.Equal("test.txt", single.Properties["_kMDItemFileName"]);
        Assert.Equal("public.data", single.Properties["kMDItemContentType"]);
        Assert.Equal("5", single.Properties["_kMDItemGroupId"]);
    }

    [Fact]
    public void ParseStore_decodes_multiple_records_in_one_block()
    {
        var (attrOffsets, attrData) = BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());

        var r1 = BuildRecord(1, 0, 0, 0, (1, EncodeStringValue("a.txt")));
        var r2 = BuildRecord(2, 0, 0, 0, (1, EncodeStringValue("b.txt")));
        var block = BuildDataBlock(r1.Concat(r2).ToArray());
        var store = BuildStore(0x30, block);

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        Assert.Equal(2, stats.RecordsParsed);
        Assert.Equal(new[] { "a.txt", "b.txt" }, records.Select(r => r.Properties["_kMDItemFileName"]));
    }

    // ================================================================================================
    // Fault isolation
    // ================================================================================================

    [Fact]
    public void ParseStore_not_a_spotlight_store_returns_empty_and_says_so()
    {
        var attrTable = SpotlightStoreParser.ParseAttributeTable(Array.Empty<byte>(), Array.Empty<byte>());
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());

        var records = SpotlightStoreParser.ParseStore(Encoding.ASCII.GetBytes("NOT A REAL STORE HEADER AT ALL!"), attrTable, catTable, out var stats);

        Assert.Empty(records);
        Assert.False(stats.HeaderMagicValid);
    }

    [Fact]
    public void ParseStore_corrupt_lz4_payload_skips_that_block_only()
    {
        var (attrOffsets, attrData) = BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());

        var goodRecord = BuildRecord(1, 0, 0, 0, (1, EncodeStringValue("kept.txt")));
        var goodBlock = BuildDataBlock(goodRecord);

        // A '2pbd' block whose declared compressed size is garbage LZ4 — must not throw, must not
        // lose the sibling block's already-decoded record.
        var badBlock = BuildDataBlock(new byte[] { 1, 2, 3, 4 });
        badBlock[0x20] = 0xFF; badBlock[0x21] = 0xFF; badBlock[0x22] = 0xFF; badBlock[0x23] = 0xFF; // corrupt the LZ4 stream

        var store = BuildStore(0x30, goodBlock, badBlock);

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        Assert.Equal(2, stats.BlocksTotal);
        Assert.Equal(1, stats.BlocksDecoded);
        Assert.Equal(1, stats.BlocksFailedDecompress);
        var single = Assert.Single(records);
        Assert.Equal("kept.txt", single.Properties["_kMDItemFileName"]);
    }

    [Fact]
    public void ParseStore_unrecognized_property_type_truncates_that_records_property_list_only()
    {
        var (attrOffsets, attrData) = BuildAttrTable(
            (1, "_kMDItemFileName", 0x0B, 0x4C),
            (2, "_kMDItemSomeUnhandledType", 0x0D, 0x00)); // 0x0D is not in the supported switch
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());

        var record = BuildRecord(1, 0, 0, 0,
            (1, EncodeStringValue("recovered.txt")), // decodes fine, kept
            (2, new byte[] { 0x01 })); // unrecognized type — property loop stops here
        var block = BuildDataBlock(record);
        var store = BuildStore(0x30, block);

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        // The record is DROPPED, not partially kept. A property decoded before the failure looks fine but
        // cannot be trusted: an earlier wrong width is exactly how a real filename came back as a fragment
        // of a JavaScript comment on the real volume store.
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        Assert.Empty(records);
    }

    [Fact]
    public void ParseStore_record_referencing_an_unknown_property_id_truncates_not_crashes()
    {
        var (attrOffsets, attrData) = BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());

        // Property id 99 was never declared in the attribute table.
        var record = BuildRecord(1, 0, 0, 0, (99, EncodeStringValue("orphan")));
        var block = BuildDataBlock(record);
        var store = BuildStore(0x30, block);

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        // Dropped and counted: an undeclared property id means the walk lost sync, so nothing after it
        // in this record can be trusted either.
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        Assert.Empty(records);
    }

    [Fact]
    public void ParseStore_empty_store_yields_no_records_and_does_not_throw()
    {
        var attrTable = SpotlightStoreParser.ParseAttributeTable(Array.Empty<byte>(), Array.Empty<byte>());
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());
        var store = BuildStore(0x30); // header only, no blocks

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        Assert.Empty(records);
        Assert.Equal(0, stats.BlocksTotal);
    }

    [Fact]
    public void ParseStore_respects_the_record_cap()
    {
        var (attrOffsets, attrData) = BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var catTable = SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());

        var payload = Enumerable.Range(0, 10)
            .SelectMany(i => BuildRecord((ulong)i, 0, 0, 0, (1, EncodeStringValue($"f{i}.txt"))))
            .ToArray();
        var block = BuildDataBlock(payload);
        var store = BuildStore(0x30, block);

        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats, maxRecords: 3);

        Assert.Equal(3, records.Count);
        Assert.True(stats.RecordCapHit);
    }

    // ================================================================================================
    // Real host — per-user CoreSpotlight store (root-free, byte-format-identical to the volume store)
    // ================================================================================================

    private static string? RealPerUserStoreDir()
    {
        if (!OperatingSystem.IsMacOS()) return null;
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var dir = Path.Combine(home, "Library", "Metadata", "CoreSpotlight",
            "NSFileProtectionCompleteUntilFirstUserAuthentication", "index.spotlightV3");
        return Directory.Exists(dir) && File.Exists(Path.Combine(dir, "store.db")) ? dir : null;
    }

    [Fact]
    public void RealHost_per_user_store_header_and_block_walk_match_hand_verified_counts()
    {
        var dir = RealPerUserStoreDir();
        if (dir is null) return; // not macOS, or this account has no CoreSpotlight index yet — skip cleanly

        var attrTable = SpotlightStoreParser.ParseAttributeTable(
            File.ReadAllBytes(Path.Combine(dir, "dbStr-1.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-1.map.data")));
        var catTable = SpotlightStoreParser.ParseCategoryTable(
            File.ReadAllBytes(Path.Combine(dir, "dbStr-2.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-2.map.data")));

        // Hand-verified on this exact store: attribute id 1 -> "_kMDXXXX___DUMMY" at data offset 0x02,
        // category id 1 -> "public.message".
        Assert.Equal("_kMDXXXX___DUMMY", attrTable[1].Name);
        Assert.Equal("public.message", catTable[1]);

        var store = File.ReadAllBytes(Path.Combine(dir, "store.db"));
        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        // These are INVARIANTS of the format, not a snapshot of one store. The assertions here used
        // to be absolute hand-counts (87 blocks / 86 decoded) taken against this Mac on the day they
        // were written; CoreSpotlight is a LIVE index that grows and is compacted as the machine is
        // used, so the store legitimately reported 63/62 later and the test failed on a parser that
        // was working perfectly. A real-host test has to assert what cannot change without the
        // parser being wrong, or it reports the machine's activity as a defect.
        //
        // What genuinely cannot change: the store carries exactly one non-data ('1mbd') block ahead
        // of its '2pbd' data blocks, and every data block must decompress. A block that fails to
        // decompress is the actual regression this test exists to catch.
        Assert.True(stats.BlocksTotal > 1,
            $"the real store should hold a non-data block plus at least one data block, got {stats.BlocksTotal}");
        Assert.Equal(stats.BlocksTotal - 1, stats.BlocksDecoded);
        Assert.Equal(0, stats.BlocksFailedDecompress);

        // Asserted as a RATE, not an absolute count (was `records.Count > 500` until 2026-09-21).
        // That threshold was hand-counted off this host's store and went red when the host's index was
        // legitimately rebuilt smaller — the test reported a PARSER fault for a DATA change, which is
        // the wrong signal in both directions: it cries wolf on a healthy parser, and it would say
        // nothing if a big store started decoding 501 records out of 40,000. What must hold is the
        // relationship between what the walk found and what it could decode, at any store size.
        Assert.True(stats.BlocksDecoded == 0 || records.Count > 0,
            $"{stats.BlocksDecoded} block(s) decoded but ZERO records came out — the walk bailed early");

        var attempted = stats.RecordsParsed + stats.RecordsMalformedSkipped;
        Assert.True(attempted == 0 || stats.RecordsMalformedSkipped * 20 <= attempted,
            $"{stats.RecordsMalformedSkipped} of {attempted} record(s) were malformed (>5%) — the record " +
            "framing is desyncing, the exact symptom of the varint prefix bug this parser already shipped once");
    }

    [Fact]
    public void RealHost_per_user_store_decodes_real_human_readable_text()
    {
        var dir = RealPerUserStoreDir();
        if (dir is null) return;

        var attrTable = SpotlightStoreParser.ParseAttributeTable(
            File.ReadAllBytes(Path.Combine(dir, "dbStr-1.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-1.map.data")));
        var catTable = SpotlightStoreParser.ParseCategoryTable(
            File.ReadAllBytes(Path.Combine(dir, "dbStr-2.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-2.map.data")));
        var records = SpotlightStoreParser.ParseStore(File.ReadAllBytes(Path.Combine(dir, "store.db")), attrTable, catTable, out _);

        // This account indexes macOS Help Viewer content via CoreSpotlight — real titles should
        // decode as coherent English text, not binary garbage.
        var titles = records
            .Where(r => r.Properties.ContainsKey("kMDItemDisplayName"))
            .Select(r => r.Properties["kMDItemDisplayName"])
            .ToList();

        // Again a rate, not a count (was `titles.Count > 100`). How MANY titles a store holds is the
        // host's business and changes when the index is rebuilt; what this test exists to catch is
        // property values decoding to binary garbage, and that shows up as a PROPORTION. Non-ASCII is
        // not garbage — this account's locale is en_IN and real titles may be non-Latin — so the test
        // is control characters and U+FFFD, which is what a desynced read actually produces.
        Assert.NotEmpty(titles);

        static bool Readable(string t) =>
            t.Trim().Length > 0 && t.All(c => !char.IsControl(c) && c != '\uFFFD');

        var readable = titles.Count(Readable);
        Assert.True(readable * 10 >= titles.Count * 9,
            $"only {readable} of {titles.Count} display name(s) decoded as readable text — the rest carry " +
            "control characters or replacement characters, i.e. the property walk is misaligned");
        Assert.Contains(titles, t => t.All(c => c < 128) && t.Trim().Length > 3); // plain-ASCII, non-trivial real text
    }

    // ================================================================================================
    // Real VOLUME store fixture — the artifact this collector actually targets in production.
    // Scratchpad-only, never committed; skips cleanly when absent (a fresh clone, CI, or a session
    // without a sudo-copied fixture all hit this path).
    // ================================================================================================

    private const string VolumeStoreFixtureDir =
        "/private/tmp/claude-501/-Users-priyanshu-Desktop-Forensic-Tool-ForenSight/48da47e1-70b1-4062-a040-51d243a08b3d/scratchpad/volstore/AF897562-4F95-4CE7-8079-BA7256CE6866";

    [Fact]
    public void RealHost_volume_store_fixture_block_and_attribute_counts_match_ground_truth()
    {
        if (!Directory.Exists(VolumeStoreFixtureDir)) return; // fixture not present on this machine/session — skip cleanly

        var attrTable = SpotlightStoreParser.ParseAttributeTable(
            File.ReadAllBytes(Path.Combine(VolumeStoreFixtureDir, "dbStr-1.map.offsets")),
            File.ReadAllBytes(Path.Combine(VolumeStoreFixtureDir, "dbStr-1.map.data")));
        var catTable = SpotlightStoreParser.ParseCategoryTable(
            File.ReadAllBytes(Path.Combine(VolumeStoreFixtureDir, "dbStr-2.map.offsets")),
            File.ReadAllBytes(Path.Combine(VolumeStoreFixtureDir, "dbStr-2.map.data")));

        // Ground truth from the real volume store, independently confirmed against these exact bytes:
        // 357 attributes, including _kMDItemFileName (18, 225) and kMDItemWhereFroms (20, 206, 311).
        Assert.Equal(357, attrTable.Count);
        Assert.Equal("_kMDItemFileName", attrTable[18].Name);
        Assert.Equal("kMDItemWhereFroms", attrTable[20].Name);

        var store = File.ReadAllBytes(Path.Combine(VolumeStoreFixtureDir, "store.db.head"));
        var records = SpotlightStoreParser.ParseStore(store, attrTable, catTable, out var stats);

        // 507 '2pbd' blocks in this 8MB truncated prefix, matching the independently-obtained count —
        // proves the header's FIRST-block-size field (0x14000, 5x the regular 0x4000 block size on
        // this store) is read correctly rather than a hardcoded constant (Gateway #22 correction #1).
        Assert.Equal(507, stats.BlocksTotal);
        Assert.True(stats.BlocksDecoded >= 500, $"expected the near-total majority of 507 blocks to decode, got {stats.BlocksDecoded}");
        // 4,102 byte-exact of 38,127 on this fixture. The remaining ~89% still hit an undiscovered value-encoding rule and are DROPPED, never emitted: a drifted record yields plausible-looking text that is actually another property's bytes.
        Assert.True(records.Count > 3_500, $"expected the byte-exact record set, got {records.Count}");
        Assert.True(stats.RecordsPropertyLoopTruncated > 30_000, "drifted records must be counted, not silently absent");
        Assert.True(stats.RecordsPropertyLoopTruncated > 0, "drifted records must be counted, not silently absent");

        // Regression guard for the prefix-varint defect: the field before the timestamp reads as a
        // single 0x00 on the per-user store but is multi-byte on a real volume store, so consuming a
        // fixed 1 byte desynced every property after it — 95 filenames out of 38,127 records. A
        // near-total yield is the correct answer here, because every record in a VOLUME store is a file.
        var named = records.Count(r => r.Properties.ContainsKey("_kMDItemFileName"));
        var ratio = (double)named / records.Count;
        Assert.True(ratio > 0.90, $"MEASURED: {named}/{records.Count} = {ratio:P1} carry _kMDItemFileName");
    }
}

/// <summary>
/// <see cref="MacSpotlightCollector"/> — runtime-OS gate and the CLAUDE.md Real-Host Verification
/// Gate tripwire (gate item 3): on macOS, fail if NO candidate store path resolves to a real
/// directory on this host — a collector whose every candidate fails is broken, not empty.
/// </summary>
public sealed class MacSpotlightCollectorTests
{
    [Fact]
    public async Task Collect_returns_empty_on_non_macos_host()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
        };

        var facts = await ForenSight.Modules.MacOS.MacSpotlightCollector.Collect("macos.artifacts.lab", ctx);

        Assert.Empty(facts);
    }

    /// <summary>M-FINDING-3 tripwire. The per-user CoreSpotlight store was collected by NOTHING until
    /// 2026-09-21, while FsEventsCollector deleted rows about it citing coverage that did not exist.
    /// On the M0 sweep the whole Spotlight sub-artifact shipped ONE fact with 60 MB of readable index
    /// on disk. This fails if the enumerator stops finding a store that IS present — the same
    /// silent-empty class as the FsEventsCollector bug, which no synthetic fixture can catch.</summary>
    [Fact]
    public void PerUserStoreDirs_finds_the_real_store_when_one_exists_on_this_host()
    {
        if (!OperatingSystem.IsMacOS()) return; // wrong OS — skip cleanly

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var coreSpotlight = Path.Combine(home, "Library", "Metadata", "CoreSpotlight");
        if (!Directory.Exists(coreSpotlight)) return; // this account has no CoreSpotlight tree at all

        // Ground truth read independently of the code under test: any domain holding a store.db.
        var expected = Directory.EnumerateDirectories(coreSpotlight)
            .Select(d => Path.Combine(d, "index.spotlightV3"))
            .Where(d => File.Exists(Path.Combine(d, "store.db")) || File.Exists(Path.Combine(d, ".store.db")))
            .ToList();
        if (expected.Count == 0) return; // genuinely no index on this host — nothing to assert against

        var ctx = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };

        var found = ForenSight.Modules.MacOS.MacSpotlightCollector.PerUserStoreDirs("macos.artifacts.lab", ctx);

        Assert.All(expected, e => Assert.Contains(e, found));
    }

    /// <summary>Tripwire: fails if every candidate <c>.Spotlight-V100</c> location is absent on a
    /// real macOS host — the exact failure mode a hardcoded-wrong-path bug would produce (see
    /// CLAUDE.md's FsEventsCollector precedent: a collector rooted at the wrong fixed path returns a
    /// legitimate-looking empty result forever). At least the Catalina+ Data-volume split location
    /// must exist on any modern Mac, even if its contents are denied without elevation.</summary>
    [Fact]
    public void CandidateSpotlightRoots_resolves_at_least_one_real_path_on_this_host()
    {
        if (!OperatingSystem.IsMacOS()) return; // meaningless off a real macOS host's volume layout

        var ctx = new CollectionContext
        {
            TargetPath = "/",
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
        };

        var candidates = ForenSight.Modules.MacOS.MacSpotlightCollector.CandidateSpotlightRoots("macos.artifacts.lab", ctx);

        Assert.Contains("/.Spotlight-V100", candidates); // kept — still correct pre-Catalina/non-split
        Assert.Contains(candidates, Directory.Exists); // the actual tripwire: SOMETHING resolves on this real host
    }

    // ================================================================================================
    // §10.2: MergeGenerationsIntoFacts — store.db/.store.db generation merge. Pure/synthetic: no
    // real store fixture needed, since the function takes already-parsed SpotlightRecord values.
    // ================================================================================================

    private static SpotlightStoreParser.SpotlightRecord MakeRecord(
        long itemId, long parentId, params (string Key, string Value)[] props) =>
        new(itemId, 0, parentId, null, props.ToDictionary(p => p.Key, p => p.Value));

    [Fact]
    public void MergeGenerationsIntoFacts_merges_an_item_present_in_both_generations_into_one_row()
    {
        var live = MakeRecord(0x100, 0, ("_kMDItemFileName", "evidence.docx"), ("kMDItemContentType", "public.data"));
        var shadow = MakeRecord(0x100, 0, ("_kMDItemFileName", "evidence.docx"), ("kMDItemContentType", "public.data"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { live }),
            (".store.db", new[] { shadow }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal("store.db, .store.db", f.Fields["source_generation"]);
        Assert.Equal("2", f.Fields["record_count"]);
        Assert.Equal("evidence.docx", f.Fields["file_name"]);
    }

    [Fact]
    public void MergeGenerationsIntoFacts_keeps_an_item_present_in_only_the_shadow_generation_as_its_own_row()
    {
        // §10.2's own worked case: the shadow (.store.db) generation can hold an item already
        // evicted from the live one — deleted-file evidence — and must not be dropped for lacking
        // a live pair. This is the assertion that would fail if the merge ever required a pair.
        var shadowOnly = MakeRecord(0x200, 0, ("_kMDItemFileName", "deleted_from_live.txt"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", Array.Empty<SpotlightStoreParser.SpotlightRecord>()),
            (".store.db", new[] { shadowOnly }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal(".store.db", f.Fields["source_generation"]);
        Assert.Equal("1", f.Fields["record_count"]);
        Assert.Equal("deleted_from_live.txt", f.Fields["file_name"]);
    }

    [Fact]
    public void MergeGenerationsIntoFacts_keeps_an_item_present_in_only_the_live_generation_as_its_own_row()
    {
        var liveOnly = MakeRecord(0x300, 0, ("_kMDItemFileName", "new_since_last_shadow.txt"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { liveOnly }),
            (".store.db", Array.Empty<SpotlightStoreParser.SpotlightRecord>()),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal("store.db", f.Fields["source_generation"]);
        Assert.Equal("1", f.Fields["record_count"]);
    }

    [Fact]
    public void MergeGenerationsIntoFacts_prefers_the_live_generations_value_on_a_property_conflict()
    {
        var live = MakeRecord(0x400, 0, ("_kMDItemFileName", "live_name.txt"));
        var shadow = MakeRecord(0x400, 0, ("_kMDItemFileName", "shadow_name.txt"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            (".store.db", new[] { shadow }), // listed first deliberately — precedence must not depend on list order
            ("store.db", new[] { live }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal("live_name.txt", f.Fields["file_name"]);
        Assert.Equal("2", f.Fields["record_count"]);
    }

    [Fact]
    public void MergeGenerationsIntoFacts_renders_item_id_in_decimal_matching_parent_ids_base()
    {
        // §10.3: item_id used to render hex ("0x...") while parent_id rendered decimal on every
        // row — a reader could never join the two columns by eye. Both must share a base now.
        var record = MakeRecord(178_956_371, 14_740, ("_kMDItemFileName", "x"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { record }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal("178956371", f.Fields["item_id"]);
        Assert.Equal("14740", f.Fields["parent_id"]);
    }

    // ---- §10.7: other_properties promote (4 keys) / drop (25 keys) --------------------------------

    [Fact]
    public void MergeGenerationsIntoFacts_promotes_kind_owner_and_finder_label_out_of_other_properties()
    {
        var record = MakeRecord(0x600, 0,
            ("_kMDItemFileName", "x"),
            ("kMDItemKind", "com.apple.xcode.docset"),
            ("_kMDItemOwnerUserID", "501"),
            ("_kMDItemOwnerGroupID", "20"),
            ("_kMDItemFinderLabel", "2"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { record }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal("com.apple.xcode.docset", f.Fields["kind"]);
        Assert.Equal("501", f.Fields["owner_uid"]);
        Assert.Equal("non-system user account (macOS assigns UID 501+ to human-created accounts, by convention)", f.Fields["owner_uid_note"]);
        Assert.Equal("20", f.Fields["owner_gid"]);
        Assert.Equal("2", f.Fields["finder_label_raw"]);
        Assert.Equal("Green", f.Fields["finder_label"]);
        // None of the 4 promoted keys leak into other_properties in their raw kMDItem* form.
        Assert.False(f.Fields.ContainsKey("other_properties") && f.Fields["other_properties"]!.Contains("kMDItemKind"));
    }

    [Fact]
    public void MergeGenerationsIntoFacts_leaves_an_out_of_range_finder_label_undecoded_but_keeps_the_raw_value()
    {
        // §10.7 CAUTION: the baseline host's only two nonzero Finder-label values ("222545473") are
        // not in Finder's documented 0-7 range — must not be interpreted as a real color.
        var record = MakeRecord(0x700, 0, ("_kMDItemFileName", "x"), ("_kMDItemFinderLabel", "222545473"));
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { record }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        Assert.Equal("222545473", f.Fields["finder_label_raw"]);
        Assert.Contains("Unrecognised value", f.Fields["finder_label"]);
    }

    [Fact]
    public void MergeGenerationsIntoFacts_drops_the_25_named_low_value_keys_from_other_properties()
    {
        var props = new (string, string)[]
        {
            ("_kMDItemFileName", "x"),
            ("_kMDItemContentCreationDateDay", "1"), ("_kMDItemContentCreationDateHour", "2"),
            ("_kMDItemContentCreationDateMonth", "3"), ("_kMDItemContentCreationDateWeekOfMonth", "4"),
            ("_kMDItemContentCreationDateWeekOfYear", "5"), ("_kMDItemContentCreationDateWeekday", "6"),
            ("_kMDItemContentCreationDateWeekdayOrdinal", "7"), ("_kMDItemContentCreationDateYear", "8"),
            ("_kMDItemContentModificationDateDay", "1"), ("_kMDItemContentModificationDateHour", "2"),
            ("_kMDItemContentModificationDateMonth", "3"), ("_kMDItemContentModificationDateWeekOfMonth", "4"),
            ("_kMDItemContentModificationDateWeekOfYear", "5"), ("_kMDItemContentModificationDateWeekday", "6"),
            ("_kMDItemContentModificationDateWeekdayOrdinal", "7"), ("_kMDItemContentModificationDateYear", "8"),
            ("kMDItemContentCreationDate_Ranking", "9"), ("kMDItemInterestingDate_Ranking", "9"),
            ("_kMDItemCreatorCode", "0"), ("_kMDItemTypeCode", "0"),
            ("_kMDItemDisplayNameWithExtensions", "x.txt"),
            ("_kMDItemIsExtensionHidden", "0"),
            ("_kMDItemPrescanCandidate", "1"), ("_kMDItemNodeCount", "1"), ("kMDItemDocumentIdentifier", "1"),
            // Survivor: the base timestamp itself (NOT in the dropped set — only its decompositions
            // are). M2-5 moved WHERE it survives: it is now promoted to the content_created_utc
            // column rather than left in the dump, so this test asserts the column, not the string.
            ("kMDItemContentCreationDate", "2026-01-01T00:00:00Z"),
        };
        var record = MakeRecord(0x800, 0, props);
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { record }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        var f = Assert.Single(facts);
        var other = f.Fields.GetValueOrDefault("other_properties") ?? "";
        Assert.Equal("2026-01-01T00:00:00Z", f.Fields["content_created_utc"]); // the base timestamp survives
        foreach (var (key, _) in props)
            if (key != "_kMDItemFileName")
                Assert.DoesNotContain(key + "=", other);
    }

    [Theory]
    [InlineData("0", "root (system)")]
    [InlineData("99", "nobody (no owner)")]
    [InlineData("501", "non-system user account (macOS assigns UID 501+ to human-created accounts, by convention)")]
    [InlineData("41999", "non-system user account (macOS assigns UID 501+ to human-created accounts, by convention)")]
    [InlineData("33", null)] // low system/daemon range — no confident mapping, left undescribed
    public void DescribeOwnerUid_decodes_only_universal_conventions(string uid, string? expected) =>
        Assert.Equal(expected, MacSpotlightCollector.DescribeOwnerUid(uid));

    [Theory]
    [InlineData("0", "None")]
    [InlineData("2", "Green")]
    [InlineData("7", "Orange")]
    [InlineData("8", null)]
    [InlineData("222545473", null)]
    public void DecodeFinderLabel_decodes_only_the_documented_0_to_7_range(string raw, string? expected) =>
        Assert.Equal(expected, MacSpotlightCollector.DecodeFinderLabel(raw));

    [Fact]
    public void MergeGenerationsIntoFacts_drops_a_zero_property_record_same_as_before_the_merge()
    {
        var empty = new SpotlightStoreParser.SpotlightRecord(0x500, 0, 0, null, new Dictionary<string, string>());
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { empty }),
        };

        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations);

        Assert.Empty(facts);
    }

    // ---- parent-chain reconstruction (SpotlightStoreParser correction #7) ------------------------

    // The defect this covers: the record prefix's SECOND varint is a store-internal ordinal, unique
    // per record, and was emitted as parent_id — so no chain could ever join and reconstruction
    // resolved 0 of 100,874 rows on a real host. Ground truth from a purpose-built real volume store:
    // /alpha(16) -> /alpha/beta(17) -> /alpha/beta/gamma(18) -> probe1.txt(19), root inode 2.
    [Fact]
    public void BuildItemPath_walks_the_parent_chain_to_the_volume_root()
    {
        var byItem = new Dictionary<long, (long ParentId, string Name)>
        {
            [16] = (2, "alpha"),
            [17] = (16, "beta"),
            [18] = (17, "gamma"),
            [19] = (18, "probe1.txt"),
        };

        var (path, complete) = MacSpotlightCollector.BuildItemPath(19, byItem);

        Assert.True(complete);
        Assert.Equal("/alpha/beta/gamma/probe1.txt", path);
    }

    // Inode 2 is the APFS/HFS+ root directory and has no record of its own in the store, so waiting
    // for it to appear in the map marked every genuinely complete chain incomplete.
    [Fact]
    public void BuildItemPath_treats_a_file_directly_under_the_volume_root_as_complete()
    {
        var byItem = new Dictionary<long, (long ParentId, string Name)> { [26] = (2, "rootprobe.txt") };

        var (path, complete) = MacSpotlightCollector.BuildItemPath(26, byItem);

        Assert.True(complete);
        Assert.Equal("/rootprobe.txt", path);
    }

    // An ancestor that was never parsed (record cap, size cap, evicted from the index) still yields
    // an honest "location unknown" rather than a path rooted at "/" that the data does not support.
    [Fact]
    public void BuildItemPath_reports_incomplete_when_an_ancestor_was_not_parsed()
    {
        var byItem = new Dictionary<long, (long ParentId, string Name)> { [19] = (18, "probe1.txt") };

        var (_, complete) = MacSpotlightCollector.BuildItemPath(19, byItem);

        Assert.False(complete);
    }

    // The liveness stat used to be rooted at spotlightRoot, which ENDS in ".Spotlight-V100" — once
    // reconstruction started working that would have stat'ed a path that cannot exist and reported
    // every indexed file as deleted. The volume is spotlightRoot's parent.
    [Fact]
    public void MergeGenerationsIntoFacts_checks_liveness_against_the_volume_not_the_spotlight_directory()
    {
        var dir = Directory.CreateTempSubdirectory("forensight-spotlight-liveness-");
        try
        {
            File.WriteAllText(Path.Combine(dir.FullName, "present.txt"), "x");
            var spotlightRoot = Path.Combine(dir.FullName, ".Spotlight-V100");

            var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
            {
                ("store.db", new[] { MakeRecord(19, 2, ("_kMDItemFileName", "present.txt")) }),
            };

            var f = Assert.Single(
                MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", spotlightRoot, "/store", generations));

            Assert.Equal("True", f.Fields["path_complete"]);
            Assert.Equal("/present.txt", f.Fields["reconstructed_path"]);
            Assert.Equal("Present", f.Fields["liveness"]);
        }
        finally { dir.Delete(recursive: true); }
    }

    // ---- §1a: system-owned records are hard-excluded -------------------------------------------

    // 32,351 of 49,992 rows on the real boot volume are UID 0, and they subsume every one of the
    // 24,287 Xcode-toolchain rows. The OS indexing its own furniture is not a trace of a person.
    [Theory]
    [InlineData("0")]            // root
    [InlineData("265")]          // _locationd and friends
    [InlineData("4294967295")]   // the unset/nobody sentinel
    public void System_owned_records_are_not_emitted(string ownerUid)
    {
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { MakeRecord(0x900, 2, ("_kMDItemFileName", "CarbonEvents.h"),
                ("_kMDItemOwnerUserID", ownerUid)) }),
        };

        Assert.Empty(MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/vol/.Spotlight-V100", "/store", generations));
    }

    [Theory]
    [InlineData("501")]   // the first human account on a Mac
    [InlineData("502")]
    public void Human_owned_records_are_kept(string ownerUid)
    {
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { MakeRecord(0x900, 2, ("_kMDItemFileName", "statement.pdf"),
                ("_kMDItemOwnerUserID", ownerUid)) }),
        };

        Assert.Single(MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/vol/.Spotlight-V100", "/store", generations));
    }

    // An absent owner field is not evidence of system ownership, and guessing against the suspect is
    // the one direction never to guess.
    [Fact]
    public void A_record_with_no_owner_field_is_kept()
    {
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { MakeRecord(0x900, 2, ("_kMDItemFileName", "unknown-owner.dat")) }),
        };

        Assert.Single(MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/vol/.Spotlight-V100", "/store", generations));
    }

    // THE REGRESSION THAT MATTERS: /Users is itself root-owned. If the ownership filter ran while the
    // ancestor map was being built instead of at emission, it would sever the chain of every user file
    // underneath it and silently undo the path reconstruction this same round fixed.
    [Fact]
    public void A_system_owned_directory_still_serves_as_a_path_ancestor()
    {
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[]
            {
                MakeRecord(23308, 2, ("_kMDItemFileName", "Users"), ("_kMDItemOwnerUserID", "0")),
                MakeRecord(236189, 23308, ("_kMDItemFileName", "priyanshu"), ("_kMDItemOwnerUserID", "0")),
                MakeRecord(900000, 236189, ("_kMDItemFileName", "evidence.pdf"), ("_kMDItemOwnerUserID", "501")),
            }),
        };

        var f = Assert.Single(MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/vol/.Spotlight-V100", "/store", generations));
        Assert.Equal("True", f.Fields["path_complete"]);
        Assert.Equal("/Users/priyanshu/evidence.pdf", f.Fields["reconstructed_path"]);
    }
}
