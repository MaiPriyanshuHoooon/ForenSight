using System.Buffers.Binary;
using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;
using B = ForenSight.Tests.Functional.SpotlightStoreParserTests;
using P = ForenSight.Modules.MacOS.SpotlightStoreParser;

namespace ForenSight.Tests.Functional;

/// <summary>Round-four hostile-input coverage: every vector is synthetic, nothing may throw or hang, and the disclosure counters must be exact.</summary>
public sealed class SpotlightHostileInputTests
{
    // ---- builders ---------------------------------------------------------------------------------

    private static byte[] Cat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();

    /// <summary>Spotlight's leading-ones varint, any magnitude (1, 2, 5 or 9 bytes).</summary>
    private static byte[] V(ulong v)
    {
        if (v < 0x80) return new[] { (byte)v };
        if (v < 0x4000) return new[] { (byte)(0x80 | (v >> 8)), (byte)v };
        if (v < (1UL << 36))
        {
            var o = new List<byte> { (byte)(0xF0 | (v >> 32)) };
            for (int s = 24; s >= 0; s -= 8) o.Add((byte)(v >> s));
            return o.ToArray();
        }
        var big = new List<byte> { 0xFF };
        for (int s = 56; s >= 0; s -= 8) big.Add((byte)(v >> s));
        return big.ToArray();
    }

    private static byte[] Str(string s) => Cat(V((ulong)System.Text.Encoding.UTF8.GetByteCount(s) + 1), System.Text.Encoding.UTF8.GetBytes(s + "\0"));

    /// <summary>Record body: item id, flag, ordinal, parent, last-updated, then raw pre-delta-encoded property bytes.</summary>
    private static byte[] Body(ulong id, ulong parent, params byte[][] tail) =>
        Cat(V(id), new byte[] { 0 }, V(0), V(parent), V(0), Cat(tail));

    private static byte[] Frame(byte[] body) => Cat(BitConverter.GetBytes((uint)body.Length), body);
    private static byte[] Rec(ulong id, ulong parent, params byte[][] tail) => Frame(Body(id, parent, tail));

    // Property ids (all sequential, so every delta is 1).
    private const byte Name = 1, Multi7 = 2, MultiDate = 3, BlobFlag80 = 4, BlobPlain = 5, Text = 6;

    private static (byte[] Offsets, byte[] Data) Attrs() => B.BuildAttrTable(
        (Name, "_kMDItemFileName", 0x0B, 0x4C), (Multi7, "m7", 0x07, 0x4A), (MultiDate, "mdate", 0x0C, 0x4A),
        (BlobFlag80, "blob80", 0x0E, 0xC8), (BlobPlain, "blob", 0x0E, 0x48), (Text, "text", 0x0B, 0x4C));

    private static byte[] Prop(byte delta, byte[] value) => Cat(new[] { delta }, value);

    private static IReadOnlyList<P.SpotlightRecord> Run(byte[] payload, out P.ParseStats stats, Dictionary<long, (long ParentId, string Name)>? anc = null, int max = 1000)
    {
        var (ao, ad) = Attrs();
        var store = B.BuildStore(0x30, B.BuildDataBlock(payload));
        return P.ParseStore(store, P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()),
            out stats, max, null, null, anc);
    }

    // ---- truncated varints -------------------------------------------------------------------------

    [Theory]
    [InlineData(new byte[] { 0xF0 })]                         // id varint promises 4 more bytes
    [InlineData(new byte[] { 0xFF, 1, 2 })]                   // 9-byte varint cut short
    [InlineData(new byte[] { 0x05, 0x00 })]                   // ends right after the flag byte
    [InlineData(new byte[] { 0x05, 0x00, 0x00 })]             // ends after the ordinal
    [InlineData(new byte[] { 0x05, 0x00, 0x00, 0x02 })]       // ends after the parent
    public void A_record_cut_inside_its_fixed_prefix_is_malformed_and_never_walked(byte[] body)
    {
        var records = Run(Frame(body), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsMalformedSkipped);
        Assert.Equal(0, stats.RecordsWalked);
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
    }

    [Fact]
    public void A_truncated_property_id_varint_drops_the_row_but_keeps_the_name_for_the_path_map()
    {
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = Run(Rec(10, 2, Prop(Name, Str("keep")), new byte[] { 0xF0 }), out var stats, anc);
        Assert.Empty(records);
        Assert.Equal((1, 1, 0, 1), (stats.RecordsWalked, stats.RecordsPropertyLoopTruncated, stats.RecordsMalformedSkipped, stats.AncestorsRecorded));
        Assert.Equal(1, stats.TruncationCauses!["(property id ran past the record end)"]);
        var kept = anc.Single();
        Assert.Equal(("keep", 10L, 2L), (kept.Value.Name, kept.Key, kept.Value.ParentId));
    }

    [Fact]
    public void A_truncated_value_varint_is_attributed_to_its_attribute()
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(1, new byte[] { 0xF0 })), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        Assert.Equal(1, stats.TruncationCauses!.Single(k => k.Key.StartsWith("m7 (type 0x07")).Value);
    }

    // ---- oversized lengths -------------------------------------------------------------------------

    [Theory]
    [InlineData(1_000_001UL)]                // just over the string cap
    [InlineData(ulong.MaxValue)]             // 9-byte varint, would wrap an int cast
    [InlineData(0x7FFFFFFFUL)]
    public void An_oversized_string_length_stops_the_record_without_reading_out_of_bounds(ulong declared)
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(5, Cat(V(declared), new byte[] { 0x41, 0x42 }))), out var stats);
        Assert.Empty(records);
        Assert.Equal((1, 1), (stats.RecordsWalked, stats.RecordsPropertyLoopTruncated));
    }

    [Fact]
    public void A_flagged_blob_that_declares_zero_bytes_cannot_be_shortened_and_stops_the_record()
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(3, V(0))), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
    }

    [Fact]
    public void A_hostile_record_length_ends_the_block_walk_and_keeps_what_was_already_read()
    {
        var good = Rec(10, 2, Prop(Name, Str("a")));
        foreach (var bad in new[] { 0xFFFFFFFFu, 0x80000000u, 0x7FFFFFFFu })
        {
            var records = Run(Cat(good, BitConverter.GetBytes(bad), Rec(11, 2, Prop(Name, Str("b")))), out var stats);
            Assert.Equal("a", Assert.Single(records).Properties["_kMDItemFileName"]);
            Assert.Equal((1, 0), (stats.RecordsWalked, stats.RecordsMalformedSkipped));
        }
    }

    [Fact]
    public void A_zero_length_record_ends_the_block_walk_without_hanging()
    {
        // ponytail: records after the zero length are lost and NOT counted anywhere (reported as a disclosure gap).
        var records = Run(Cat(Rec(10, 2, Prop(Name, Str("a"))), new byte[4], Rec(11, 2, Prop(Name, Str("b")))), out var stats);
        Assert.Single(records);
        Assert.Equal(1, stats.RecordsWalked);
    }

    // ---- multi-value count overflow ----------------------------------------------------------------

    [Theory]
    [InlineData(4096, true)]
    [InlineData(4097, false)]
    public void A_counted_varint_list_is_bounded_at_4096_values(int count, bool decodes)
    {
        var value = Cat(V((ulong)count << 3), Enumerable.Repeat((byte)1, count).ToArray());
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(1, value)), out var stats);
        if (decodes)
        {
            Assert.Equal(count, Assert.Single(records).Properties["m7"].Split(" | ").Length);
            Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        }
        else
        {
            Assert.Empty(records);
            Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        }
    }

    [Theory]
    [InlineData(ulong.MaxValue)]             // count shifts to 2^61
    [InlineData(1UL << 40)]
    public void A_count_header_far_beyond_the_record_is_rejected_not_allocated(ulong header)
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(1, V(header))), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
    }

    [Fact]
    public void A_count_that_promises_more_values_than_the_record_holds_is_truncated()
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(1, Cat(V(5 << 3), V(1), V(2)))), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
    }

    [Theory]
    [InlineData(ulong.MaxValue)]             // byte-count overflows any bound
    [InlineData(8UL * 4097)]                 // 4,097 dates
    [InlineData(8UL * 3)]                    // 3 dates promised, none present
    public void A_multi_date_byte_count_that_does_not_fit_is_truncated(ulong byteCount)
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(2, V(byteCount))), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
    }

    [Fact]
    public void A_zero_byte_multi_date_list_decodes_to_empty_and_keeps_the_next_property_aligned()
    {
        var r = Assert.Single(Run(Rec(10, 2, Prop(Name, Str("n")), Prop(2, V(0)), Prop(3, Str("t"))), out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        Assert.Equal(("", "t"), (r.Properties["mdate"], r.Properties["text"]));
    }

    // ---- 0x0E blob at the very end of the buffer ----------------------------------------------------

    [Fact]
    public void A_plain_blob_ending_exactly_at_the_end_of_the_buffer_decodes()
    {
        var r = Assert.Single(Run(Rec(10, 2, Prop(Name, Str("n")), Prop(4, Cat(V(4), new byte[] { 0x41, 0x42, 0x43, 0x44 }))), out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        Assert.Equal("ABCD", r.Properties["blob"]);
    }

    [Fact]
    public void A_zero_length_blob_at_the_end_of_the_buffer_decodes_to_the_undecoded_marker()
    {
        var r = Assert.Single(Run(Rec(10, 2, Prop(Name, Str("n")), Prop(4, V(0))), out _));
        Assert.StartsWith("(binary value, 0 byte(s)", r.Properties["blob"]);
    }

    [Fact]
    public void A_binary_only_blob_as_the_LAST_property_decodes_per_the_one_byte_short_rule()
    {
        // flags 0x80: declared length is one more than the bytes that follow, so as the last property declared = remaining + 1.
        var r = Assert.Single(Run(Rec(10, 2, Prop(Name, Str("n")), Prop(3, Cat(V(5), new byte[] { 0x41, 0x42, 0x43, 0x44 }))), out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        Assert.Equal("ABCD", r.Properties["blob80"]);
    }

    [Fact]
    public void A_blob_declaring_far_more_than_remains_is_truncated_not_over_read()
    {
        var records = Run(Rec(10, 2, Prop(Name, Str("n")), Prop(4, Cat(V(64), new byte[] { 0x41 }))), out var stats);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
    }

    // ---- exact disclosure counts over a mixed hostile block ----------------------------------------

    [Fact]
    public void Counters_are_exact_over_a_mixed_block_of_good_malformed_and_truncated_records()
    {
        var payload = Cat(
            Rec(10, 2, Prop(Name, Str("ok1"))),                                     // kept
            Frame(new byte[] { 0xF0 }),                                              // malformed
            Rec(11, 10, Prop(Name, Str("t1")), Prop(1, new byte[] { 0xF0 })),        // truncated (m7)
            Rec(12, 10, Prop(Name, Str("t2")), Prop(1, new byte[] { 0xF0 })),        // truncated (m7)
            Rec(13, 10, Prop(Name, Str("t3")), new byte[] { 0xF0 }),                 // truncated (property id)
            Rec(14, 10, Prop(Name, Str("ok2"))));                                    // kept
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = Run(payload, out var stats, anc);
        Assert.Equal(new[] { "ok1", "ok2" }, records.Select(r => r.Properties["_kMDItemFileName"]));
        Assert.Equal((2, 1, 3, 5), (stats.RecordsParsed, stats.RecordsMalformedSkipped, stats.RecordsPropertyLoopTruncated, stats.RecordsWalked));
        Assert.Equal(5, stats.AncestorsRecorded);
        Assert.Equal(5, anc.Count);
        Assert.Equal(3, stats.TruncationCauses!.Values.Sum());
        Assert.Equal(2, stats.TruncationCauses.Single(k => k.Key.StartsWith("m7")).Value);
        Assert.Equal(1, stats.TruncationCauses["(property id ran past the record end)"]);
    }

    [Fact]
    public void Past_the_cap_hostile_records_still_count_exactly_and_still_feed_the_path_map()
    {
        var payload = Cat(Rec(10, 2, Prop(Name, Str("ok"))), Rec(11, 10, Prop(Name, Str("over"))), Frame(new byte[] { 0xF0 }));
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = Run(payload, out var stats, anc, max: 1);
        Assert.Single(records);
        Assert.True(stats.RecordCapHit);
        Assert.Equal((2, 1), (stats.RecordsWalked, stats.RecordsMalformedSkipped));
        Assert.Equal(new[] { "ok", "over" }, anc.Values.Select(a => a.Name));
    }

    // ---- block-level hostility ---------------------------------------------------------------------

    private static byte[] GoodBlock(string name = "x") => B.BuildDataBlock(Rec(10, 2, Prop(Name, Str(name))));

    private static IReadOnlyList<P.SpotlightRecord> RunBlocks(out P.ParseStats stats, params byte[][] blocks)
    {
        var (ao, ad) = Attrs();
        return P.ParseStore(B.BuildStore(0x30, blocks), P.ParseAttributeTable(ao, ad),
            P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out stats);
    }

    [Fact]
    public void Bad_blocks_are_counted_as_failed_and_do_not_stop_the_good_ones()
    {
        var hugeDecomp = GoodBlock(); BinaryPrimitives.WriteUInt32LittleEndian(hugeDecomp.AsSpan(0x18, 4), 0xFFFFFFFFu);
        var hugeComp = GoodBlock(); BinaryPrimitives.WriteUInt32LittleEndian(hugeComp.AsSpan(0x1C, 4), 0xFFFFFFFFu);
        var wrongSize = GoodBlock(); BinaryPrimitives.WriteUInt32LittleEndian(wrongSize.AsSpan(0x18, 4), 7);
        var garbage = GoodBlock(); for (int i = 0x20; i < garbage.Length; i++) garbage[i] = 0xFF;
        var badMagic = GoodBlock(); badMagic[0x14] = (byte)'z';
        var storedOversize = GoodBlock(); "bv4-"u8.CopyTo(storedOversize.AsSpan(0x14)); BinaryPrimitives.WriteUInt32LittleEndian(storedOversize.AsSpan(0x18, 4), 0xFFFFFFF0u);
        var shortBlock = new byte[8]; "2pbd"u8.CopyTo(shortBlock); BinaryPrimitives.WriteUInt32LittleEndian(shortBlock.AsSpan(4, 4), 8);
        var nonData = new byte[16]; "1mbd"u8.CopyTo(nonData); BinaryPrimitives.WriteUInt32LittleEndian(nonData.AsSpan(4, 4), 16);

        var records = RunBlocks(out var stats, GoodBlock("a"), hugeDecomp, hugeComp, wrongSize, garbage, badMagic, storedOversize, shortBlock, nonData, GoodBlock("b"));
        Assert.Equal(new[] { "a", "b" }, records.Select(r => r.Properties["_kMDItemFileName"]));
        Assert.Equal(10, stats.BlocksTotal);
        Assert.Equal(2, stats.BlocksDecoded);
        Assert.Equal(7, stats.BlocksFailedDecompress);
        Assert.Equal(1, stats.BlocksUnrecognizedMagic);
    }

    [Fact]
    public void A_block_size_that_overruns_the_buffer_or_is_zero_stops_the_walk_cleanly()
    {
        var overrun = GoodBlock(); BinaryPrimitives.WriteUInt32LittleEndian(overrun.AsSpan(4, 4), 0xFFFFFFFFu);
        var zero = GoodBlock(); BinaryPrimitives.WriteUInt32LittleEndian(zero.AsSpan(4, 4), 0);
        foreach (var bad in new[] { overrun, zero })
        {
            var records = RunBlocks(out var stats, GoodBlock("a"), bad, GoodBlock("b"));
            Assert.Equal("a", Assert.Single(records).Properties["_kMDItemFileName"]);
            Assert.Equal(1, stats.BlocksTotal);
        }
    }

    [Theory]
    [InlineData(0)]            // zero header size
    [InlineData(0x7FFFFFFF)]   // header larger than the buffer
    public void An_impossible_header_size_fails_closed(uint headerSize)
    {
        var store = B.BuildStore(0x30, GoodBlock());
        BinaryPrimitives.WriteUInt32LittleEndian(store.AsSpan(0x24, 4), headerSize);
        var (ao, ad) = Attrs();
        var records = P.ParseStore(store, P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats);
        Assert.Empty(records);
        Assert.True(stats.HeaderMagicValid);
        Assert.Equal(0, stats.BlocksTotal);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(0x2F)]
    public void A_buffer_shorter_than_the_header_is_not_a_store(int length)
    {
        var (ao, ad) = Attrs();
        var records = P.ParseStore(new byte[length], P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats);
        Assert.Empty(records);
        Assert.False(stats.HeaderMagicValid);
    }

    // ---- missing / hostile dbStr tables ------------------------------------------------------------

    [Fact]
    public void Absent_tables_parse_to_empty_dictionaries()
    {
        Assert.Empty(P.ParseAttributeTable(Array.Empty<byte>(), Array.Empty<byte>()));
        Assert.Empty(P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()));
        Assert.Empty(P.ParseIndexTable(Array.Empty<byte>(), Array.Empty<byte>(), false));
        Assert.Empty(P.ParseIndexTable(new byte[3], new byte[3], true));
    }

    [Fact]
    public void An_empty_attribute_table_drops_every_record_and_counts_each_one_exactly()
    {
        var payload = Cat(Rec(10, 2, Prop(Name, Str("a"))), Rec(11, 2, Prop(Name, Str("b"))), Rec(12, 2, Prop(Name, Str("c"))));
        var store = B.BuildStore(0x30, B.BuildDataBlock(payload));
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = P.ParseStore(store, P.ParseAttributeTable(Array.Empty<byte>(), Array.Empty<byte>()),
            P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats, 100, null, null, anc);
        Assert.Empty(records);
        Assert.Equal((3, 3, 0, 0), (stats.RecordsWalked, stats.RecordsPropertyLoopTruncated, stats.RecordsMalformedSkipped, stats.AncestorsRecorded));
        Assert.Equal(3, stats.TruncationCauses!["(undeclared property id)"]);
        Assert.Empty(anc);
    }

    [Fact]
    public void Attribute_table_offsets_pointing_outside_or_at_the_tail_of_the_data_do_not_throw()
    {
        foreach (var dataLen in new[] { 1, 2, 3, 4, 5 })
            foreach (uint off in new uint[] { 1, 2, 3, 4, 5, 100, uint.MaxValue })
            {
                var offsets = new byte[8]; BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(4, 4), off);
                var ex = Record.Exception(() => P.ParseAttributeTable(offsets, new byte[dataLen]));
                Assert.True(ex is null, $"data length {dataLen}, offset {off}: {ex?.GetType().Name} {ex?.Message}");
            }
    }

    [Fact]
    public void Category_and_index_table_offsets_pointing_outside_the_data_do_not_throw()
    {
        foreach (var dataLen in new[] { 0, 1, 2, 3, 5 })
            foreach (uint off in new uint[] { 1, 2, 4, 100, uint.MaxValue })
            {
                var offsets = new byte[12]; BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(4, 4), off); BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(8, 4), off);
                var ex = Record.Exception(() => { P.ParseCategoryTable(offsets, new byte[dataLen]); P.ParseIndexTable(offsets, new byte[dataLen], false); P.ParseIndexTable(offsets, new byte[dataLen], true); });
                Assert.True(ex is null, $"data length {dataLen}, offset {off}: {ex?.GetType().Name} {ex?.Message}");
            }
    }

    [Fact]
    public void An_index_list_declaring_more_bytes_than_exist_is_clamped_to_the_whole_ids_present()
    {
        var data = new byte[] { 1, 0, 0x7F, V(4000)[0], V(4000)[1], 1, 0, 0, 0, 2, 0, 0, 0, 9 };
        var offsets = new byte[8]; BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(4, 4), 2);
        Assert.Equal(new[] { 1, 2 }, P.ParseIndexTable(offsets, data, false)[1]);
    }

    [Fact]
    public void Kind_and_tree_references_with_no_index_tables_yield_no_value_and_never_a_direct_lookup()
    {
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemKind", 0x0F, 0xC3), (2, "kMDItemContentTypeTree", 0x0F, 0x4A), (3, "kMDItemContentType", 0x0F, 0x48));
        var rec = B.BuildRecord(5, 0, 2, 0, (1, new byte[] { 9 }), (2, new byte[] { 8 }), (3, new byte[] { 7 }));
        var store = B.BuildStore(0x30, B.BuildDataBlock(rec));
        var r = Assert.Single(P.ParseStore(store, P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        // Premise changed (finding 3): a missing dbStr-4/5 table is not a license to read an index id as a category id, so Kind and the tree are absent; the direct content type still shows.
        Assert.DoesNotContain("kMDItemKind", r.Properties.Keys);
        Assert.DoesNotContain("kMDItemContentTypeTree", r.Properties.Keys);
        Assert.Equal("category#7", r.Properties["kMDItemContentType"]);
    }

    [Fact]
    public void A_category_reference_that_does_not_fit_32_bits_is_reported_not_wrapped()
    {
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemContentType", 0x0F, 0x48));
        var rec = B.BuildRecord(5, 0, 2, 0, (1, V(1UL << 33)));
        var r = Assert.Single(P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out _));
        Assert.Equal($"category#{1UL << 33}", r.Properties["kMDItemContentType"]);
    }

    // ---- localized-list Kind pick order ------------------------------------------------------------

    private static string Pick(params string[] elements)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(string.Join("\0", elements) + "\0");
        return P.DecodeLocalizedStringRegion(bytes, 0, bytes.Length);
    }

    private const string M = "\u0016\u0002";

    [Fact]
    public void Kind_prefers_language_en_over_everything()
    {
        Assert.Equal("Plain", Pick("Dokument" + M + "de", "UK" + M + "en_GB", "Plain" + M + "en", "Texte" + M + "fr"));
        Assert.Equal("First", Pick("First" + M + "en", "Second" + M + "en"));
    }

    [Fact]
    public void Kind_falls_back_to_the_first_en_underscore_variant_when_there_is_no_plain_en()
    {
        Assert.Equal("GB", Pick("Dokument" + M + "de", "GB" + M + "en_GB", "AU" + M + "en_AU"));
        Assert.Equal("Only", Pick("Only" + M + "en_US"));
    }

    [Fact]
    public void Kind_falls_back_to_the_first_element_with_text_when_no_english_exists()
    {
        Assert.Equal("Dokument", Pick("Dokument" + M + "de", "Texte" + M + "fr"));
        Assert.Equal("Dokument", Pick(M + "en", "Dokument" + M + "de")); // an empty English element has no text and is skipped
        Assert.Equal("Bare", Pick("Bare", "Texte" + M + "fr"));          // an element with no marker has language ""
    }

    [Fact]
    public void Kind_never_returns_an_internal_pasteboard_name_when_an_english_element_exists()
    {
        Assert.Equal("Folder", Pick("NSStringPboardType" + M, "Folder" + M + "en"));
        Assert.Equal("Folder", Pick("NSStringPboardType", "Folder" + M + "en_GB"));
    }

    [Fact]
    public void Kind_of_an_empty_or_marker_only_region_is_empty()
    {
        Assert.Equal("", Pick());
        Assert.Equal("", Pick(M + "en", M + "de"));
        Assert.Equal("", P.DecodeLocalizedStringRegion(Array.Empty<byte>(), 0, 0));
    }

    [Fact]
    public void Language_matching_is_exact_so_enx_and_an_en_prefix_of_a_longer_code_do_not_win()
    {
        Assert.Equal("de", Pick("de" + M + "de", "enx" + M + "enx", "x" + M + "english"));
        Assert.Equal("Real", Pick("de" + M + "de", "Real" + M + "en_NZ", "enx" + M + "enx"));
    }

    [Fact]
    public void A_localized_list_decodes_through_the_real_value_path_with_the_same_pick_order()
    {
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemKind", 0x0B, 0x83), (2, "_kMDItemFileName", 0x0B, 0x4C));
        var raw = System.Text.Encoding.UTF8.GetBytes("Dokument" + M + "de\0Plain" + M + "en\0");
        var rec = B.BuildRecord(5, 0, 2, 0, (1, Cat(V((ulong)raw.Length), raw)), (2, B.EncodeStringValue("f\0")));
        var r = Assert.Single(P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        Assert.Equal("Plain", r.Properties["kMDItemKind"]);
        Assert.Equal("f", r.Properties["_kMDItemFileName"]);
    }

    [Fact]
    public void A_dbStr5_kind_skips_missing_and_negative_ids_to_the_first_resolvable_one()
    {
        var cats = B.BuildCatTable((3, "Spreadsheet" + M + "en"));
        var offsets = new byte[8]; BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(4, 4), 2);
        var data = Cat(new byte[] { 1, 0, 13 }, V(12), new byte[] { 0 }, BitConverter.GetBytes(-5), BitConverter.GetBytes(99), BitConverter.GetBytes(3));
        var ix = new P.IndexTables(null, P.ParseIndexTable(offsets, data, true));
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemKind", 0x0F, 0xC3));
        var rec = B.BuildRecord(5, 0, 2, 0, (1, new byte[] { 1 }));
        var r = Assert.Single(P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec)), P.ParseAttributeTable(ao, ad),
            P.ParseCategoryTable(cats.Offsets, cats.Data), out _, 10, null, ix));
        Assert.Equal("Spreadsheet", r.Properties["kMDItemKind"]);
    }

    // ---- path reconstruction under cyclic / deep parent chains -------------------------------------

    private static Fact? Merge(P.SpotlightRecord rec, IReadOnlyDictionary<long, (long ParentId, string Name)> ancestors) =>
        MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s",
            new List<(string, IReadOnlyList<P.SpotlightRecord>)> { ("store.db", new[] { rec }) }, ancestors).SingleOrDefault();

    private static P.SpotlightRecord Leaf(long id, long parent, string name) =>
        new(id, 0, parent, null, new Dictionary<string, string> { ["_kMDItemFileName"] = name });

    [Fact]
    public void A_self_parent_never_resolves_and_asserts_no_path()
    {
        var f = Merge(Leaf(50, 50, "loop.txt"), Anc((50, 50, "loop.txt")))!;
        Assert.Equal("False", f.Fields["path_complete"]);
        Assert.DoesNotContain("reconstructed_path", f.Fields.Keys);
    }

    [Fact]
    public void A_two_and_three_node_cycle_never_resolves_and_asserts_no_path()
    {
        var two = Merge(Leaf(50, 51, "a"), Anc((50, 51, "a"), (51, 50, "b")))!;
        var three = Merge(Leaf(50, 51, "a"), Anc((50, 51, "a"), (51, 52, "b"), (52, 50, "c")))!;
        foreach (var f in new[] { two, three })
        {
            Assert.Equal("False", f.Fields["path_complete"]);
            Assert.DoesNotContain("reconstructed_path", f.Fields.Keys);
        }
    }

    [Fact]
    public void A_cycle_below_a_real_chain_does_not_borrow_the_chains_root()
    {
        // 50 -> 51 -> 50 is a cycle even though 60 -> 2 is a genuine root chain next to it.
        var f = Merge(Leaf(50, 51, "a"), Anc((60, 2, "ok"), (50, 51, "a"), (51, 50, "b")))!;
        Assert.Equal("False", f.Fields["path_complete"]);
    }

    private static Dictionary<long, (long ParentId, string Name)> Anc(params (long Id, long Parent, string Name)[] e) => e.ToDictionary(x => x.Id, x => (x.Parent, x.Name));

    private static Dictionary<long, (long ParentId, string Name)> Chain(int depth) =>
        // item 1000+d has parent 1000+d-1; the top one hangs off the volume root (inode 2).
        Anc(Enumerable.Range(0, depth).Select(d => (1000L + d, d == 0 ? 2L : 1000L + d - 1, "d" + d)).ToArray());

    [Theory]
    [InlineData(1, true)]
    [InlineData(255, true)]
    [InlineData(256, true)]     // the guard's last permitted hop
    [InlineData(257, false)]    // documented ceiling: a legal-but-deeper chain is reported as unresolved, never truncated into a wrong path
    [InlineData(5000, false)]
    public void A_deep_chain_resolves_up_to_the_guard_and_never_claims_a_partial_path(int depth, bool resolves)
    {
        var anc = Chain(depth);
        var f = Merge(Leaf(1000 + depth - 1, depth == 1 ? 2 : 1000 + depth - 2, "d" + (depth - 1)), anc)!;
        Assert.Equal(resolves.ToString(), f.Fields["path_complete"]);
        Assert.Equal(resolves, f.Fields.ContainsKey("reconstructed_path"));
        if (resolves) Assert.Equal(depth, f.Fields["reconstructed_path"]!.Count(c => c == '/'));
    }

    [Fact]
    public void A_hundred_thousand_deep_chain_and_many_leaves_finish_quickly()
    {
        var anc = Chain(100_000);
        var sw = Stopwatch.StartNew();
        var leaves = Enumerable.Range(0, 2000).Select(i => Leaf(1000 + 99_999 - i, 1000 + 99_999 - i - 1, "d" + (99_999 - i))).ToList();
        var facts = MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s",
            new List<(string, IReadOnlyList<P.SpotlightRecord>)> { ("store.db", leaves) }, anc);
        Assert.Equal(2000, facts.Count);
        Assert.All(facts, f => Assert.Equal("False", f.Fields["path_complete"]));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"took {sw.Elapsed}");
    }

    [Fact]
    public void A_parent_id_of_zero_one_or_two_is_a_complete_root_chain_and_a_missing_parent_is_not()
    {
        foreach (long root in new long[] { 0, 1, 2 })
            Assert.Equal("True", Merge(Leaf(50, root, "f"), Anc((50, root, "f")))!.Fields["path_complete"]);
        Assert.Equal("False", Merge(Leaf(50, 777, "f"), Anc((50, 777, "f")))!.Fields["path_complete"]);
    }

    [Fact]
    public void Item_ids_beyond_long_range_from_a_hostile_varint_do_not_throw_in_the_path_map()
    {
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = Run(Rec(ulong.MaxValue, ulong.MaxValue - 1, Prop(Name, Str("big"))), out var stats, anc);
        Assert.Equal(1, stats.RecordsWalked);
        var f = Merge(records.Single(), anc)!;
        Assert.Equal("False", f.Fields["path_complete"]);
    }
}
