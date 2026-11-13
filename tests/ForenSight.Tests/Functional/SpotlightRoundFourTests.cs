using System.Buffers.Binary;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.MacOS;
using Xunit;
using B = ForenSight.Tests.Functional.SpotlightStoreParserTests;

namespace ForenSight.Tests.Functional;

/// <summary>
/// docs/PLAN-SYSTEM-NOISE-FILTERING.md §12: the four parser defects (D-A value decoder, D-B ancestor
/// map, D-C Kind/tree through dbStr-5/4, D-D localization marker), the §12.7 columns and the S1-S8
/// rules. All vectors are synthetic; no host value appears here.
/// </summary>
public sealed class SpotlightRoundFourTests
{
    // ---- builders ---------------------------------------------------------------------------------

    /// <summary>Spotlight's big-endian leading-ones varint, for values up to 2^35.</summary>
    private static byte[] Varint(ulong v)
    {
        if (v < 0x80) return new[] { (byte)v };
        if (v < 0x4000) return new[] { (byte)(0x80 | (v >> 8)), (byte)v };
        var o = new List<byte> { (byte)(0xF0 | (v >> 32)) };
        for (int s = 24; s >= 0; s -= 8) o.Add((byte)(v >> s));
        return o.ToArray();
    }

    private static byte[] Cat(params byte[][] parts) => parts.SelectMany(p => p).ToArray();
    private static byte[] Double(double d) { var b = new byte[8]; BinaryPrimitives.WriteDoubleLittleEndian(b, d); return b; }
    private static byte[] Single(float f) { var b = new byte[4]; BinaryPrimitives.WriteSingleLittleEndian(b, f); return b; }

    /// <summary>dbStr-4 / dbStr-5 file pair: [LE 7-bit size][varint list bytes][pad byte if dbStr-5][int32 ids]; ids start at 1.</summary>
    private static (byte[] Offsets, byte[] Data) BuildIndexTable(bool extraByte, params int[][] lists)
    {
        var data = new List<byte> { 1, 0 }; // 2-byte version header
        var offsets = new byte[4 * (lists.Length + 1)];
        for (int i = 0; i < lists.Length; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(4 * (i + 1), 4), (uint)data.Count);
            int bytes = lists[i].Length * 4;
            data.Add((byte)(bytes + 1)); // entry size, little-endian 7-bit varint (unused by the reader)
            data.AddRange(Varint((ulong)bytes));
            if (extraByte) data.Add(0);
            foreach (var id in lists[i]) data.AddRange(BitConverter.GetBytes(id));
        }
        return (offsets, data.ToArray());
    }

    private static IReadOnlyList<SpotlightStoreParser.SpotlightRecord> Parse(
        byte[] attrOffsets, byte[] attrData, byte[] record, out SpotlightStoreParser.ParseStats stats,
        SpotlightStoreParser.IndexTables? ix = null, (byte[] Offsets, byte[] Data)? cats = null, int max = 100,
        Dictionary<long, (long ParentId, string Name)>? anc = null, Func<IReadOnlyDictionary<string, string>, bool>? discard = null)
    {
        var attrTable = SpotlightStoreParser.ParseAttributeTable(attrOffsets, attrData);
        var catTable = cats is { } c
            ? SpotlightStoreParser.ParseCategoryTable(c.Offsets, c.Data)
            : SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());
        var store = B.BuildStore(0x30, B.BuildDataBlock(record));
        return SpotlightStoreParser.ParseStore(store, attrTable, catTable, out stats, max, null, ix, anc, discard);
    }

    // ---- D-D: localization marker -----------------------------------------------------------------

    [Theory]
    [InlineData("Application\u0016\u0002en_GB", "Application")]
    [InlineData("Folder\u0016\u0002as-IN", "Folder")]
    [InlineData("Doc\u0016\u0002kab", "Doc")]
    [InlineData("Plain", "Plain")]
    [InlineData("Trailing\u0016\u0002", "Trailing")]
    public void Localization_marker_and_any_language_code_are_cut(string raw, string expected) =>
        Assert.Equal(expected, SpotlightStoreParser.CutLocalization(raw));

    [Fact]
    public void A_string_value_with_a_regional_language_code_decodes_without_it()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var rec = B.BuildRecord(5, 0, 2, 0, (1, B.EncodeStringValue("Notes\u0016\u0002en_GB\0")));
        var records = Parse(ao, ad, rec, out _);
        Assert.Equal("Notes", Assert.Single(records).Properties["_kMDItemFileName"]);
    }

    [Fact]
    public void Title_is_emitted_only_when_it_differs_from_the_file_name()
    {
        static Fact One(string title) => Assert.Single(MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s",
            new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
            {
                ("store.db", new[] { new SpotlightStoreParser.SpotlightRecord(9, 0, 2, null,
                    new Dictionary<string, string> { ["_kMDItemFileName"] = "report.docx", ["kMDItemDisplayName"] = title }) }),
            }));
        Assert.DoesNotContain("title", One("report.docx").Fields.Keys);
        Assert.Equal("Quarterly Report", One("Quarterly Report").Fields["title"]);
    }

    // ---- D-C: Kind through dbStr-5, ContentTypeTree through dbStr-4 --------------------------------

    [Fact]
    public void Index_tables_decode_their_id_lists_including_the_dbStr5_padding_byte()
    {
        var (o4, d4) = BuildIndexTable(false, new[] { 1, 2, 3 }, new[] { 2 });
        var (o5, d5) = BuildIndexTable(true, new[] { 4, 5 });
        Assert.Equal(new[] { 1, 2, 3 }, SpotlightStoreParser.ParseIndexTable(o4, d4, false)[1]);
        Assert.Equal(new[] { 2 }, SpotlightStoreParser.ParseIndexTable(o4, d4, false)[2]);
        Assert.Equal(new[] { 4, 5 }, SpotlightStoreParser.ParseIndexTable(o5, d5, true)[1]);
    }

    [Fact]
    public void Kind_is_not_a_function_of_content_type_and_the_tree_resolves_to_a_list()
    {
        // Two records share a content type but carry different Kind indexes, which the old category-table lookup could never produce.
        var cats = B.BuildCatTable((1, "public.data"), (2, "Word document\u0016\u0002en_GB"), (3, "Spreadsheet"), (4, "public.item"));
        var (o4, d4) = BuildIndexTable(false, new[] { 1, 4 });          // tree index 1 -> [public.data, public.item]
        var (o5, d5) = BuildIndexTable(true, new[] { 2 }, new[] { 3 }); // kind index 1 -> Word document, 2 -> Spreadsheet
        var ix = new SpotlightStoreParser.IndexTables(SpotlightStoreParser.ParseIndexTable(o4, d4, false), SpotlightStoreParser.ParseIndexTable(o5, d5, true));
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemContentTypeTree", 0x0F, 0x4A), (2, "kMDItemContentType", 0x0F, 0x48), (3, "kMDItemKind", 0x0F, 0xC3));
        byte[] R(ulong id, ulong kindIdx) => B.BuildRecord(id, 0, 2, 0, (1, Varint(1)), (2, Varint(1)), (3, Varint(kindIdx)));
        var payload = Cat(R(10, 1), R(11, 2));
        var store = B.BuildStore(0x30, B.BuildDataBlock(payload));
        var records = SpotlightStoreParser.ParseStore(store, SpotlightStoreParser.ParseAttributeTable(ao, ad),
            SpotlightStoreParser.ParseCategoryTable(cats.Offsets, cats.Data), out _, 100, null, ix);
        Assert.Equal(2, records.Count);
        Assert.All(records, r => Assert.Equal("public.data", r.Properties["kMDItemContentType"]));
        Assert.All(records, r => Assert.Equal("public.data | public.item", r.Properties["kMDItemContentTypeTree"]));
        Assert.Equal(new[] { "Word document", "Spreadsheet" }, records.Select(r => r.Properties["kMDItemKind"]));
    }

    [Fact]
    public void Kind_prefers_the_english_entry_over_the_unlocalized_pasteboard_key()
    {
        // Real-host shape: empty-suffix and Base entries hold the key, then translations, en before en_AU.
        var cats = B.BuildCatTable((1, "NSStringPboardType\u0016\u0002"), (2, "NSStringPboardType\u0016\u0002Base"), (3, "\u0645\u0633\u062a\u0646\u062f\u0016\u0002ar"),
            (4, "Plain Text Document\u0016\u0002en"), (5, "Plain Text Document AU\u0016\u0002en_AU"), (6, "Plain\u0016\u0002Base"), (7, "Only Key\u0016\u0002"), (8, "Regional\u0016\u0002en_GB"));
        var (o5, d5) = BuildIndexTable(true, new[] { 1, 2, 3, 4, 5 }, new[] { 6 }, new[] { 7 }, new[] { 1, 3, 8, 5 });
        var ix = new SpotlightStoreParser.IndexTables(null, SpotlightStoreParser.ParseIndexTable(o5, d5, true));
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemKind", 0x0F, 0xC3));
        byte[] R(ulong id, ulong k) => B.BuildRecord(id, 0, 2, 0, (1, Varint(k)));
        var store = B.BuildStore(0x30, B.BuildDataBlock(Cat(R(10, 1), R(11, 2), R(12, 3), R(13, 4))));
        var records = SpotlightStoreParser.ParseStore(store, SpotlightStoreParser.ParseAttributeTable(ao, ad),
            SpotlightStoreParser.ParseCategoryTable(cats.Offsets, cats.Data), out _, 100, null, ix);
        Assert.Equal(new[] { "Plain Text Document", "Plain", "Only Key", "Regional" }, records.Select(r => r.Properties["kMDItemKind"]));
    }

    [Fact]
    public void The_empty_sentinel_renders_empty_not_as_a_category_number()
    {
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemContentType", 0x0F, 0x48), (2, "_kMDItemFileName", 0x0B, 0x4C));
        var rec = B.BuildRecord(5, 0, 2, 0, (1, Varint(0xFEFFFFFFul)), (2, B.EncodeStringValue("x\0")));
        var r = Assert.Single(Parse(ao, ad, rec, out _));
        Assert.Equal("", r.Properties["kMDItemContentType"]);
        Assert.Equal("x", r.Properties["_kMDItemFileName"]); // the next property is still aligned
    }

    // ---- D-A: the value types ---------------------------------------------------------------------

    [Fact]
    public void Float64_float32_and_four_varint_values_decode_and_keep_the_record_aligned()
    {
        var (ao, ad) = B.BuildAttrTable(
            (1, "d64", 0x0A, 0x48), (2, "f32", 0x09, 0x48), (3, "v8", 0x08, 0x48), (4, "_kMDItemFileName", 0x0B, 0x4C));
        var rec = B.BuildRecord(5, 0, 2, 0,
            (1, Double(2.5)), (2, Single(1.5f)), (3, Varint(7)), (4, B.EncodeStringValue("after\0")));
        var records = Parse(ao, ad, rec, out var stats);
        var r = Assert.Single(records);
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        Assert.Equal("2.5", r.Properties["d64"]);
        Assert.Equal("1.5", r.Properties["f32"]);
        Assert.Equal("7", r.Properties["v8"]);
        Assert.Equal("after", r.Properties["_kMDItemFileName"]);
    }

    [Fact]
    public void Multi_valued_dates_floats_and_numbers_use_their_counted_framing()
    {
        var (ao, ad) = B.BuildAttrTable(
            (1, "kMDItemUsedDates", 0x0C, 0x4A), (2, "dmulti", 0x0A, 0x4A), (3, "v7multi", 0x07, 0x4A),
            (4, "v8multi", 0x08, 0x4A), (5, "_kMDItemFileName", 0x0B, 0x4C));
        // Mac-absolute 0 is 2001-01-01; the second date is one day later.
        var rec = B.BuildRecord(5, 0, 2, 0,
            (1, Cat(Varint(16), Double(0), Double(86400))),
            (2, Cat(Varint(16), Double(1.25), Double(2.5))),
            (3, Cat(Varint(3 << 3), Varint(4), Varint(5), Varint(6))),
            (4, Cat(Varint(1), Varint(2), Varint(3), Varint(4))),
            (5, B.EncodeStringValue("kept\0")));
        var r = Assert.Single(Parse(ao, ad, rec, out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        var dates = r.Properties["kMDItemUsedDates"].Split(" | ");
        Assert.Equal(2, dates.Length);
        Assert.StartsWith("2001-01-01", dates[0]);
        Assert.StartsWith("2001-01-02", dates[1]);
        Assert.Equal("1.25 | 2.5", r.Properties["dmulti"]);
        Assert.Equal("4 | 5 | 6", r.Properties["v7multi"]);
        Assert.Equal("1 | 2 | 3 | 4", r.Properties["v8multi"]);
        Assert.Equal("kept", r.Properties["_kMDItemFileName"]);
    }

    [Fact]
    public void A_binary_only_blob_consumes_one_byte_fewer_than_it_declares()
    {
        // flags 0x80 on a 0x0E: the declared length is one longer than the bytes that follow, so the next property id sits one byte earlier.
        var (ao, ad) = B.BuildAttrTable((1, "blob", 0x0E, 0xC8), (2, "_kMDItemFileName", 0x0B, 0x4C));
        var rec = B.BuildRecord(5, 0, 2, 0, (1, Cat(Varint(5), new byte[] { 0x41, 0x42, 0x43, 0x44 })), (2, B.EncodeStringValue("tail\0")));
        var r = Assert.Single(Parse(ao, ad, rec, out var stats));
        Assert.Equal(0, stats.RecordsPropertyLoopTruncated);
        Assert.Equal("tail", r.Properties["_kMDItemFileName"]);
    }

    [Fact]
    public void A_record_that_still_cannot_be_decoded_is_dropped_as_a_fact_but_counted_and_kept_for_the_path_map()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "weird", 0x0D, 0x00));
        var rec = B.BuildRecord(42, 0, 7, 0, (1, B.EncodeStringValue("folder\0")), (2, new byte[] { 0x01 }));
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = Parse(ao, ad, rec, out var stats, anc: anc);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        Assert.Equal(1, stats.RecordsWalked);
        Assert.Equal(1, stats.TruncationCauses!.Single(k => k.Key.StartsWith("weird")).Value);
        var a = Assert.Single(anc);
        Assert.Equal((42L, 7L, "folder"), (a.Key, a.Value.ParentId, a.Value.Name));
    }

    // ---- D-B: the ancestor map is independent of the retention cap --------------------------------

    [Fact]
    public void Every_record_feeds_the_ancestor_map_even_past_the_retention_cap()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "_kMDItemOwnerUserID", 0x07, 0x4C));
        byte[] R(ulong id, ulong parent, string n) => B.BuildRecord(id, 0, 0, parent, 0, (1, B.EncodeStringValue(n + "\0")), (2, Varint(501)));
        var payload = Cat(R(20, 2, "Users"), R(21, 20, "gt"), R(22, 21, "file.txt"));
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var store = B.BuildStore(0x30, B.BuildDataBlock(payload));
        var records = SpotlightStoreParser.ParseStore(store, SpotlightStoreParser.ParseAttributeTable(ao, ad),
            SpotlightStoreParser.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats, 1, null, null, anc);
        Assert.Single(records);
        Assert.True(stats.RecordCapHit);
        Assert.Equal(3, stats.RecordsWalked);
        Assert.Equal(new[] { "Users", "gt", "file.txt" }, anc.Values.Select(a => a.Name));
    }

    [Fact]
    public void A_path_resolves_through_a_directory_whose_own_record_was_not_retained()
    {
        // The directory record (item 21) is in the ancestor list only: it was never retained as a fact.
        var file = new SpotlightStoreParser.SpotlightRecord(22, 0, 21, null,
            new Dictionary<string, string> { ["_kMDItemFileName"] = "plan.docx", ["_kMDItemOwnerUserID"] = "501" });
        var ancestors = new Dictionary<long, (long ParentId, string Name)> { [20] = (2, "Users"), [21] = (20, "gt"), [22] = (21, "plan.docx") };
        var f = Assert.Single(MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s",
            new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)> { ("store.db", new[] { file }) }, ancestors));
        Assert.Equal("True", f.Fields["path_complete"]);
        Assert.Equal("/Users/gt/plan.docx", f.Fields["reconstructed_path"]);
    }

    [Fact]
    public void System_owned_records_are_set_aside_while_parsing_but_still_feed_the_path_map()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "_kMDItemOwnerUserID", 0x07, 0x4C));
        var rec = B.BuildRecord(30, 0, 0, 2, 0, (1, B.EncodeStringValue("Users\0")), (2, Varint(0)));
        var anc = new Dictionary<long, (long ParentId, string Name)>();
        var records = Parse(ao, ad, rec, out var stats, anc: anc, discard: MacSpotlightCollector.IsSystemOwned);
        Assert.Empty(records);
        Assert.Equal(1, stats.RecordsDiscarded);
        Assert.Equal("Users", Assert.Single(anc).Value.Name);
    }

    // ---- §12.7 columns ----------------------------------------------------------------------------

    private static Fact MergeOne(params (string Key, string Value)[] props) => Assert.Single(
        MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s",
            new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
            {
                ("store.db", new[] { new SpotlightStoreParser.SpotlightRecord(9, 0, 2, null, props.ToDictionary(p => p.Key, p => p.Value)) }),
            }));

    [Fact]
    public void Usage_history_is_promoted_to_named_columns_and_summarised()
    {
        var f = MergeOne(
            ("_kMDItemFileName", "ledger.xlsx"),
            ("kMDItemLastUsedDate", "2026-09-01T10:00:00.0000000+00:00"),
            ("kMDItemUseCount", "7"),
            ("kMDItemUsedDates", "2026-08-30T00:00:00.0000000+00:00 | 2026-09-01T00:00:00.0000000+00:00"),
            ("kMDItemDateAdded", "2026-08-01T00:00:00.0000000+00:00"),
            ("kMDItemDownloadedDate", "2026-08-01T00:00:00.0000000+00:00"),
            ("kMDItemWhereFroms", "https://files.example.test/ledger.xlsx | https://example.test/"),
            ("kMDItemLogicalSize", "2048"));
        Assert.Equal("2026-09-01T10:00:00.0000000+00:00", f.Fields["last_opened_utc"]);
        Assert.Equal("7", f.Fields["open_count"]);
        Assert.StartsWith("2 date(s), first 2026-08-30 00:00 UTC, last 2026-09-01 00:00 UTC", f.Fields["opened_dates"]);
        Assert.Contains("Opened 7 time(s), last 2026-09-01 10:00 UTC", f.Fields["activity_summary"]);
        Assert.Contains("downloaded 2026-08-01 00:00 UTC from files.example.test", f.Fields["activity_summary"]);
        Assert.Contains("Downloaded from the internet (has where-from URL)", f.Fields["risk_indicator"]);
        Assert.Equal("2048", f.Fields["file_size"]);
        Assert.DoesNotContain("kMDItemUsedDates", f.Fields.GetValueOrDefault("other_properties") ?? "");
    }

    [Fact]
    public void Finder_flags_decode_only_when_non_zero_and_flag_the_invisible_bit()
    {
        Assert.Null(MacSpotlightCollector.DecodeFinderFlags("0"));
        Assert.Equal("Invisible", MacSpotlightCollector.DecodeFinderFlags("16384"));
        Assert.Equal("Custom icon, Alias", MacSpotlightCollector.DecodeFinderFlags((0x0400 | 0x8000).ToString()));
        Assert.Contains("other bits 0x10", MacSpotlightCollector.DecodeFinderFlags("16")!);
        var hidden = MergeOne(("_kMDItemFileName", ".secret"), ("_kMDItemFinderFlags", "16384"));
        Assert.Contains("Hidden by Finder invisible flag", hidden.Fields["risk_indicator"]);
        var none = MergeOne(("_kMDItemFileName", "plain"), ("_kMDItemFinderFlags", "0"));
        Assert.DoesNotContain("finder_flags", none.Fields.Keys);
        Assert.DoesNotContain("_kMDItemFinderFlags", none.Fields.GetValueOrDefault("other_properties") ?? "");
    }

    [Fact]
    public void A_zero_finder_label_and_the_per_row_fidelity_paragraph_are_gone()
    {
        var f = MergeOne(("_kMDItemFileName", "a.pdf"), ("_kMDItemFinderLabel", "0"), ("kMDItemWhereFroms", "https://x.example.test/a.pdf"));
        Assert.DoesNotContain("finder_label", f.Fields.Keys);
        Assert.DoesNotContain("finder_label_raw", f.Fields.Keys);
        Assert.DoesNotContain("where_froms_fidelity", f.Fields.Keys);
        Assert.Equal("https://x.example.test/a.pdf", f.Fields["where_froms"]);
    }

    [Fact]
    public void Low_value_bookkeeping_keys_are_dropped_from_the_dump()
    {
        var f = MergeOne(("_kMDItemFileName", "a"), ("_kMDItemInterestingDate", "x"), ("kMDItemDateAdded_Ranking", "x"),
            ("_kMDItemGroupId", "1"), ("_kMDItemFromImporter", "x"), ("kMDItemPhysicalSize", "4096"), ("_kMDItemSerialNumber", "9"));
        Assert.Equal("_kMDItemSerialNumber=9", f.Fields["other_properties"]);
    }

    // ---- S1-S8: the rules, and above all what they must NOT eat -----------------------------------

    private static Fact Row(string path, string sub = "Spotlight Store", string? whereFroms = null)
    {
        var fields = new Dictionary<string, string?> { ["reconstructed_path"] = path, ["file_name"] = Path.GetFileName(path), ["open_count"] = "1" /* isolates the path rules from S10 */ };
        if (whereFroms is not null) fields["where_froms"] = whereFroms;
        return new Fact("macos.artifacts.lab", sub, FactClassification.SystemContextMetric, fields);
    }

    private static bool IsNoise(Fact f) =>
        NoiseClassifier.Classify(new[] { f }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog())[0]
            .Fields.ContainsKey(NoiseClassifier.NoiseClassField);

    [Theory]
    [InlineData("/Users/u/Desktop/proj/node_modules/left-pad/index.js")]                    // S1, inside the user's own project (operator decision)
    [InlineData("/Users/u/lib/python3.12/site-packages/requests/__init__.py")]              // S1
    [InlineData("/Users/u/proj/.venv/bin/python")]                                          // S1
    [InlineData("/Users/u/Library/Application Support/App/Cache/Cache_Data/f_000001")]      // S2
    [InlineData("/Users/u/Library/Application Support/App/Partitions/p1/Cache/x")]          // S2 partitions
    [InlineData("/Users/u/Library/Application Support/Google/Chrome/Default/Extensions/abcd/1.0/bg.js")] // S3
    [InlineData("/Users/u/Library/Logs/app/app.log")]                                       // S4
    [InlineData("/Users/u/Library/Application Support/GForce/presets/a.fxp")]               // S5
    [InlineData("/Users/u/.rustup/toolchains/x.rs")]                                       // S6
    [InlineData("/Users/u/Library/Developer/Xcode/DerivedData/a.o")]                        // S6
    [InlineData("/Applications/Foo.app/Contents/MacOS/Foo")]                                // S7
    [InlineData("/Users/u/Library/Audio/Plug-Ins/Components/X.component/Contents/Info.plist")] // S5/S7
    [InlineData("/Users/u/proj/bin/Debug/x.dll")]                                           // S9
    [InlineData("/Users/u/Library/Caches/com.vendor.app/cache.db")]                         // S8, the global mac-caches rule now live
    public void System_and_vendor_trees_are_classified_as_noise(string path) => Assert.True(IsNoise(Row(path)), path);

    [Theory]
    [InlineData("/Users/u/Documents/Reports/2026/quarterly report.docx")]
    [InlineData("/Users/u/Desktop/project/src/main.py")]                    // a user script outside any package tree
    [InlineData("/Users/u/Desktop/project/notes.txt")]
    [InlineData("/Users/u/Downloads/tool.sh")]
    [InlineData("/Users/u/Downloads/Screenshot 2026-10-09 at 8.57.53 PM.png")]
    [InlineData("/Users/u/Pictures/photo.png")]
    [InlineData("/Users/u/Desktop/project/node_modules")]                   // the directory's own row survives
    [InlineData("/Applications/Foo.app")]                                   // the bundle's own row survives
    [InlineData("/Users/u/.bundle/config")]                                 // a dot-named folder is not a .bundle bundle
    [InlineData("/Users/u/Documents/Partitions/disk-layout.txt")]           // a bare folder name, not under Application Support
    [InlineData("/Users/u/Documents/Extensions/acme/2026/contract.pdf")]  // user folder named Extensions, not under Application Support
    [InlineData("/Users/u/Library/Application Support/Google/Chrome/Default/Extensions/abcd")] // the extension id row itself
    public void User_material_and_the_container_rows_themselves_survive(string path) => Assert.False(IsNoise(Row(path)), path);

    [Fact]
    public void A_download_with_provenance_survives_even_when_it_sits_beside_a_package_tree()
    {
        Assert.False(IsNoise(Row("/Users/u/Downloads/invoice.pdf", whereFroms: "https://example.test/invoice.pdf")));
    }

    [Fact]
    public void The_rules_are_scoped_to_the_spotlight_store_sub_artifact()
    {
        // The identical path in another artifact must not be touched by an S-rule (FSEvents and Document Content have their own judgements).
        Assert.False(IsNoise(Row("/Users/u/.rustup/toolchains/x.rs", sub: "Browsing History")));
        Assert.True(IsNoise(Row("/Users/u/.rustup/toolchains/x.rs")));
    }

    [Fact]
    public void A_scored_row_inside_a_noise_tree_survives()
    {
        var row = Row("/Users/u/proj/node_modules/x/payload.js") with { Severity = Severity.High };
        Assert.False(IsNoise(row));
    }
}

public sealed class SpotlightUnscopedRuleTests
{
    private static bool IsNoise(Fact f) =>
        NoiseClassifier.Classify(new[] { f }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog())[0]
            .Fields.ContainsKey(NoiseClassifier.NoiseClassField);

    private static Fact Spot(string path) => new("m", "Spotlight Store", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["reconstructed_path"] = path, ["open_count"] = "1" });

    [Theory]
    [InlineData("/Users/u/Documents/Extensions/vendor/2026/contract.pdf")] // dev-vendor
    [InlineData("/Users/u/Documents/x/.git/notes.txt")]                    // dev-git-internals
    // dev-build-obj is no longer probed here: its Spotlight-scoped twin mac-sp-s9-obj now classifies obj trees on purpose (user, 2026-10-09)
    public void Unscoped_rules_do_not_classify_Spotlight_paths(string path) => Assert.False(IsNoise(Spot(path)), path);

    [Fact]
    public void Scoped_Spotlight_rules_including_the_caches_twin_still_apply()
    {
        Assert.True(IsNoise(Spot("/Users/u/Library/Caches/com.vendor.app/cache.db")));
        Assert.True(IsNoise(Spot("/Users/u/proj/node_modules/x/index.js")));
    }

    [Fact]
    public void Non_Spotlight_artifacts_keep_the_unscoped_rules()
    {
        var fs = new Fact("m", "macOS FSEvents", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = "/Users/u/proj/vendor/lib/a.js" });
        Assert.True(IsNoise(fs));
    }
}

/// <summary>
/// The Real-Host Verification Gate for this module (CLAUDE.md): synthetic vectors passed while 221k real
/// rows had no path and a wrong Kind, so these run the REAL collector against the REAL store and skip
/// cleanly when the store cannot be read (another OS, or an unelevated run on the Data volume).
/// </summary>
public sealed class SpotlightRealHostTripwireTests
{
    private static async Task<(IReadOnlyList<Fact> Facts, FootprintLog Log)> RunCollector()
    {
        var ctx = new CollectionContext
        {
            TargetPath = "/", OutputDirectory = Path.GetTempPath(), Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(), HostOs = HostOs.MacOS, LabMode = true,
        };
        return (await MacSpotlightCollector.Collect("tripwire.spotlight", ctx), ctx.Footprint);
    }

    private static bool DataVolumeStoreReadable()
    {
        try { return Directory.EnumerateDirectories("/System/Volumes/Data/.Spotlight-V100/Store-V2").Any(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private static void AssertKindIsReadableAndNotAContentType(IReadOnlyList<Fact> facts)
    {
        var withKind = facts.Where(f => f.Fields.GetValueOrDefault("kind") is { Length: > 0 }).ToList();
        Assert.All(withKind, f => Assert.DoesNotContain('\u0016', f.Fields["kind"]!));
        // The defect made Kind the content type's id resolved through the wrong table: a UTI-shaped string such as "com.apple.keynote.key".
        var contentTypes = facts.Select(f => f.Fields.GetValueOrDefault("content_type")).Where(c => !string.IsNullOrEmpty(c)).ToHashSet();
        Assert.True(withKind.Count(f => contentTypes.Contains(f.Fields["kind"])) * 100 <= Math.Max(1, withKind.Count),
            "Kind equals a content-type identifier on more than 1% of rows: it is being resolved through the wrong table");
    }

    [Fact]
    public async Task Per_user_CoreSpotlight_decodes_nearly_every_record_and_resolves_kind()
    {
        if (!OperatingSystem.IsMacOS()) return;
        var (facts, log) = await RunCollector();
        if (!log.Snapshot().Any(e => e.Detail.Contains("per-user CoreSpotlight store(s) found and parsed"))) return; // this account has no index yet
        Assert.NotEmpty(facts);
        // The share of records dropped as undecodable was 86% before the §12 value-type fix; the one residual is the store's own plist record.
        var parsedLines = log.Snapshot().Where(e => e.Detail.Contains("CoreSpotlight") && e.Detail.Contains("record headers were walked")).ToList();
        Assert.All(parsedLines, e =>
        {
            var walked = System.Text.RegularExpressions.Regex.Match(e.Detail, @"([\d,]+) record headers were walked");
            var dropped = System.Text.RegularExpressions.Regex.Match(e.Detail, @"and ([\d,]+) were dropped because");
            Assert.True(walked.Success && dropped.Success, e.Detail);
            Assert.True(long.Parse(dropped.Groups[1].Value.Replace(",", "")) * 100 <= long.Parse(walked.Groups[1].Value.Replace(",", "")),
                "more than 1% of per-user records were dropped as undecodable: " + e.Detail);
        });
        AssertKindIsReadableAndNotAContentType(facts);
    }

    [Fact]
    public async Task Elevated_Data_volume_store_gives_paths_usage_dates_and_a_real_kind()
    {
        if (!OperatingSystem.IsMacOS() || !DataVolumeStoreReadable()) return; // needs sudo; skips cleanly unelevated
        var (facts, _) = await RunCollector();
        var volume = facts.Where(f => f.Fields.GetValueOrDefault("volume") is { } v && v.StartsWith("/System/Volumes/Data", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(volume);
        Assert.Contains(volume, f => f.Fields.GetValueOrDefault("path_complete") == "True");
        Assert.Contains(volume, f => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("last_opened_utc")));
        AssertKindIsReadableAndNotAContentType(volume);
    }
}
