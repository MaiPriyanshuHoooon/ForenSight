using System.Buffers.Binary;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.MacOS;
using Xunit;
using B = ForenSight.Tests.Functional.SpotlightStoreParserTests;
using P = ForenSight.Modules.MacOS.SpotlightStoreParser;

namespace ForenSight.Tests.Functional;

/// <summary>Review/audit fix pass for Spotlight round four: one synthetic check per finding not covered elsewhere.</summary>
public sealed class SpotlightFixPassTests
{
    private static P.SpotlightRecord Rec(long id, long parent, string name, params (string K, string V)[] more)
    {
        var d = new Dictionary<string, string> { ["_kMDItemFileName"] = name };
        foreach (var (k, v) in more) d[k] = v;
        return new(id, 0, parent, null, d);
    }

    private static IReadOnlyList<Fact> Merge(IReadOnlyDictionary<long, (long ParentId, string Name)>? anc, ISet<long>? untrusted, bool rooted, params P.SpotlightRecord[] recs) =>
        MacSpotlightCollector.MergeGenerationsIntoFacts("t", "/", "/s",
            new List<(string, IReadOnlyList<P.SpotlightRecord>)> { ("store.db", recs) }, anc, untrusted, rooted);

    [Fact]
    public void Live_generation_name_wins_the_path_map_over_a_stale_generation()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        byte[] Store(string dir) => B.BuildStore(0x30, B.BuildDataBlock(B.BuildRecord(30, 0, 0, 2, 0, (1, B.EncodeStringValue(dir + "\0")))));
        var attrs = P.ParseAttributeTable(ao, ad);
        var cats = P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());
        var map = new Dictionary<long, (long ParentId, string Name)>();
        P.ParseStore(Store("renamed"), attrs, cats, out _, ancestors: map);
        P.ParseStore(Store("stale"), attrs, cats, out _, ancestors: map);
        Assert.Equal("renamed", map[30].Name);
    }

    [Fact]
    public void A_name_decoded_after_another_property_in_a_desynced_record_never_completes_a_path()
    {
        var (ao, ad) = B.BuildAttrTable((1, "n7", 0x07, 0x4C), (2, "_kMDItemFileName", 0x0B, 0x4C), (3, "weird", 0x0D, 0));
        var rec = B.BuildRecord(40, 0, 0, 2, 0, (1, new byte[] { 3 }), (2, B.EncodeStringValue("dir\0")), (3, new byte[] { 1 }));
        var map = new Dictionary<long, (long ParentId, string Name)>(); var untrusted = new HashSet<long>();
        P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats, ancestors: map, untrustedNames: untrusted);
        Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        Assert.Contains(40L, untrusted);
        Assert.False(MacSpotlightCollector.BuildItemPath(40, map, untrusted).Complete);
    }

    [Theory]
    [InlineData("bad�name")]
    [InlineData("tab\tname")]
    public void Implausible_file_names_are_rejected_as_desync(string name)
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var rec = B.BuildRecord(41, 0, 0, 2, 0, (1, B.EncodeStringValue(name + "\0")));
        var map = new Dictionary<long, (long ParentId, string Name)>();
        var recs = P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats, ancestors: map);
        Assert.Empty(recs); Assert.Empty(map); Assert.Equal(1, stats.RecordsPropertyLoopTruncated);
        Assert.False(P.IsPlausibleFileName(new string('a', 256)));
    }

    [Fact]
    public void Per_user_store_rows_make_no_path_or_absence_claim()
    {
        var f = Assert.Single(Merge(null, null, rooted: false, Rec(7, 0, "note.txt")));
        Assert.DoesNotContain("path_complete", f.Fields.Keys);
        Assert.DoesNotContain("liveness", f.Fields.Keys);
    }

    [Fact]
    public void A_later_source_with_a_different_value_stays_in_other_properties_and_the_handle_has_its_own_column()
    {
        var f = Assert.Single(Merge(null, null, true, Rec(8, 2, "x.txt",
            ("kMDItemDisplayName", "Shown"), ("kMDItemTitle", "Other title"), ("kMDItemAppEntityTitle", "Shown"),
            ("kMDItemUserSharedSentSender", "Ann"), ("kMDItemUserSharedSentSenderHandle", "ann@example.org"))));
        Assert.Equal("Shown", f.Fields["title"]);
        Assert.Contains("kMDItemTitle=Other title", f.Fields["other_properties"]);
        Assert.DoesNotContain("kMDItemAppEntityTitle", f.Fields["other_properties"] ?? "");
        Assert.Equal("Ann", f.Fields["shared_from"]);
        Assert.Equal("ann@example.org", f.Fields["shared_from_handle"]);
    }

    [Fact]
    public void A_path_longer_than_4096_characters_is_not_reconstructed()
    {
        var map = new Dictionary<long, (long ParentId, string Name)>();
        for (int i = 0; i < 40; i++) map[10 + i] = (i == 0 ? 2 : 10 + i - 1, new string('a', 200));
        Assert.False(MacSpotlightCollector.BuildItemPath(49, map).Complete);
    }

    [Fact]
    public void Both_empty_sentinel_forms_decode_to_empty()
    {
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemContentType", 0x0F, 0x48));
        byte[] Rcd(byte[] v) => B.BuildRecord(5, 0, 0, 2, 0, (1, v));
        var attrs = P.ParseAttributeTable(ao, ad); var cats = P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>());
        byte[] v32 = { 0xF0, 0xFE, 0xFF, 0xFF, 0xFF }; // 0xFEFFFFFF
        byte[] v64 = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFF }; // sign-extended
        foreach (var v in new[] { v32, v64 })
        {
            var r = Assert.Single(P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(Rcd(v))), attrs, cats, out var st));
            Assert.Equal("", r.Properties["kMDItemContentType"]);
            Assert.Equal(0, st.RecordsPropertyLoopTruncated);
        }
    }

    [Fact]
    public void A_localized_looking_region_without_markers_keeps_every_element()
    {
        var b = System.Text.Encoding.UTF8.GetBytes("one\0two\0");
        Assert.Equal("one | two", P.DecodeLocalizedStringRegion(b, 0, b.Length));
        var m = System.Text.Encoding.UTF8.GetBytes("Dossier\u0016\u0002fr\0Folder\u0016\u0002en-GB\0");
        Assert.Equal("Folder", P.DecodeLocalizedStringRegion(m, 0, m.Length));
    }

    [Fact]
    public void A_zero_length_record_ends_the_block_and_is_counted()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        var payload = B.BuildRecord(5, 0, 0, 2, 0, (1, B.EncodeStringValue("a\0"))).Concat(new byte[8]).ToArray();
        var meta = B.BuildDataBlock(new byte[8]); // the store's first block is its metadata block and is not counted
        P.ParseStore(B.BuildStore(0x30, meta, B.BuildDataBlock(payload)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats);
        Assert.Equal(1, stats.BlocksCutShort);
    }

    [Fact]
    public void Index_table_lists_are_capped_and_shared_by_offset_and_the_cap_is_disclosed()
    {
        var data = new List<byte> { 0, 0 };
        int off = data.Count;
        data.Add(1); // size varint
        data.AddRange(new byte[] { 0xC0, 0x60, 0x00 }); // list byte-length 0x6000 = 6144 ids
        data.AddRange(new byte[6144 * 4]);
        var offsets = new byte[12];
        BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(4, 4), (uint)off);
        BinaryPrimitives.WriteUInt32LittleEndian(offsets.AsSpan(8, 4), (uint)off);
        var diag = new P.TableDiagnostics();
        var t = P.ParseIndexTable(offsets, data.ToArray(), false, diag);
        Assert.Equal(4096, t[1].Length);
        Assert.Same(t[1], t[2]);
        Assert.Equal(1, diag.ListsCapped);
    }

    [Fact]
    public void A_zero_property_id_step_after_the_first_property_is_a_desync()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "n7", 0x07, 0x4A));
        var rec = B.BuildRecord(5, 0, 0, 2, 0, (1, B.EncodeStringValue("a\0")));
        var framed = rec.Concat(new byte[] { 0x00, 0x05 }).ToArray(); // delta 0 then a value
        var bodyLen = BitConverter.ToUInt32(framed, 0) + 2;
        BitConverter.GetBytes(bodyLen).CopyTo(framed, 0);
        P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(framed)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats);
        Assert.Equal(1, stats.TruncationCauses!["(zero property-id step)"]);
    }

    [Fact]
    public void Past_the_cap_truncations_are_counted_apart_from_the_property_loop_total()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        byte[] R(ulong id) => B.BuildRecord(id, 0, 0, 2, 0, (1, B.EncodeStringValue("a\0")));
        var payload = R(10).Concat(R(11)).Concat(R(12)).ToArray();
        P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(payload)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats, maxRecords: 1);
        Assert.Equal((1, 2, 0), (stats.RecordsParsed, stats.RecordsPastCap, stats.RecordsPropertyLoopTruncated));
    }

    [Fact]
    public void System_owned_ids_from_the_live_parse_are_reported_for_the_collector()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C), (2, "_kMDItemOwnerUserID", 0x07, 0x4C));
        var rec = B.BuildRecord(30, 0, 0, 2, 0, (1, B.EncodeStringValue("sys\0")), (2, B.EncodeVarintSmall(0)));
        var ids = new HashSet<long>();
        P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec)), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()),
            out _, discard: MacSpotlightCollector.IsSystemOwned, discardedIds: ids);
        Assert.Contains(30L, ids);
    }

    [Fact]
    public void Diagnostic_reports_survive_the_logs_rule_and_other_logs_do_not()
    {
        Fact Row(string p) => new("macos.artifacts.lab", "Spotlight Store", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["reconstructed_path"] = p, ["open_count"] = "1" /* isolates the path rules from S10 */ });
        bool Noise(string p) => NoiseClassifier.Classify(new[] { Row(p) }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog())[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField);
        Assert.False(Noise("/Users/u/Library/Logs/DiagnosticReports/app.crash"));
        Assert.True(Noise("/Users/u/Library/Logs/app/app.log"));
    }

    [Fact]
    public void The_walk_continues_into_later_blocks_after_the_cap_block()
    {
        var (ao, ad) = B.BuildAttrTable((1, "_kMDItemFileName", 0x0B, 0x4C));
        byte[] R(ulong id, string n) => B.BuildRecord(id, 0, 0, 2, 0, (1, B.EncodeStringValue(n + "\0")));
        var map = new Dictionary<long, (long ParentId, string Name)>();
        var recs = P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(R(10, "a")), B.BuildDataBlock(R(11, "b")), B.BuildDataBlock(R(12, "c"))),
            P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out var stats, maxRecords: 1, ancestors: map);
        Assert.Single(recs);
        Assert.Equal((3, 2), (stats.RecordsWalked, stats.RecordsPastCap));
        Assert.Equal(3, map.Count);
    }

    [Fact]
    public void A_past_cap_name_that_is_not_the_first_property_is_marked_unproven()
    {
        var (ao, ad) = B.BuildAttrTable((1, "n7", 0x07, 0x4C), (2, "_kMDItemFileName", 0x0B, 0x4C));
        byte[] R(ulong id) => B.BuildRecord(id, 0, 0, 2, 0, (1, new byte[] { 3 }), (2, B.EncodeStringValue("d\0")));
        var untrusted = new HashSet<long>();
        P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(R(10).Concat(R(11)).ToArray())), P.ParseAttributeTable(ao, ad),
            P.ParseCategoryTable(Array.Empty<byte>(), Array.Empty<byte>()), out _, maxRecords: 1,
            ancestors: new Dictionary<long, (long ParentId, string Name)>(), untrustedNames: untrusted);
        Assert.Equal(new long[] { 11 }, untrusted.ToArray());
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("a/b")]
    public void Dot_empty_and_slashed_names_are_not_file_names(string n) => Assert.False(P.IsPlausibleFileName(n));

    [Fact]
    public void A_tree_list_join_is_bounded_and_repeats_share_one_string()
    {
        var cats = Enumerable.Range(1, 200).Select(i => ((long)i, "public.type" + i)).ToArray();
        var (co, cd) = B.BuildCatTable(cats);
        var (ao, ad) = B.BuildAttrTable((1, "kMDItemContentTypeTree", 0x0F, 0x4A));
        var ix = new P.IndexTables(new Dictionary<long, int[]> { [1] = Enumerable.Range(1, 200).ToArray() }, null);
        var rec = B.BuildRecord(5, 0, 0, 2, 0, (1, new byte[] { 1 }));
        var plain = B.BuildRecord(6, 0, 0, 2, 0, (1, new byte[] { 1 }));
        var recs = P.ParseStore(B.BuildStore(0x30, B.BuildDataBlock(rec.Concat(plain).ToArray())), P.ParseAttributeTable(ao, ad), P.ParseCategoryTable(co, cd), out _, indexes: ix);
        var v = recs[0].Properties["kMDItemContentTypeTree"];
        Assert.EndsWith("(list truncated)", v);
        Assert.Equal(65, v.Split(" | ").Length);
        Assert.Same(v, recs[1].Properties["kMDItemContentTypeTree"]);
    }

    [Fact]
    public void Liveness_never_stats_a_symlink_target_and_refuses_symlink_parents()
    {
        if (OperatingSystem.IsWindows()) return;
        var dir = Directory.CreateTempSubdirectory();
        var locked = Path.Combine(dir.FullName, "locked");
        try
        {
            var inner = Directory.CreateDirectory(Path.Combine(locked, "inner"));
            var leaf = Path.Combine(dir.FullName, "leaf");
            File.CreateSymbolicLink(leaf, inner.FullName);
            File.SetUnixFileMode(locked, UnixFileMode.None); // a stat of the target would now fail with EACCES
            // Present without ever examining the target: a followed stat would have been Undeterminable.
            Assert.Equal(MacDeletedCollector.Liveness.Present, MacDeletedCollector.CheckLiveness(leaf));
            Assert.Equal(MacDeletedCollector.Liveness.Undeterminable, MacDeletedCollector.CheckLiveness(Path.Combine(leaf, "x")));
            var real = Directory.CreateDirectory(Path.Combine(dir.FullName, "real")); File.WriteAllText(Path.Combine(real.FullName, "f"), "x");
            Assert.Equal(MacDeletedCollector.Liveness.Present, MacDeletedCollector.CheckLiveness(Path.Combine(real.FullName, "f")));
            Assert.Equal(MacDeletedCollector.Liveness.ProvablyAbsent, MacDeletedCollector.CheckLiveness(Path.Combine(real.FullName, "gone")));
        }
        finally { File.SetUnixFileMode(locked, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); dir.Delete(true); }
    }

    [Fact]
    public void Liveness_refuses_network_mounts_case_insensitively_and_the_mount_table_is_readable()
    {
        if (!OperatingSystem.IsMacOS()) return;
        Assert.Equal(MacDeletedCollector.Liveness.Undeterminable, MacDeletedCollector.CheckLiveness("/System/Volumes/Data/home/u/f"));
        Assert.Equal(MacDeletedCollector.Liveness.Undeterminable, MacDeletedCollector.CheckLiveness("/NET/h"));
        Assert.Contains(MacDeletedCollector.ReadMountTable(), m => m.Type == "apfs" && m.MountPoint.Length > 0); // right offsets read a real type and mount point
    }
}
