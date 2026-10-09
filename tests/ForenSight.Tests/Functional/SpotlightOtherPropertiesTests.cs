using System.Text;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// M2-5, measured on the M0-R whole-disk exhibit of 2026-09-22. <c>other_properties</c> shipped the
/// whole property list as one raw <c>key=value</c> string — 4.96 MB across 1,870 rows before M2-4,
/// 812,523 characters across the 671 rows that survive it. Raw <c>kMDItem*</c> names violate §4A and
/// undecoded <c>0x62706C697374…</c> blobs violate §4B, on the same ruling auditd's hex
/// <c>PROCTITLE</c> got.
///
/// <b>The proposal as written was for three keys, and measuring it changed the answer.</b> 83% of
/// the surviving rows are the user's own contacts (353) and calendar events (204), and their entire
/// evidentiary payload — name, phone number, nickname, appointment start, end and calendar — was
/// inside that dump. Promoting only title/displayName/keywords would have left every phone number
/// and every appointment buried in it.
///
/// The KEEP assertions here are the important ones.
/// </summary>
public sealed class SpotlightOtherPropertiesTests
{
    private static SpotlightStoreParser.SpotlightRecord MakeRecord(params (string Key, string Value)[] props) =>
        new(0x100, 0, 0, null, props.ToDictionary(p => p.Key, p => p.Value));

    private static ForenSight.Core.Fact MergeOne(params (string Key, string Value)[] props)
    {
        var generations = new List<(string, IReadOnlyList<SpotlightStoreParser.SpotlightRecord>)>
        {
            ("store.db", new[] { MakeRecord(props) }),
        };
        return Assert.Single(MacSpotlightCollector.MergeGenerationsIntoFacts("test.mac", "/", "/store", generations));
    }

    // ── §4B: the user's evidence gets its own named column ────────────────────────────────────────
    // A verbatim contact row from the real exhibit (item 2008F349-…:ABPerson). Before M2-5 every one
    // of these values was inside a 1,210-character string.
    [Fact]
    public void A_contacts_name_phone_and_nickname_are_promoted_out_of_the_dump()
    {
        var f = MergeOne(
            ("kMDItemContentType", "public.contact"),
            ("kMDItemDisplayName", "Nitu Bhaiya"),
            ("kMDItemAlternateNames", "Nitu | Bhaiya"),
            ("kMDItemPhoneNumbers", "987-378-5818"),
            ("kMDItemContentCreationDate", "2023-02-09T13:15:11.6203900+00:00"));

        Assert.Equal("Nitu Bhaiya", f.Fields["title"]);
        Assert.Equal("Nitu | Bhaiya", f.Fields["contact_alternate_names"]);
        Assert.Equal("987-378-5818", f.Fields["contact_phone_numbers"]);
        Assert.Equal("2023-02-09T13:15:11.6203900+00:00", f.Fields["content_created_utc"]);
        // Promoted means MOVED, not copied — the raw name must not also survive in the dump.
        Assert.DoesNotContain("kMDItemPhoneNumbers", f.Fields.GetValueOrDefault("other_properties") ?? "");
    }

    [Fact]
    public void Alternate_names_repeating_the_file_name_are_dropped_and_genuine_ones_kept()
    {
        var same = MergeOne(("_kMDItemFileName", "Shot 1.png"), ("kMDItemAlternateNames", "shot 1.PNG"));
        Assert.DoesNotContain("contact_alternate_names", same.Fields.Keys);
        var colon = MergeOne(("_kMDItemFileName", "x_GMT+5:30.fcpbundle"), ("kMDItemAlternateNames", "x_GMT+5/30.fcpbundle"));
        Assert.DoesNotContain("contact_alternate_names", colon.Fields.Keys);
        var real = MergeOne(("_kMDItemFileName", "Shot 1.png"), ("kMDItemAlternateNames", "Shot 1 | Holiday"));
        Assert.Equal("Holiday", real.Fields["contact_alternate_names"]);
    }

    [Fact]
    public void A_calendar_events_start_end_and_calendar_are_promoted_out_of_the_dump()
    {
        var f = MergeOne(
            ("kMDItemContentType", "public.calendar-event"),
            ("kMDItemStartDate", "2027-04-14T18:30:00.0000000+00:00"),
            ("kMDItemEndDate", "2027-04-15T18:29:59.0000000+00:00"),
            ("kMDItemContainerDisplayName", "India Holidays"));

        Assert.Equal("2027-04-14T18:30:00.0000000+00:00", f.Fields["event_start_utc"]);
        Assert.Equal("2027-04-15T18:29:59.0000000+00:00", f.Fields["event_end_utc"]);
        Assert.Equal("India Holidays", f.Fields["event_calendar"]);
    }

    // kMDItemTitle and kMDItemDisplayName are near-disjoint on the real exhibit (256 and 397 rows,
    // overlapping on 26 — identical on all 26). One column takes either; DisplayName wins.
    [Fact]
    public void Title_falls_back_to_kMDItemTitle_and_display_name_wins_when_both_are_present()
    {
        Assert.Equal("Toggle Wi-Fi", MergeOne(("kMDItemTitle", "Toggle Wi-Fi")).Fields["title"]);
        Assert.Equal("Display", MergeOne(("kMDItemDisplayName", "Display"), ("kMDItemTitle", "Title")).Fields["title"]);
    }

    // ── §4A/§4C: what is dropped, and the one that was checked and KEPT ───────────────────────────
    [Theory]
    [InlineData("_kMDItemStartDateWeekdayOrdinal")] // derived arithmetic on the kept kMDItemStartDate
    [InlineData("_kMDItemEndDateYear")]             // …and on the kept kMDItemEndDate
    [InlineData("kMDItemRole")]                     // present on 353 rows, empty on all 353
    [InlineData("_kMDItemAppEntityPriority")]       // "0" on all 577
    [InlineData("kMDItemRelatedUniqueIdentifier")]  // == com_apple_mobilecal_calendarItemIdentifier 204/204
    [InlineData("kMDItemEmbeddingVersion")]         // on-device ML bookkeeping
    [InlineData("MDItemThumbnailBundleID")]         // thumbnail render state (§2)
    public void An_indexer_bookkeeping_key_is_dropped(string key)
    {
        var f = MergeOne(("kMDItemContentType", "public.contact"), (key, "x"), ("kMDItemDisplayName", "keep me"));
        Assert.DoesNotContain(key, f.Fields.GetValueOrDefault("other_properties") ?? "");
    }

    // kMDItemAppEntityTitle is identical to kMDItemDisplayName on 359/359 rows carrying BOTH, so
    // dropping it as redundant measured perfectly — on the intersection. Measured on the UNION it is
    // the ONLY title on exactly one row of the real exhibit ("Mentos Zindagi"): the 218 rows lacking
    // a display name carry kMDItemTitle, which is promoted anyway. One row, and a fallback costs
    // nothing, so it is a fallback rather than a drop.
    [Fact]
    public void An_app_entity_title_becomes_the_title_when_no_display_name_exists()
    {
        Assert.Equal("Mentos Zindagi", MergeOne(("kMDItemAppEntityTitle", "Mentos Zindagi")).Fields["title"]);

        // …and is absorbed, not duplicated, when a display name IS present.
        var f = MergeOne(("kMDItemDisplayName", "Nitu Bhaiya"), ("kMDItemAppEntityTitle", "Nitu Bhaiya"));
        Assert.Equal("Nitu Bhaiya", f.Fields["title"]);
        Assert.DoesNotContain("kMDItemAppEntityTitle", f.Fields.GetValueOrDefault("other_properties") ?? "");
    }

    // A measured recall loss, not a tidiness rule: kMDItemDescription is present but EMPTY on a row
    // whose _kMDItemSnippet holds real text, so first-match-wins took the empty one and dropped the
    // populated one. An empty value never claims a column.
    [Fact]
    public void An_empty_higher_priority_source_does_not_shadow_a_populated_fallback()
    {
        var f = MergeOne(("kMDItemDescription", ""), ("_kMDItemSnippet", "B"));
        Assert.Equal("B", f.Fields["description"]);
        // …and the empty source does not fall back into the dump as a bare "kMDItemDescription=".
        Assert.DoesNotContain("kMDItemDescription", f.Fields.GetValueOrDefault("other_properties") ?? "");
    }

    // Caught by the M6B sweep, not by review: the empty-value guard above had left 35 bare "key="
    // pairs in other_properties — and those three promoted sources were the ONLY empty-valued pairs in
    // the whole artifact, i.e. every one of them existed because promotion had declined it.
    [Fact]
    public void An_empty_promoted_source_leaves_no_bare_key_in_the_dump()
    {
        var f = MergeOne(("kMDItemTitle", ""), ("kMDItemAppEntityTitle", ""), ("_kMDItemSerialNumber", "2"));
        Assert.Equal("_kMDItemSerialNumber=2", f.Fields["other_properties"]);
        Assert.DoesNotContain("title", f.Fields.Keys); // no empty column either
    }

    // The obvious dedup that was MEASURED AND REJECTED: these two look like duplicate UUIDs and match
    // on only 354 of the 577 rows carrying both (61%), so dropping either loses 223 rows of identity.
    [Fact]
    public void The_two_near_duplicate_identifier_keys_are_both_kept()
    {
        var f = MergeOne(
            ("_kMDItemExternalID", "2008F349-6F9C-49F9-BB77-16AD9839F08D:ABPerson"),
            ("_kMDItemAppEntityInstanceIdentifier", "A-DIFFERENT-UUID"));
        var other = f.Fields["other_properties"]!;
        Assert.Contains("_kMDItemExternalID=", other);
        Assert.Contains("_kMDItemAppEntityInstanceIdentifier=", other);
    }

    // kMDItemAccountHandles mixes real phone numbers with localized UI strings on the real exhibit,
    // so it has no single meaning to name a column after. It stays visible and unclaimed.
    [Fact]
    public void An_ambiguous_key_is_neither_promoted_nor_dropped()
    {
        var f = MergeOne(("kMDItemAccountHandles", "+919315037437"));
        Assert.Contains("kMDItemAccountHandles=+919315037437", f.Fields["other_properties"]);
        Assert.DoesNotContain("contact_phone_numbers", f.Fields.Keys);
    }

    // ── The separator collision (§4A) ─────────────────────────────────────────────────────────────
    // A multi-valued property's own elements are joined with " | " by the parser. Joining PAIRS with
    // the same separator made "kMDItemAlternateNames=Nitu | Bhaiya" read as a property called
    // "Bhaiya" — 338 real keys became 45,914 apparent ones on the real exhibit.
    [Fact]
    public void A_multi_valued_element_is_never_mistakable_for_a_new_key()
    {
        var f = MergeOne(("kMDItemAccountHandles", "one | two"), ("_kMDItemSerialNumber", "2"));
        var pairs = f.Fields["other_properties"]!.Split(" · ");
        Assert.All(pairs, p => Assert.Contains("=", p));
        Assert.Equal(2, pairs.Length);
    }

    // ── §4B: blobs ────────────────────────────────────────────────────────────────────────────────
    // THE RULE THAT WAS REJECTED BY MEASURING: a blanket "(binary value)" marker. 26 of the 77 blob
    // values on the real host are >85% printable, and this one — the verbatim head of
    // com_apple_shortcuts_tool_invocation_summary — is the shortcut's own human-readable summary.
    // A marker would have deleted it.
    [Fact]
    public void A_blob_carrying_readable_text_yields_that_text_not_hex_and_not_a_marker()
    {
        var blob = Encoding.ASCII.GetBytes("bplist00\u0000\u0000formatString\u0000${operation} Wi-Fi\u0000\u0001\u0002");
        var decoded = SpotlightStoreParser.DecodeBlobRegion(blob, 0, blob.Length);

        Assert.Contains("${operation} Wi-Fi", decoded);
        Assert.Contains("formatString", decoded);
        Assert.DoesNotContain("0x", decoded);
    }

    [Fact]
    public void A_blob_with_no_readable_text_is_disclosed_as_undecoded_never_silently_emptied()
    {
        var blob = new byte[] { 0x00, 0x01, 0x86, 0xA0, 0x02, 0x03 };
        var decoded = SpotlightStoreParser.DecodeBlobRegion(blob, 0, blob.Length);

        Assert.Contains("6 byte(s)", decoded);
        Assert.Contains("no decodable text", decoded);
    }

    // Runs of three or fewer are coincidental bytes, not text — pinned so a future widening is a
    // deliberate change rather than a drift into noise.
    [Fact]
    public void A_run_shorter_than_four_characters_is_not_reported_as_text()
    {
        var blob = Encoding.ASCII.GetBytes("ab\u0000cd\u0000REALTEXT\u0000ef");
        Assert.Equal("REALTEXT", SpotlightStoreParser.DecodeBlobRegion(blob, 0, blob.Length));
    }

    // The preview is capped at 128 bytes upstream, so a longer blob must SAY it was truncated rather
    // than presenting a partial read as the whole value.
    [Fact]
    public void A_blob_longer_than_the_preview_cap_discloses_the_truncation()
    {
        var blob = Encoding.ASCII.GetBytes(new string('A', 200));
        var decoded = SpotlightStoreParser.DecodeBlobRegion(blob, 0, blob.Length);

        Assert.EndsWith("…", decoded);
        Assert.Equal(128, decoded.TrimEnd('…', ' ').Length);
    }
}
