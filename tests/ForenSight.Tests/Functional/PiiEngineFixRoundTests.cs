using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Regression tests for the Gateway #4 PII engine false-positive fix round (real -m all scan of
/// this Mac, docs/RESUME-HERE.md: ~24,000 PII Hits, ~23,200 were pii:Phone with
/// checksumValid=False — IP octets from network-connection facts and digit runs inside
/// browser-history URLs; +895 pii:CreditCard = Luhn passing on random digit runs in URLs/tokens).
/// Each fixture below proves one exact false-positive class is now suppressed, WITHOUT weakening
/// true-positive detection of a genuinely formatted phone/card in ordinary text fields.
/// Synthetic fixtures only.
/// </summary>
public sealed class PiiEngineFixRoundTests
{
    // ---- (a) IP octets in a network-connection field must never read as a phone ----------------
    [Fact]
    public void ForeignAddress_field_with_an_IP_octet_run_produces_no_phone_finding()
    {
        var hits = PiiEngine.FindMatches("foreign_address", "150.223.108");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void A_full_four_octet_IP_in_a_generic_text_field_is_still_rejected_by_shape_alone()
    {
        // Field-name gating is a second layer, not the only one — even in a field NOT on the
        // denylist, a genuinely IP-shaped value (every dot-separated part <= 255) must not read
        // as a phone.
        var hits = PiiEngine.FindMatches("content", "connected from 150.223.108.199 just now");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    // ---- (b) a long digit run inside a browser-history URL field must not read as phone/card ---
    [Fact]
    public void Browser_url_field_with_a_long_digit_run_produces_no_phone_or_card_finding()
    {
        var hits = PiiEngine.FindMatches("url", "https://example.com/watch?v=12345678901234567&t=90");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.CreditCard);
    }

    // ---- (c) a REAL formatted phone in an ordinary document-text field must still fire ---------
    [Fact]
    public void Indian_mobile_format_with_country_code_in_a_text_field_still_fires_as_phone()
    {
        var hits = PiiEngine.FindMatches("content", "reach me at +91 98765 43210 anytime");

        Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void NANP_format_with_area_code_in_a_text_field_still_fires_as_phone()
    {
        var hits = PiiEngine.FindMatches("content", "call the office at (212) 555-0173 today");

        Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    // ---- (d) a REAL card in an ordinary text field must still fire -------------------------------
    [Fact]
    public void Grouped_card_number_in_a_text_field_still_fires_as_card()
    {
        var hits = PiiEngine.FindMatches("content", "card 4111 1111 1111 1111 was charged");

        var card = Assert.Single(hits, h => h.Kind == PiiKind.CreditCard);
        Assert.True(card.ChecksumValid);
    }

    // ---- (e) a Luhn-passing random 16-digit substring inside a URL field must not read as card --
    [Fact]
    public void Luhn_passing_digit_run_inside_a_url_field_produces_no_card_finding()
    {
        // 9999123456789016 is Luhn-valid (mod-10 checksum passes) but starts with "9999" — no
        // known card network's IIN prefix — and it carries no space/dash separators, so on its
        // own shape it would already fail IsPlausibleCard; the field-name gate is the belt-and-
        // suspenders layer proven here.
        var hits = PiiEngine.FindMatches("url", "https://example.com/track/9999123456789016");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.CreditCard);
    }

    [Fact]
    public void Luhn_passing_but_unbranded_digit_run_in_a_generic_text_field_is_also_rejected_by_shape()
    {
        // Same digit run, NOT in a denylisted field, and with no human grouping — shape alone
        // (no separator, no recognized IIN prefix) must reject it too, since Luhn alone accepts
        // ~10% of arbitrary digit runs.
        var hits = PiiEngine.FindMatches("content", "reference token 9999123456789016 attached");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.CreditCard);
    }

    // ---- residual FP class surfaced by the real -m all verification scan (this fix round) -----
    [Fact]
    public void Process_cmdline_field_with_a_Visa_shaped_argument_produces_no_card_or_phone_finding()
    {
        // Observed on a real scan: a process's command-line argument that happens to be a
        // 19-digit run starting with "4" satisfies the Visa IIN-prefix/length rule on shape
        // alone — cmdline is never a card/phone-bearing field.
        var hits = PiiEngine.FindMatches("cmdline", "run --session-id 4397116568606411964 --foo");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.CreditCard);
        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void Download_target_path_field_with_a_dashed_digit_run_produces_no_phone_finding()
    {
        var hits = PiiEngine.FindMatches("target_path", "/Users/x/Downloads/report-2025-2616.pdf");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void Extension_version_field_with_a_dotted_number_produces_no_phone_finding()
    {
        var hits = PiiEngine.FindMatches("version", "9221.427");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    // ---- VM Lab-Mode run, 2026-08-15: 54,587 PII hits, 54,457 of them phone matches, EVERY one a
    // Windows build number inside a WinSxS component filename. A version string is not a phone
    // number regardless of which field carries it, so this is a value-shape rule, not another entry
    // in the field-name deny list — 'file_name' on a full $MFT timeline is exactly where a real
    // phone-number filename would show up, and blanket-gating it would lose the lead.
    [Theory]
    [InlineData("26100.8972")]        // the flood: Windows 11 24H2 build number
    [InlineData("15920.100")]
    [InlineData("1000.26100.8972")]   // same disease with one more group
    [InlineData("26120.26100.9168")]
    [InlineData("9221.427")]
    public void A_dotted_build_number_in_a_filename_is_not_a_phone_number(string buildNumber)
    {
        var hits = PiiEngine.FindMatches(
            "file_name", $"microsoft-windows-servicing-adm_31bf3856ad364e35_{buildNumber}_none.manifest");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("555.123.4567")]
    [InlineData("+1.555.123.4567")]
    [InlineData("212-555-0173")]
    [InlineData("98765 43210")]
    public void A_genuine_phone_number_in_a_filename_still_matches(string phone)
    {
        var hits = PiiEngine.FindMatches("file_name", $"call-log-{phone}.txt");

        Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    // ================================================================================================
    // PRECISION ROUND 2 — reported bug: "even 6-7 digits is considered to be a phone number".
    // The bare-national floor is now ten digits (eleven admitted for a leading trunk/long-distance
    // digit); short national schemes survive via the international form, which declares itself.
    // ================================================================================================

    [Theory]
    [InlineData("ext 555-0173 for support")]              // 7 digits — the reported bug
    [InlineData("order 12-345-678 shipped")]              // 8 digits
    [InlineData("ref 123-456-789 attached")]              // 9 digits
    public void A_bare_digit_run_shorter_than_ten_digits_is_no_longer_a_phone_number(string text)
    {
        var hits = PiiEngine.FindMatches("content", text);

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("licence 1234-5678-9012 issued")]         // 12 digits, no country code
    [InlineData("serial 12345-67890-12345 printed")]      // 15 digits, no country code
    public void A_bare_digit_run_longer_than_eleven_digits_is_no_longer_a_phone_number(string text)
    {
        var hits = PiiEngine.FindMatches("content", text);

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("call 9876543210 today", "9876543210")]           // 10, bare
    [InlineData("call 98765 43210 today", "98765 43210")]         // 10, bare, separated
    [InlineData("dial 1-212-555-0173 now", "212-555-0173")]       // the NANP "1" is a trunk digit, not part of the number
    [InlineData("ring 020 7946 0958 please", "020 7946 0958")]    // 11, European trunk prefix
    public void A_ten_or_eleven_digit_national_number_still_fires(string text, string expected)
    {
        var hits = PiiEngine.FindMatches("content", text);

        var phone = Assert.Single(hits, h => h.Kind == PiiKind.Phone);
        Assert.Equal(expected, phone.MatchedValue);
    }

    /// <summary>The countries that genuinely do not use ten digits are not lost — they are admitted
    /// through the international form, which is the writer declaring the value is a phone number.</summary>
    [Theory]
    [InlineData("+47 22 12 34 56")]     // Norway — 8 national digits
    [InlineData("+852 2544 1234")]      // Hong Kong — 8 national digits
    [InlineData("+45 33 12 34 56")]     // Denmark — 8 national digits
    [InlineData("+354 555 1234")]       // Iceland — 7 national digits
    public void A_short_national_number_written_internationally_still_fires(string phone)
    {
        var hits = PiiEngine.FindMatches("content", $"contact {phone} for details");

        Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void A_plus_prefixed_run_whose_country_code_starts_with_zero_is_not_a_phone_number()
    {
        // No ITU country code begins with 0, so this is a signed value, not a dialable number.
        var hits = PiiEngine.FindMatches("content", "delta +0 555 123 4567 units");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("000-000-0000")]
    [InlineData("999 999 9999")]
    [InlineData("5555555555")]
    public void A_placeholder_digit_run_is_not_reported_as_a_phone_number(string filler)
    {
        // Correctly SHAPED and correctly LENGTHED — no length rule can reject these, and every one
        // of them is a form template or test fixture rather than somebody's contact number.
        var hits = PiiEngine.FindMatches("content", $"phone: {filler}");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("path", "/Applications/Foo.app/Contents/1234-5678-9012")]
    [InlineData("sha256", "9876543210 1234567890")]
    [InlineData("serial_number", "212-555-0173")]
    [InlineData("port", "9876543210")]
    public void Machine_generated_identifier_fields_never_yield_a_phone_number(string field, string value)
    {
        var hits = PiiEngine.FindMatches(field, value);

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    // ---- UPI: the suffix has to be a handle NPCI actually assigned -------------------------------

    [Theory]
    [InlineData("root@localhost")]
    [InlineData("postgres@db")]
    [InlineData("build@runner")]
    [InlineData("www-data@nginx")]
    public void A_bare_user_at_host_string_is_no_longer_reported_as_a_UPI_id(string text)
    {
        var hits = PiiEngine.FindMatches("content", $"log line: {text} connected");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.UpiId);
    }

    [Theory]
    [InlineData("priyanshu@okhdfcbank")]
    [InlineData("9876543210@ybl")]
    [InlineData("suspect.name@paytm")]
    [InlineData("acct1@oksbi")]
    public void A_real_UPI_virtual_payment_address_still_fires(string vpa)
    {
        var hits = PiiEngine.FindMatches("content", $"paid to {vpa} on Tuesday");

        Assert.Contains(hits, h => h.Kind == PiiKind.UpiId && h.MatchedValue == vpa);
    }

    // ---- email: a retina asset file name is not an address --------------------------------------

    [Theory]
    [InlineData("icon@2x.png")]
    [InlineData("logo@3x.jpg")]
    [InlineData("sprite@2x.webp")]
    [InlineData("defaults@version.plist")]
    public void A_file_name_whose_final_label_is_an_extension_is_not_an_email_address(string fileName)
    {
        var hits = PiiEngine.FindMatches("file_name", fileName);

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Email);
        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.UpiId);
    }

    [Theory]
    [InlineData("suspect@example.com")]
    [InlineData("first.last@police.gov.uk")]
    [InlineData("contact@agency.io")]   // .io is a real ccTLD as well as a file extension — kept
    public void A_real_email_address_still_fires(string address)
    {
        var hits = PiiEngine.FindMatches("content", $"write to {address} for the file");

        Assert.Contains(hits, h => h.Kind == PiiKind.Email && h.MatchedValue == address);
    }

    // ================================================================================================
    // VERIFICATION PASS — found by running a real Lab-Mode sweep of this machine, not by unit test.
    // Both classes below were reported as findings by a build whose whole test suite was green.
    // ================================================================================================

    /// <summary>A byte counter is not a phone number, whatever the counter happens to be called.
    /// A real sweep produced five distinct *_bytes fields and reported 8589934592 — eight gibibytes —
    /// as a telephone number in each. The suffix is what carries the meaning; enumerating each new
    /// counter name as it appears loses that race by construction.</summary>
    [Theory]
    [InlineData("received_bytes")]
    [InlineData("total_bytes")]
    [InlineData("physical_ram_bytes")]
    [InlineData("pages_occupied_by_compressor_bytes")]
    [InlineData("file-backed_pages_bytes")]
    public void A_field_whose_name_ends_in_bytes_never_yields_a_phone_number(string fieldName)
    {
        var hits = PiiEngine.FindMatches(fieldName, "8589934592");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Theory]
    [InlineData("downloaded_from_url")]
    [InlineData("referrer_url")]
    [InlineData("tab_url")]
    [InlineData("payload_size")]
    [InlineData("record_count")]
    [InlineData("listen_port")]
    [InlineData("file_hash")]
    public void A_machine_generated_field_suffix_never_yields_a_phone_number(string fieldName)
    {
        var hits = PiiEngine.FindMatches(fieldName, "https://example.com/v/2312701674 and 4161089536");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    /// <summary>"caller_id" is deliberately still eligible — the suffix rule must not reach a field a
    /// phone number genuinely lives in.</summary>
    [Fact]
    public void An_id_suffix_stays_eligible_because_a_caller_id_really_is_a_phone_number()
    {
        var hits = PiiEngine.FindMatches("caller_id", "(212) 555-0173");

        Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    /// <summary>A real sweep reported "0000 0000 0000 0000" through "0005 0005 0005 0005" as 300
    /// separate card findings: correctly shaped, correctly grouped, and filler in every case.</summary>
    [Theory]
    [InlineData("0000 0000 0000 0000")]
    [InlineData("0003 0003 0003 0003")]
    [InlineData("1111 1111 1111 1111")]
    [InlineData("9999-9999-9999-9999")]
    public void A_repeated_digit_run_is_not_reported_as_a_payment_card(string filler)
    {
        var hits = PiiEngine.FindMatches("text_content", $"reference block {filler} follows");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.CreditCard);
    }

    [Fact]
    public void The_published_test_card_numbers_all_still_fire()
    {
        foreach (var pan in new[] { "4242 4242 4242 4242", "4000 0566 5566 5556", "5555 5555 5555 4444",
                                    "2223 0031 2200 3222", "3782 822463 10005", "6011 1111 1111 1117" })
        {
            var hits = PiiEngine.FindMatches("text_content", $"card {pan} on file");
            Assert.Contains(hits, h => h.Kind == PiiKind.CreditCard);
        }
    }

    // ---- (g) real windows.eventlogs scan evidence: a GUID's digit-only prefix must not be
    // reported as a card or phone, on ANY field name — this is a value-shape guard, not a
    // field-name denylist (bug report: 10,533 facts -> 5,001 false "PII Hit" findings, all one
    // repeated Microsoft-Windows-Security-Auditing provider_guid) ------------------------------
    [Fact]
    public void Leading_digits_of_a_GUID_are_not_reported_as_a_credit_card_even_on_an_unlisted_field()
    {
        // "provider_guid" is NOT on NonPhoneCardFieldNames — field-name gating alone would miss
        // this. The value itself is the Microsoft-Windows-Security-Auditing provider GUID.
        var hits = PiiEngine.FindMatches("provider_guid", "54849625-5478-4994-a5ba-3e3b0328c30d");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.CreditCard);
    }

    [Fact]
    public void A_digit_run_inside_a_GUID_is_not_reported_as_a_phone_number()
    {
        var hits = PiiEngine.FindMatches("provider_guid", "530fb9b9-c515-4472-9313-fb346f9255e3");

        Assert.DoesNotContain(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void GUID_fragment_suppression_is_disclosed_via_the_out_count()
    {
        var hits = PiiEngine.FindMatches("provider_guid", "54849625-5478-4994-a5ba-3e3b0328c30d", out var skipped);

        Assert.Empty(hits);
        Assert.True(skipped > 0);
    }

    [Fact]
    public void A_real_card_number_next_to_a_GUID_in_the_same_text_still_fires()
    {
        // The guard must reject only the GUID's own substring, not every phone/card candidate in
        // text that happens to also contain a GUID elsewhere.
        var hits = PiiEngine.FindMatches(
            "content", "session 54849625-5478-4994-a5ba-3e3b0328c30d charged card 4242 4242 4242 4242");

        Assert.Contains(hits, h => h.Kind == PiiKind.CreditCard);
    }
}
