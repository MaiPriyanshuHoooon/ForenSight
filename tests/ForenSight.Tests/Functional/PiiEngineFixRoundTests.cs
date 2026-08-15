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
}
