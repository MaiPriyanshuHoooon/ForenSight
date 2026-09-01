using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Email-shaped values that are not a person. Every case here is a real value taken from the
/// 2026-08-31 Linux sweep, which reported 356 email hits — all Medium, and Medium is exempt from the
/// report's volume cap, so they sit permanently alongside the ~100 checksum-validated
/// Aadhaar/card/IBAN findings that were the actual result.
/// The negative cases matter as much: this must not become a vendor-domain denylist.
/// </summary>
public sealed class PiiVendorMetadataTests
{
    [Theory]
    [InlineData("ubuntu-devel-discuss@lists.ubuntu.com")] // reported 50x on the measured sweep
    [InlineData("ubuntu-x@lists.ubuntu.com")]
    [InlineData("dm-devel@lists.linux.dev")]         // reported 11x on the same sweep
    [InlineData("debian-gcc@lists.debian.org")]
    [InlineData("noreply@github.com")]
    [InlineData("postmaster@example.org")]
    public void Mailing_lists_and_role_mailboxes_are_vendor_metadata(string email) =>
        Assert.True(PiiEngine.IsVendorMetadataAddress(email));

    [Theory]
    [InlineData("alice@mozilla.org")]        // a real person who works at a vendor
    [InlineData("ubuntu-dock@ubuntu.com")]   // a GNOME extension id: NOT covered, by design -- see
                                             // IsVendorMetadataAddress on why this stays reported
    [InlineData("suspect@gmail.com")]
    [InlineData("listserv@ubuntu.com")]      // 'lists' must be a DOMAIN LABEL, not a substring
    [InlineData("enlists@example.com")]
    [InlineData("noreplyx@example.com")]     // role match is exact, not a prefix
    public void A_persons_address_is_never_suppressed(string email) =>
        Assert.False(PiiEngine.IsVendorMetadataAddress(email));

    [Fact]
    public void A_malformed_value_is_not_treated_as_vendor_metadata()
    {
        Assert.False(PiiEngine.IsVendorMetadataAddress("no-at-sign"));
        Assert.False(PiiEngine.IsVendorMetadataAddress("@lists.ubuntu.com"));
        Assert.False(PiiEngine.IsVendorMetadataAddress("trailing@"));
    }

    [Fact]
    public void A_webextension_id_in_the_extensions_sub_artifact_is_not_an_email()
    {
        // WebExtension ids are SPECIFIED as either a GUID or "extension@domain", so these are
        // identifiers by format definition. The browser collector carries them in 'name'.
        var hits = PiiEngine.FindMatches("name", "formautofill@mozilla.org", "Extensions", out _, out _);
        Assert.Empty(hits);
    }

    [Fact]
    public void The_same_value_in_an_ordinary_field_is_still_reported()
    {
        // The exemption is about a field whose FORMAT is defined as email-shaped — not about the
        // value, and not about which module produced it.
        var hits = PiiEngine.FindMatches("name", "formautofill@mozilla.org", "Document Content", out _, out _);
        Assert.NotEmpty(hits);
    }

    [Fact]
    public void Suppressed_vendor_addresses_are_counted_so_the_caller_can_disclose_them()
    {
        PiiEngine.FindMatches("publisher", "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>",
            "Installed Applications", out _, out var vendorSkipped);

        Assert.Equal(1, vendorSkipped);
    }
}
