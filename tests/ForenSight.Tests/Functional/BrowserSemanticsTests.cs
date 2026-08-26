using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

public class BrowserSemanticsTests
{
    [Theory]
    [InlineData("identifier", "Username / login ID")]
    [InlineData("ctl00$txtEmail", "Email address")]
    [InlineData("shipping_street_address", "Street address")]
    [InlineData("cardNumber", "Payment card")]
    [InlineData("zzz_unknown_widget", null)]
    public void Autofill_field_names_map_to_readable_categories(string field, string? expected) =>
        Assert.Equal(expected, BrowserSemantics.AutofillFieldCategory(field));

    [Theory]
    [InlineData("drive.google.com", "Cloud Storage")]
    [InlineData(".binance.com", "Cryptocurrency")]
    [InlineData("www.hdfcbank.com", "Banking / Finance")]
    [InlineData("example.invalid", null)]
    public void Cookie_hosts_map_to_site_categories(string host, string? expected) =>
        Assert.Equal(expected, BrowserSemantics.SiteCategory(host));

    [Fact]
    public void Account_hint_reads_cookie_name_and_path()
    {
        Assert.Equal("signed-in session", BrowserSemantics.AccountHint("sessionid", "/"));
        Assert.Contains("jdoe", BrowserSemantics.AccountHint("prefs", "/users/jdoe"));
        Assert.Null(BrowserSemantics.AccountHint("_ga", "/"));
    }

    [Fact]
    public void Search_terms_are_decoded_out_of_result_urls()
    {
        var (term, engine) = BrowserSemantics.SearchTermFromUrl("https://www.google.com/search?q=how+to+wipe+a+drive&ie=UTF-8");
        Assert.Equal("how to wipe a drive", term);
        Assert.Equal("www.google.com", engine);
        Assert.Null(BrowserSemantics.SearchTermFromUrl("https://example.invalid/page?q=x").Term);
        Assert.Null(BrowserSemantics.SearchTermFromUrl("not a url").Term);
    }

    /// <summary>The 1601-01-01 regression: Chromium's autofill table writes UNIX SECONDS, not the
    /// 1601-microseconds every other browser store uses. 1628938817 is a real value read off this
    /// host's Chrome 'Profile 1'.</summary>
    [Fact]
    public void Autofill_timestamps_decode_from_unix_seconds_not_the_1601_epoch()
    {
        Assert.Equal(2021, BrowserSqliteAcquisition.FromChromeAutofillTime(1628938817)!.Value.Year);
        // A genuine 1601-microsecond value still decodes correctly.
        Assert.Equal(2021, BrowserSqliteAcquisition.FromChromeAutofillTime(13273736817000000)!.Value.Year);
        Assert.Null(BrowserSqliteAcquisition.FromChromeAutofillTime(0));
    }
}
