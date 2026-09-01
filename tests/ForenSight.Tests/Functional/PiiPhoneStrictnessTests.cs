using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Phone-number strictness, built from the ACTUAL values a real Linux sweep reported (2026-08-31):
/// 160 of 187 pii:Phone hits were machine numbers. Every rejection case below is a verbatim value
/// from that run, and every acceptance case is a genuine number from the same run's evidence
/// document — so this fixture fails if either the precision or the recall regresses.
/// </summary>
public sealed class PiiPhoneStrictnessTests
{
    private static bool Matches(string text) =>
        PiiEngine.FindMatches("message", text).Any(h => h.Kind == PiiKind.Phone);

    [Theory]
    [InlineData("4294967295")]  // UINT32_MAX — auditd's "unset" sentinel. 112 of 187 hits, alone.
    [InlineData("2147483647")]
    [InlineData("2147483648")]  // 2 GiB
    [InlineData("6442450944")]  // 6 GiB
    [InlineData("4823449600")]  // BitTorrent total, an exact MiB multiple
    [InlineData("9646899200")]
    [InlineData("2952790016")]
    public void A_machine_magnitude_is_not_a_phone_number(string value) =>
        Assert.False(Matches(value));

    [Theory]
    [InlineData("m=+4.127956462")]   // Go monotonic clock reading in a container log line
    [InlineData("m=+50.817233816")]
    [InlineData("m=+58.182709352")]
    [InlineData("m=+5.895177049")]
    [InlineData("m=+13.357114881")]
    public void An_elapsed_time_reading_is_not_a_phone_number(string value) =>
        Assert.False(Matches(value));

    [Theory]
    [InlineData("+91 98765 43210")]
    [InlineData("+91 91234 56780")]
    [InlineData("+91 70123 45678")]
    [InlineData("+1 (415) 555-0142")]
    [InlineData("+1 415 555-0142")]
    [InlineData("9876543210")]
    public void A_real_contact_number_is_still_reported(string value) =>
        Assert.True(Matches(value), $"recall regression: {value} is a genuine phone number");

    [Fact]
    public void A_dotted_phone_format_survives_the_decimal_rule()
    {
        // The decimal rule keys on ONE dot with a long tail. A dotted phone number has several dots
        // and phone-sized groups, so it must not be caught by it.
        Assert.True(Matches("555.123.4567"));
    }

    [Theory]
    [InlineData("9876543210")]  // a value that IS a real phone shape, in a field that cannot hold one
    [InlineData("3435973836")]  // 0xCCCCCCCC — a fill pattern, and NOT a MiB multiple, so only the
                                // field name rejects it. Left as a field-gate case deliberately
                                // rather than growing the value rule a special case per constant.
    public void A_transfer_total_field_is_gated_by_name_as_well(string value)
    {
        Assert.Empty(PiiEngine.FindMatches("bytes_downloaded", value));
        Assert.Empty(PiiEngine.FindMatches("bytes_uploaded", value));
    }
}
