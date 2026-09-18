using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D3: boundary coverage for the shared bounded Unix-epoch conversion helper that every fixed
/// call site (macOS TCC/Gatekeeper, APFS raw recovery, Linux wtmp/rpm/auditd, Windows registry
/// InstallDate) now routes through instead of an unguarded DateTimeOffset.FromUnixTime*. The whole
/// point is that an out-of-range value degrades that one field to null and never throws.
/// </summary>
public sealed class EpochTimeTests
{
    private static readonly long MinSeconds = DateTimeOffset.MinValue.ToUnixTimeSeconds();
    private static readonly long MaxSeconds = DateTimeOffset.MaxValue.ToUnixTimeSeconds();
    private static readonly long MinMilliseconds = DateTimeOffset.MinValue.ToUnixTimeMilliseconds();
    private static readonly long MaxMilliseconds = DateTimeOffset.MaxValue.ToUnixTimeMilliseconds();

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(long.MinValue)]
    [InlineData(0)]
    [InlineData(-1)]
    public void FromUnixSeconds_out_of_range_or_non_positive_is_null(long seconds) =>
        Assert.Null(EpochTime.FromUnixSeconds(seconds));

    // The lower bound is 1, NOT DateTimeOffset.MinValue: every call site this helper replaced already
    // treated <= 0 as "absent" (r.TvSec == 0, seconds > 0, nanos <= 0), and a NEGATIVE epoch off a
    // suspect-controlled field is corruption, not a pre-1970 event worth reporting. Asserted so a later
    // change cannot quietly start emitting year-0001 timestamps into the report.
    [Fact]
    public void FromUnixSeconds_representable_limits_are_one_and_max_not_DateTimeOffset_MinValue()
    {
        Assert.NotNull(EpochTime.FromUnixSeconds(1));
        Assert.NotNull(EpochTime.FromUnixSeconds(MaxSeconds));
        Assert.Null(EpochTime.FromUnixSeconds(MaxSeconds + 1));
        Assert.Null(EpochTime.FromUnixSeconds(MinSeconds));
    }

    [Fact]
    public void FromUnixSeconds_ordinary_value_matches_unguarded_conversion() =>
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000), EpochTime.FromUnixSeconds(1700000000));

    [Theory]
    [InlineData(long.MaxValue)]
    [InlineData(long.MinValue)]
    [InlineData(0)]
    [InlineData(-1)]
    public void FromUnixMilliseconds_out_of_range_or_non_positive_is_null(long ms) =>
        Assert.Null(EpochTime.FromUnixMilliseconds(ms));

    [Fact]
    public void FromUnixMilliseconds_representable_limits_are_one_and_max_not_DateTimeOffset_MinValue()
    {
        Assert.NotNull(EpochTime.FromUnixMilliseconds(1));
        Assert.NotNull(EpochTime.FromUnixMilliseconds(MaxMilliseconds));
        Assert.Null(EpochTime.FromUnixMilliseconds(MaxMilliseconds + 1));
        Assert.Null(EpochTime.FromUnixMilliseconds(MinMilliseconds));
    }

    // D3 item 9: LinuxAuditCollector combined sec*1000L + msec BEFORE any range check, so a huge
    // parsed `sec` could overflow a long and wrap to an unpredictable value before
    // FromUnixTimeMilliseconds ever saw it. FromUnixSecondsAndMilliseconds bounds `seconds`
    // FIRST -- the multiply that used to overflow is never reached for an out-of-range input.
    [Fact]
    public void FromUnixSecondsAndMilliseconds_bounds_seconds_before_multiplying_avoiding_overflow()
    {
        Assert.Null(EpochTime.FromUnixSecondsAndMilliseconds(long.MaxValue, 999));
        Assert.Null(EpochTime.FromUnixSecondsAndMilliseconds(long.MinValue, 0));
        Assert.Null(EpochTime.FromUnixSecondsAndMilliseconds(0, 0));
    }

    [Fact]
    public void FromUnixSecondsAndMilliseconds_ordinary_value_matches_unguarded_conversion() =>
        Assert.Equal(
            DateTimeOffset.FromUnixTimeMilliseconds(1622547600L * 1000L + 123),
            EpochTime.FromUnixSecondsAndMilliseconds(1622547600, 123));
}
