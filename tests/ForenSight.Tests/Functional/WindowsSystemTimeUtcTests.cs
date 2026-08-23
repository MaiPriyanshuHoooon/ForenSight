using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Windows NetworkList records DateCreated/DateLastConnected as SYSTEMTIME in the machine's LOCAL
/// time. Reported that way alone, the report's newest-first sort scored every Windows Wi-Fi row as
/// undated and its UTC/local switch could not touch them — both key off an offset-bearing `*_utc`
/// value. This pins the derived UTC that fixes that, using the machine's OWN recorded bias.
/// </summary>
public class WindowsSystemTimeUtcTests
{
    /// <summary>SYSTEMTIME: wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds.</summary>
    private static byte[] SystemTime(int y, int mo, int d, int h, int mi, int s, int ms = 0)
    {
        var raw = new byte[16];
        void Put(int offset, int value) => BitConverter.GetBytes((ushort)value).CopyTo(raw, offset);
        Put(0, y); Put(2, mo); Put(4, 0); Put(6, d); Put(8, h); Put(10, mi); Put(12, s); Put(14, ms);
        return raw;
    }

    [Fact]
    public void India_local_time_converts_back_to_utc_using_the_machines_own_bias()
    {
        // Windows defines UTC = local + bias, so IST (UTC+5:30) is stored as bias -330.
        var utc = WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 8, 24, 15, 30, 0), "-330");
        Assert.Equal("2026-08-24T10:00:00.0000000Z", utc);
    }

    [Fact]
    public void A_positive_bias_zone_converts_the_other_way()
    {
        // US Eastern standard time is UTC-5, i.e. bias +300.
        Assert.Equal("2026-01-15T17:45:00.0000000Z",
            WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 1, 15, 12, 45, 0), "300"));
    }

    [Fact]
    public void Utc_zero_bias_is_the_local_reading_unchanged()
    {
        Assert.Equal("2026-03-01T08:00:00.0000000Z",
            WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 3, 1, 8, 0, 0), "0"));
    }

    [Fact]
    public void The_derived_value_is_an_offset_bearing_instant_the_report_can_sort_and_re_render()
    {
        // The whole point: it must parse as an absolute instant, which the local-only string never did.
        var utc = WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 8, 24, 15, 30, 0), "-330");
        Assert.EndsWith("Z", utc);
        Assert.Equal(new DateTimeOffset(2026, 8, 24, 10, 0, 0, TimeSpan.Zero), DateTimeOffset.Parse(utc!));
    }

    [Fact]
    public void An_unreadable_bias_yields_no_utc_rather_than_a_wrong_one()
    {
        // The local column still carries the record; inventing UTC from a missing offset would not.
        Assert.Null(WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 8, 24, 15, 30, 0), null));
        Assert.Null(WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 8, 24, 15, 30, 0), "not-a-number"));
    }

    [Fact]
    public void A_malformed_systemtime_is_null_not_a_throw()
    {
        Assert.Null(WindowsOsMetricsParsers.SystemTimeToUtc(null, "-330"));
        Assert.Null(WindowsOsMetricsParsers.SystemTimeToUtc(new byte[8], "-330"));
        Assert.Null(WindowsOsMetricsParsers.SystemTimeToUtc(SystemTime(2026, 13, 45, 99, 0, 0), "-330"));
    }
}
