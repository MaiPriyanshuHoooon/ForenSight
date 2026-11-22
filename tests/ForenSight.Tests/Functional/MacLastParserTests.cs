using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The `last` text parser (macOS Recently Logged-On Users). Fixture is verbatim real output shape:
/// no year on any line, reboot/shutdown rows with no session tail, a still-open session, a
/// multi-day duration, and a year rollover (Aug back into the previous Sep).
/// </summary>
public class MacLastParserTests
{
    private const string Sample = """
        priyanshu  ttys004                         Sun Aug 23 15:27 - 15:27  (00:00)
        priyanshu  ttys003                         Sun Aug 23 15:27   still logged in
        priyanshu  console                         Wed Aug 19 20:44 - 21:50  (01:06)
        reboot time                                Wed Aug 19 20:42
        shutdown time                              Wed Aug 19 20:42
        priyanshu  ttys005                         Wed Aug 19 04:56 - 09:47  (04:50)
        priyanshu  console                         Wed Sep 17 19:23 - 22:54 (53+03:31)
        reboot time                                Wed Sep 17 19:21

        wtmp begins Wed Sep 17 19:21:38 IST 2025
        """;

    private static readonly DateTime Now = new(2026, 8, 23, 16, 0, 0, DateTimeKind.Unspecified);

    [Fact]
    public void Parses_every_record_and_skips_the_wtmp_banner()
    {
        var sessions = MacOsMetricsCollector.ParseLastOutput(Sample, Now, out var unparsed, out var truncated);
        Assert.Equal(8, sessions.Count);
        Assert.Equal(0, unparsed);
        Assert.False(truncated);
    }

    [Fact]
    public void Recovers_the_year_by_walking_backwards_past_the_rollover()
    {
        var sessions = MacOsMetricsCollector.ParseLastOutput(Sample, Now, out _, out _);
        Assert.Equal(new DateTime(2026, 8, 23, 15, 27, 0), sessions[0].LoginLocal);
        // Sep is LATER in the year than the Aug above it, so it belongs to the previous year —
        // and matches the "wtmp begins ... 2025" banner the fixture carries.
        Assert.Equal(new DateTime(2025, 9, 17, 19, 23, 0), sessions[6].LoginLocal);
    }

    [Fact]
    public void Reads_duration_logout_and_end_state()
    {
        var sessions = MacOsMetricsCollector.ParseLastOutput(Sample, Now, out _, out _);

        Assert.Equal(TimeSpan.Zero, sessions[0].Duration);
        Assert.Equal("logged out", sessions[0].EndState);

        Assert.Null(sessions[1].Duration);
        Assert.Null(sessions[1].LogoutLocal);
        Assert.Equal("still logged in", sessions[1].EndState);

        Assert.Equal(new TimeSpan(1, 6, 0), sessions[2].Duration);
        Assert.Equal(new DateTime(2026, 8, 19, 21, 50, 0), sessions[2].LogoutLocal);

        // reboot/shutdown rows carry a time but no session at all.
        Assert.Equal("reboot", sessions[3].User);
        Assert.Null(sessions[3].Duration);
        Assert.Equal("n/a (system event)", sessions[3].EndState);

        // "(53+03:31)" — days-plus-hours form.
        Assert.Equal(new TimeSpan(53, 3, 31, 0), sessions[6].Duration);
    }

    [Fact]
    public void Malformed_line_is_kept_verbatim_rather_than_dropped()
    {
        var sessions = MacOsMetricsCollector.ParseLastOutput("total nonsense here\n", Now, out var unparsed, out _);
        Assert.Equal(1, unparsed);
        Assert.Equal("total nonsense here", sessions[0].Raw);
        Assert.Equal("unrecognised record format", sessions[0].EndState);
    }

    [Fact]
    public void Reads_day_before_month_layout_and_never_emits_a_min_date()
    {
        const string text = """
            priyanshu  ttys006                         Mon 23 Nov 02:33   still logged in
            priyanshu  ttys004                         Sun 22 Nov 15:27 - 15:30  (00:03)
            reboot time                                Sun 22 Nov 15:20
            garbled line with no date
            """;
        var s = MacOsMetricsCollector.ParseLastOutput(text, new DateTime(2026, 11, 23, 12, 0, 0), out var unparsed, out _);
        Assert.Equal(new DateTime(2026, 11, 23, 2, 33, 0), s[0].LoginLocal);
        Assert.Equal("still logged in", s[0].EndState);
        Assert.Equal(new DateTime(2026, 11, 22, 15, 30, 0), s[1].LogoutLocal);
        Assert.Equal(new DateTime(2026, 11, 22, 15, 20, 0), s[2].LoginLocal);
        Assert.Equal(1, unparsed);
        Assert.Null(s[3].LoginLocal);
    }
}
