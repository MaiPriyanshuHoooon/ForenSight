using ForenSight.Core;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// D-RDP: LSM (Microsoft-Windows-TerminalServices-LocalSessionManager) fires event 21-25 for a LOCAL
/// console session exactly as it does for a real RDP one -- MEASURED on the real Windows sweep, all
/// 784 rows carried Address=LOCAL and user_sid=S-1-5-18 (the writer, LSM itself, not the person who
/// logged on). docs/ANALYSIS-WINDOWS-NOISE-R2.md §1.5. Three defects: the label, the actor field, and
/// the four/five-rows-per-episode inflation (§2c).
/// </summary>
public sealed class RdpInteractiveSessionTests
{
    // ---- label: RDP only when Address is a real remote one ----

    [Theory]
    [InlineData("LOCAL")]
    [InlineData("local")]
    [InlineData(null)]
    [InlineData("")]
    public void A_local_or_absent_address_is_never_labelled_remote(string? address) =>
        Assert.False(EventLogsCollector.IsRemoteLsmAddress(address));

    [Theory]
    [InlineData("192.168.1.50")]
    [InlineData("10.0.0.7")]
    public void A_real_remote_address_is_labelled_remote(string address) =>
        Assert.True(EventLogsCollector.IsRemoteLsmAddress(address));

    // ---- actor: user_account from EventXML/User, never the S-1-5-18 writer SID ----

    private static EvtxParser.EventRecord LsmRecord(int eventId, DateTime at, string sessionId, string user, string address) =>
        new(1, at, eventId, null, "Microsoft-Windows-TerminalServices-LocalSessionManager", null,
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", "HOST", "S-1-5-18",
            null, null, null, null, null,
            new Dictionary<string, string?> { ["User"] = user, ["Address"] = address, ["SessionID"] = sessionId }, null);

    [Fact]
    public void User_account_comes_from_EventXML_User_not_the_SYSTEM_writer_SID()
    {
        var fact = EventLogsCollector.ToFact("windows.eventlogs", "Interactive Sessions", "irrelevant",
            LsmRecord(21, DateTime.UtcNow, "5", "LAPTOP\\Manisha Malik", "LOCAL"));

        Assert.Equal("LAPTOP\\Manisha Malik", fact.Fields["user_account"]);
        Assert.Equal("S-1-5-18", fact.Fields["user_sid"]); // still present, but not what an examiner reads as "who"
    }

    // ---- §2c: one logon episode is one row, correlated on SessionID AND ORDER ----

    private static Fact BuildFact(string bucket, int eventId, DateTime at, string sessionId) =>
        EventLogsCollector.ToFact("windows.eventlogs", bucket, "irrelevant",
            LsmRecord(eventId, at, sessionId, "LAPTOP\\Manisha Malik", "LOCAL"));

    [Fact]
    public void One_full_episode_logon_shell_disconnect_logoff_becomes_one_row()
    {
        var t = new DateTime(2026, 9, 13, 9, 0, 0, DateTimeKind.Utc);
        var facts = new[]
        {
            BuildFact("Interactive Sessions", 21, t, "7"),
            BuildFact("Interactive Sessions", 22, t.AddSeconds(2), "7"),
            BuildFact("Interactive Sessions", 24, t.AddHours(1), "7"),
            BuildFact("Interactive Sessions", 23, t.AddHours(2), "7"),
        };

        var result = EventLogsCollector.ConsolidateInteractiveSessions("windows.eventlogs", new FootprintLog(), facts);

        var row = Assert.Single(result);
        Assert.Equal("4", row.Fields["record_count"]);
        Assert.Equal(t.ToString("O"), row.Fields["logon_time_utc"]);
        Assert.Equal(t.AddHours(2).ToString("O"), row.Fields["logoff_time_utc"]);
        Assert.Equal("2h 0m", row.Fields["duration"]);
    }

    [Fact]
    public void The_same_SessionID_reused_across_two_separate_episodes_stays_two_rows()
    {
        // Windows reuses a SessionID across many separate episodes over the log's lifetime — a flat
        // group-by SessionID would wrongly collapse these into one row spanning both.
        var t = new DateTime(2026, 9, 10, 9, 0, 0, DateTimeKind.Utc);
        var facts = new[]
        {
            BuildFact("Interactive Sessions", 21, t, "7"),
            BuildFact("Interactive Sessions", 23, t.AddMinutes(30), "7"),
            BuildFact("Interactive Sessions", 21, t.AddDays(1), "7"),
            BuildFact("Interactive Sessions", 23, t.AddDays(1).AddMinutes(15), "7"),
        };

        var result = EventLogsCollector.ConsolidateInteractiveSessions("windows.eventlogs", new FootprintLog(), facts);

        Assert.Equal(2, result.Count);
        Assert.Equal("30m 0s", result[0].Fields["duration"]);
        Assert.Equal("15m 0s", result[1].Fields["duration"]);
    }

    [Fact]
    public void Every_raw_event_survives_the_merge_as_a_field_on_the_episode_row()
    {
        var t = new DateTime(2026, 9, 13, 9, 0, 0, DateTimeKind.Utc);
        var facts = new[]
        {
            BuildFact("Interactive Sessions", 21, t, "7"),
            BuildFact("Interactive Sessions", 23, t.AddMinutes(5), "7"),
        };

        var result = EventLogsCollector.ConsolidateInteractiveSessions("windows.eventlogs", new FootprintLog(), facts);

        var row = Assert.Single(result);
        Assert.Equal("21,23", row.Fields["session_events"]);
    }
}
