using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #25 extended coverage: every §5 label, merge rule, hostile input, severity, OS gating.</summary>
public sealed class MacUnifiedLogCoverageTests
{
    private const string Sudo = "/usr/bin/sudo";
    private const string Sshd = "/usr/sbin/sshd";
    private const string SshdSession = "/usr/libexec/sshd-session";
    private const string Login = "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow";
    private const string Od = "/usr/libexec/opendirectoryd";
    private const string Csa = "/System/Library/CoreServices/CoreServicesUIAgent.app/Contents/MacOS/CoreServicesUIAgent";
    private const string Guid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    private static readonly Dictionary<string, string> NoGuid = new();
    private static readonly Dictionary<int, string> NoUid = new();

    private static string Ts(int sec) => $"2026-01-02 03:04:{sec:00}.000000+0530";

    private static string Row(string ts, string proc, string msg, string sub = "", string cat = "", object? uid = null) =>
        JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["timestamp"] = ts, ["eventMessage"] = msg, ["processImagePath"] = proc, ["processID"] = 7,
            ["subsystem"] = sub, ["category"] = cat, ["userID"] = uid ?? 501,
        });

    private static IReadOnlyList<Fact> P(params string[] lines) =>
        MacUnifiedLogCollector.Parse("m", string.Join('\n', lines), NoGuid, NoUid, out _);

    private static Fact One(string line) => Assert.Single(P(line));

    // ---- §5 labels --------------------------------------------------------------------------------

    [Fact]
    public void Ssh_accepted_failed_invalid_for_sshd_and_sshd_session()
    {
        foreach (var bin in new[] { Sshd, SshdSession })
        {
            var ok = One(Row(Ts(1), bin, "Accepted password for carol from 198.51.100.4 port 22 ssh2", uid: 0));
            Assert.Equal("SSH Login", ok.Fields["event"]);
            Assert.Equal("carol", ok.Fields["user_account"]);
            Assert.Equal("password", ok.Fields["auth_method"]);

            var bad = One(Row(Ts(1), bin, "Failed password for carol from 198.51.100.4 port 22 ssh2", uid: 0));
            Assert.Equal("SSH Login Failed", bad.Fields["event"]);
            Assert.Equal("Failure", bad.Fields["outcome"]);
            Assert.Equal("198.51.100.4", bad.Fields["remote_address"]);

            var badInv = One(Row(Ts(1), bin, "Failed password for invalid user mallory from 198.51.100.5 port 22 ssh2", uid: 0));
            Assert.Equal("mallory", badInv.Fields["user_account"]);

            var inv = One(Row(Ts(1), bin, "Invalid user dave from 198.51.100.6 port 22", uid: 0));
            Assert.Equal("SSH Invalid User", inv.Fields["event"]);
            Assert.Equal("dave", inv.Fields["user_account"]);
            Assert.Equal("198.51.100.6", inv.Fields["remote_address"]);
        }
    }

    [Fact]
    public void Ssh_unrecognised_message_is_dropped()
    {
        var facts = MacUnifiedLogCollector.Parse("m", Row(Ts(1), Sshd, "Connection closed by 1.2.3.4"), NoGuid, NoUid, out var s);
        Assert.Empty(facts);
        Assert.Equal(1, s.Unrecognised);
        Assert.Equal(0, s.Malformed);
    }

    [Fact]
    public void Screensharing_success_and_failure()
    {
        const string sp = "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd";
        Assert.Equal("Success", One(Row(Ts(1), sp, "Authentication: SUCCEEDED :: User Name: x")).Fields["outcome"]);
        var f = One(Row(Ts(2), sp, "Authentication: FAILED :: User Name: x"));
        Assert.Equal("Screen Sharing Authentication", f.Fields["event"]);
        Assert.Equal("Failure", f.Fields["outcome"]);
    }

    [Fact]
    public void Console_login_short_username_and_unlock()
    {
        var f = One(Row(Ts(1), Login, "-[Login1 doLogin] | shortUsername: erin, uid: 502", uid: 0));
        Assert.Equal("Console Login", f.Fields["event"]);
        Assert.Equal("erin", f.Fields["user_account"]);
        Assert.Equal("Screen Unlocked", One(Row(Ts(1), Login, "com.apple.sessionagent.screenIsLocked, to value:0")).Fields["event"]);
    }

    [Fact]
    public void Password_changed_and_failed_to_change()
    {
        var ok = One(Row(Ts(1), Od, "Password changed for frank (" + Guid + ")", "com.apple.opendirectoryd", "auth", 0));
        Assert.Equal("Account Password Changed", ok.Fields["event"]);
        Assert.Equal("Success", ok.Fields["outcome"]);
        Assert.Equal("frank", ok.Fields["user_account"]);

        var bad = One(Row(Ts(1), Od, "Failed to change password for frank (" + Guid + "): error", "com.apple.opendirectoryd", "auth", 0));
        Assert.Equal("Account Password Change Failed", bad.Fields["event"]);
        Assert.Equal("Failure", bad.Fields["outcome"]);
        Assert.Equal("frank", bad.Fields["user_account"]);
    }

    [Fact]
    public void Password_rejected_guid_unresolved_falls_back_to_guid()
    {
        var f = One(Row(Ts(1), Od, $"Authentication failed for <private> ({Guid}): ODErrorCredentialsInvalid", "", "auth", 0));
        Assert.Equal(Guid, f.Fields["user_account"]);
    }

    [Fact]
    public void Gatekeeper_rejection_record_is_blocked_failure()
    {
        var f = One(Row(Ts(1), Csa, "writing rejection record {\n LSDownloadDestinationURLKey = \"file:///Users/zed/Downloads/a.pkg\";\n LSDownloadRiskCategoryKey = LSRiskCategoryUnsafe;\n}"));
        Assert.Equal("Gatekeeper Blocked File", f.Fields["event"]);
        Assert.Equal("Failure", f.Fields["outcome"]);
        Assert.Equal("/Users/zed/Downloads/a.pkg", f.Fields["file_path"]);
        Assert.Equal("Risk category: Unsafe", f.Fields["risk_indicator"]);
        Assert.Equal("LSRiskCategoryUnsafe", f.Fields["risk_raw"]);
    }

    [Fact]
    public void Manual_profile_install()
    {
        var f = One(Row(Ts(1), "/usr/libexec/mdmclient", "Installing profile X Source: Manual", "com.apple.ManagedClient"));
        Assert.Equal("Configuration Profile Change (manual)", f.Fields["event"]);
        Assert.Contains("Source: Manual", f.Fields["message"]);
    }

    [Fact]
    public void Unmatched_rows_are_dropped()
    {
        Assert.Empty(P(Row(Ts(1), "/usr/bin/other", "hello")));
    }

    // ---- merge rule -------------------------------------------------------------------------------

    [Fact]
    public void Different_sudo_commands_in_same_second_stay_separate()
    {
        var facts = P(
            Row(Ts(5), Sudo, "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls", uid: 0),
            Row(Ts(5), Sudo, "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/id", uid: 0));
        Assert.Equal(2, facts.Count);
    }

    [Fact]
    public void Rows_three_seconds_apart_do_not_merge()
    {
        var m = "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls";
        Assert.Equal(2, P(Row(Ts(5), Sudo, m, uid: 0), Row(Ts(8), Sudo, m, uid: 0)).Count);
    }

    [Fact]
    public void Merge_chain_keeps_every_message_and_count()
    {
        var f = Assert.Single(P(
            Row(Ts(5), Sudo, "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls", uid: 0),
            Row(Ts(6), Sudo, "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls", uid: 0),
            Row(Ts(7), Sudo, "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls", uid: 0)));
        Assert.Equal("3", f.Fields["record_count"]);
        Assert.EndsWith("\u00d73", f.Fields["message"]); // identical copies print once as "text x3"
    }

    [Fact]
    public void Merge_preserves_distinct_messages()
    {
        // Same event+account+target but different message text (PWD differs): both texts must survive.
        var f = Assert.Single(P(
            Row(Ts(5), Sudo, "alice : TTY=t ; PWD=/aaa ; USER=root ; COMMAND=/bin/ls", uid: 0),
            Row(Ts(6), Sudo, "alice : TTY=t ; PWD=/bbb ; USER=root ; COMMAND=/bin/ls", uid: 0)));
        Assert.Contains("/aaa", f.Fields["message"]);
        Assert.Contains("/bbb", f.Fields["message"]);
    }

    [Fact]
    public void Out_of_order_input_still_merges()
    {
        var m = "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls";
        Assert.Single(P(Row(Ts(6), Sudo, m, uid: 0), Row(Ts(5), Sudo, m, uid: 0)));
    }

    // ---- hostile input ----------------------------------------------------------------------------

    [Fact]
    public void Oversized_line_does_not_throw()
    {
        var big = new string('A', 5_000_000);
        var facts = P(Row(Ts(1), Sudo, "alice : PWD=/ ; USER=root ; COMMAND=/bin/" + big, uid: 0));
        Assert.Single(facts);
    }

    [Fact]
    public void Embedded_nul_does_not_throw_and_is_stripped()
    {
        var f = One(Row(Ts(1), Sudo, "alice : PWD=/ ; USER=root ; COMMAND=/bin/l\0s", uid: 0));
        Assert.DoesNotContain('\0', f.Fields["message"]);
        Assert.DoesNotContain('\0', f.Fields["command"]);
    }

    [Fact]
    public void Missing_or_bad_timestamp_is_counted_malformed()
    {
        var noTs = JsonSerializer.Serialize(new { eventMessage = "alice : COMMAND=/x", processImagePath = Sudo });
        var facts = MacUnifiedLogCollector.Parse("m", noTs + "\n" + Row("yesterday", Sudo, "alice : COMMAND=/x"), NoGuid, NoUid, out var s);
        Assert.Empty(facts);
        Assert.Equal(2, s.Malformed);
    }

    [Fact]
    public void Non_string_userid_does_not_throw_and_gives_no_uid_account()
    {
        var line = "{\"timestamp\":\"" + Ts(1) + "\",\"eventMessage\":\"com.apple.sessionagent.screenIsLocked, to value:0\",\"processImagePath\":\"" + Login + "\",\"userID\":\"501\"}";
        var f = One(line);
        Assert.False(f.Fields.ContainsKey("user_account"));
        var big = line.Replace("\"501\"", "99999999999999");
        Assert.False(One(big).Fields.ContainsKey("user_account"));
    }

    [Fact]
    public void Garbage_and_wrong_shape_json_never_throws()
    {
        var facts = MacUnifiedLogCollector.Parse("m",
            "{\"a\":\n{{{{\n[1,2]\n\"str\"\n{\"eventMessage\":5}\n{\"eventMessage\":null,\"timestamp\":1}\n\0\0\n}\n", NoGuid, NoUid, out var s);
        Assert.Empty(facts);
        Assert.True(s.Malformed > 0);
    }

    [Theory]
    [InlineData("file:///Users/zed/Downloads/a%2Fb", "/Users/zed/Downloads/a/b")]
    [InlineData("file:///Users/zed/Downloads/../../etc/passwd", null)]
    public void File_url_edge_cases_do_not_throw(string url, string? _)
    {
        var f = One(GkRow(url));
        Assert.True(f.Fields.ContainsKey("event"));
    }

    [Theory]
    [InlineData("http://evil.example/payload")]
    [InlineData("ftp://evil.example/x")]
    [InlineData("javascript:alert(1)")]
    [InlineData("relative/path.txt")]
    public void Non_file_url_never_becomes_file_path(string url)
    {
        var f = One(GkRow(url));
        Assert.False(f.Fields.ContainsKey("file_path"), "file_path = " + f.Fields.GetValueOrDefault("file_path"));
    }

    private static string GkRow(string url) =>
        Row(Ts(1), Csa, "malwareCheckEnded {\n LSDownloadDestinationURLKey = \"" + url + "\";\n}");

    // ---- review/audit fixes -----------------------------------------------------------------------

    private const string SudoMsg = "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/rm -rf /x";

    [Fact]
    public void S1_binary_outside_trusted_prefixes_is_reported_as_non_system_binary()
    {
        foreach (var bin in new[] { "/tmp/sudo", "/usr/local/bin/sudo", "/usr/bin/../../tmp/sudo" })
        {
            var f = One(Row(Ts(1), bin, SudoMsg, uid: 0));
            Assert.Equal("Log Entry From Non-System Binary", f.Fields["event"]);
            Assert.Equal("Sudo Command", f.Fields["impersonated_event"]);
            Assert.Equal(bin, f.Fields.GetValueOrDefault("process_path", ""));
            Assert.Contains("COMMAND=/bin/rm", f.Fields["message"]);
            Assert.False(f.Fields.ContainsKey("command"));
        }
        Assert.Equal("(message matched no known shape)", One(Row(Ts(1), "", SudoMsg, uid: 0)).Fields["impersonated_event"]);
        var fake = One(Row(Ts(1), "/tmp/p", "{\"status_message\":\"x\"}", "com.apple.XProtectFramework.PluginAPI"));
        Assert.Equal("XProtect Remediator Detection", fake.Fields["impersonated_event"]);
        var trusted = One(Row(Ts(1), Sudo, SudoMsg, uid: 0));
        Assert.Equal("Sudo Command", trusted.Fields["event"]);
        Assert.False(trusted.Fields.ContainsKey("process_path")); // constant per event on trusted rows (P6)
        Assert.Equal("sudo", trusted.Fields["logging_process"]);
    }

    [Fact]
    public async Task S2_streaming_sink_keeps_lines_past_a_timeout_and_has_no_capture_cap()
    {
        if (OperatingSystem.IsWindows()) return;
        long lines = 0;
        var fp = new FootprintLog();
        await Assert.ThrowsAsync<TimeoutException>(() => ForenSight.Modules.Common.ProcessRunner.RunAsync(
            "/usr/bin/yes", new[] { "evidence" }, "m", "t", fp, CancellationToken.None, TimeSpan.FromSeconds(2), stdoutLineSink: _ => lines++));
        Assert.True(lines > 1000, "sink saw " + lines);
    }

    [Fact]
    public void B1_screensharing_parses_user_and_address_and_outcome_is_part_of_the_merge_key()
    {
        const string sp = "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd";
        var facts = P(
            Row(Ts(1), sp, "Authentication: FAILED :: User Name: bob :: Viewer Address: 203.0.113.9 :: Type: DH", uid: 0),
            Row(Ts(2), sp, "Authentication: SUCCEEDED :: User Name: bob :: Viewer Address: 203.0.113.9 :: Type: DH", uid: 0));
        Assert.Equal(2, facts.Count);
        Assert.Equal("bob", facts[0].Fields["user_account"]);
        Assert.Equal("203.0.113.9", facts[0].Fields["remote_address"]);
        Assert.Equal("Failure", facts[0].Fields["outcome"]);
        Assert.Equal("Success", facts[1].Fields["outcome"]);
    }

    [Fact]
    public void B2_ssh_attempts_from_different_addresses_stay_separate()
    {
        var facts = P(
            Row(Ts(1), Sshd, "Failed password for root from 198.51.100.1 port 1 ssh2", uid: 0),
            Row(Ts(1), Sshd, "Failed password for root from 198.51.100.2 port 1 ssh2", uid: 0));
        Assert.Equal(2, facts.Count);
    }

    [Fact]
    public void B3_sudo_command_is_everything_after_first_command_marker_and_failure_reason_is_the_prefix_only()
    {
        var f = One(Row(Ts(1), Sudo, "alice : TTY=t ; PWD=/w ; USER=root ; COMMAND=/bin/echo a password is required ; COMMAND=x ; y", uid: 0));
        Assert.Equal("Sudo Command", f.Fields["event"]);
        Assert.Equal("Success", f.Fields["outcome"]);
        Assert.Equal("/bin/echo a password is required ; COMMAND=x ; y", f.Fields["command"]);
        Assert.Equal("/w", f.Fields["working_directory"]);
        Assert.Equal("t", f.Fields["terminal"]);

        var denied = One(Row(Ts(1), Sudo, "alice : user NOT in sudoers ; TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls", uid: 0));
        Assert.Equal("Sudo Denied", denied.Fields["event"]);
        Assert.Equal("Failure", denied.Fields["outcome"]);
        Assert.Equal("user NOT in sudoers", denied.Fields["failure_reason"]);

        var bad = One(Row(Ts(1), Sudo, "alice : 3 incorrect password attempts ; TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls", uid: 0));
        Assert.Equal("Sudo Authentication Failure", bad.Fields["event"]);
        Assert.Equal("3 incorrect password attempts", bad.Fields["failure_reason"]);
    }

    [Fact]
    public void B5_no_invented_unlock_or_usb_events()
    {
        var facts = MacUnifiedLogCollector.Parse("m", string.Join('\n',
            Row(Ts(1), Login, "x | ======== SCREENLOCK ==== APEventTouchIDTimeout ========="),
            Row(Ts(2), "/kernel", "USBMSC something unparsable")), NoGuid, NoUid, out var s);
        Assert.Empty(facts);
        Assert.Equal(2, s.Unrecognised);
    }

    [Fact]
    public void H1_a_row_with_odd_numeric_types_does_not_abort_the_rest()
    {
        const string sd = "/usr/libexec/sharingd";
        var bad = "{\"timestamp\":\"" + Ts(1) + "\",\"eventMessage\":\"MetricEvent 'x.AirDrop.TransferResult' : { \\\"sender\\\" : 1.5, \\\"success\\\" : true, }\",\"processImagePath\":\"" + sd + "\",\"processID\":1.5,\"userID\":2.5}";
        var facts = P(bad, Row(Ts(5), Sudo, SudoMsg, uid: 0));
        Assert.Equal(2, facts.Count);
        Assert.Equal("Received", facts.First(f => f.Fields["event"] == "AirDrop Transfer").Fields["direction"]);
    }

    [Fact]
    public void M1_user_account_from_writer_uid_only_when_human_range_and_source_is_labelled()
    {
        Assert.False(One(Row(Ts(1), Login, "screenIsLocked, to value:0", uid: 0)).Fields.ContainsKey("user_account"));
        Assert.False(One(Row(Ts(1), Login, "screenIsLocked, to value:0", uid: 499)).Fields.ContainsKey("user_account"));
        var u = One(Row(Ts(1), Login, "screenIsLocked, to value:0", uid: 501));
        Assert.Equal("uid 501", u.Fields["user_account"]);
        Assert.Equal("Owner of the logging process", u.Fields["account_source"]);
        Assert.Equal("Named in the log message", One(Row(Ts(1), Sudo, SudoMsg, uid: 0)).Fields["account_source"]);
    }

    [Fact]
    public void M2_disclosed_counts_add_up()
    {
        var facts = MacUnifiedLogCollector.Parse("m", string.Join('\n',
            Row(Ts(1), Sudo, SudoMsg, uid: 0), Row(Ts(2), Sudo, SudoMsg, uid: 0),
            Row(Ts(10), Login, "x APEventTouchIDMatch"), Row(Ts(12), Login, "screenIsLocked, to value:0"),
            Row(Ts(20), "/tmp/sudo", SudoMsg, uid: 0),
            Row(Ts(21), Sshd, "garbage line"), "not json"), NoGuid, NoUid, out var s);
        Assert.Equal(s.Rows, facts.Count + s.Merged + s.TouchIdFolded + s.BtCollapsed + s.SysextDeduped);
        Assert.Equal(1, s.Merged);
        Assert.Equal(1, s.TouchIdFolded);
        Assert.Equal(1, s.Untrusted);
        Assert.Equal(1, s.Unrecognised);
        Assert.Equal(1, s.Malformed);
    }

    [Fact]
    public void M3_merged_row_has_last_seen_and_caps_raw_messages_at_twenty()
    {
        var rows = Enumerable.Range(0, 25).Select(i => Row(Ts(i), Sudo, SudoMsg, uid: 0)).ToArray();
        var facts = MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), NoGuid, NoUid, out var s);
        var f = Assert.Single(facts);
        Assert.Equal("25", f.Fields["record_count"]);
        Assert.True(f.Fields.ContainsKey("last_seen"));
        Assert.EndsWith("\u00d725", f.Fields["message"]);
        Assert.Equal(0, s.RawDropped); // identical texts collapse before the cap
    }

    [Fact]
    public void Low_each_touch_id_match_is_consumed_by_one_unlock()
    {
        var facts = P(Row(Ts(1), Login, "x APEventTouchIDMatch"),
                      Row(Ts(3), Login, "screenIsLocked, to value:0"),
                      Row(Ts(8), Login, "screenIsLocked, to value:0"));
        var u = facts.Where(f => f.Fields["event"] == "Screen Unlocked").OrderBy(f => f.Fields["event_time"]).ToList();
        Assert.Equal("Touch ID", u[0].Fields["unlock_method"]);
        Assert.Equal("Password or other", u[1].Fields["unlock_method"]);
    }

    // ---- severity / OS gating ---------------------------------------------------------------------

    [Fact]
    public void Severity_is_null_on_every_event_type()
    {
        var facts = P(
            Row(Ts(1), Sudo, "alice : COMMAND=/bin/ls", uid: 0),
            Row(Ts(11), Sshd, "Accepted publickey for a from 1.1.1.1 port 1", uid: 0),
            Row(Ts(21), Sshd, "Failed password for a from 1.1.1.1 port 1", uid: 0),
            Row(Ts(31), Login, "[Login1 doLogin] | shortUsername: a"),
            Row(Ts(41), Od, "Password changed for a (" + Guid + ")", "", "auth", 0),
            Row(Ts(51), "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorFoo", "{\"status_message\":\"bad\"}", "com.apple.XProtectFramework.PluginAPI"),
            Row(Ts(52), "/usr/libexec/mdmclient", "Source: Manual", "com.apple.ManagedClient"));
        Assert.Equal(7, facts.Count);
        Assert.All(facts, f => Assert.Null(f.Severity));
    }

    [Fact]
    public async Task Non_macos_host_returns_empty_without_spawning()
    {
        var fp = new FootprintLog();
        var ctx = new CollectionContext
        {
            TargetPath = Path.GetTempPath(), OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(), Footprint = fp, HostOs = HostOs.Linux,
        };
        var facts = await MacUnifiedLogCollector.CollectAsync("m", ctx, CancellationToken.None);
        Assert.Empty(facts);
        Assert.Empty(fp.Snapshot());
    }
}
