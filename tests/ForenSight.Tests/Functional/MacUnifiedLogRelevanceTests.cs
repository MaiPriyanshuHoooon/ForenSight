using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Noise plan §13 (P1 to P8): split-pass equivalence, away sessions, Bluetooth, crash loops, columns, disclosures.</summary>
public sealed class MacUnifiedLogRelevanceTests
{
    private static readonly Dictionary<string, string> NoGuid = new();
    private static readonly Dictionary<int, string> NoUid = new();
    private const string Lw = "loginwindow";
    private const string Unlock = "x | setNotifySharedSpace: com.apple.sessionagent.screenIsLocked, to value:0 using token:1";
    private const string Lock = "x | setNotifySharedSpace: com.apple.sessionagent.screenIsLocked, to value:1 using token:2";

    private static string T(int min, int sec = 0) => $"2026-01-02 {min / 60:00}:{min % 60:00}:{sec:00}.000000+0000";

    private static string Row(string ts, string proc, string msg, string cat = "", string sub = "", int uid = 0) =>
        JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["timestamp"] = ts, ["eventMessage"] = msg, ["processImagePath"] = "/usr/libexec/" + proc, ["processID"] = 7,
            ["subsystem"] = sub, ["category"] = cat, ["userID"] = uid,
        });

    private static IReadOnlyList<Fact> P(params string[] rows) =>
        MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), NoGuid, NoUid, out _, "Unified Logs (Lab)");

    private static string Key(Fact f) => string.Join("|", f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value));

    // ---- P1: the split passes produce the same rows as one pass ------------------------------------

    private static (string Proc, string Sub, string Line)[] Tag(params string[] lines) =>
        lines.Select(l =>
        {
            var d = JsonDocument.Parse(l).RootElement;
            var path = d.GetProperty("processImagePath").GetString()!;
            return (path[(path.LastIndexOf('/') + 1)..], d.GetProperty("subsystem").GetString()!, l);
        }).ToArray();

    private static void AssertSplitEqualsSingle(MacUnifiedLogCollector.Pass[] passes, string sub, params string[] lines)
    {
        var buckets = passes.Select(_ => new List<string>()).ToArray();
        foreach (var (proc, subsystem, line) in Tag(lines))
        {
            var hits = passes.Select((p, i) => (p, i)).Where(x =>
                x.p.Predicate.Contains($"process == '{proc}'", StringComparison.Ordinal) ||
                (subsystem.Length > 0 && x.p.Predicate.Contains($"subsystem == '{subsystem}'", StringComparison.Ordinal))).ToList();
            Assert.Single(hits); // every row belongs to exactly one pass: the passes are disjoint
            buckets[hits[0].i].Add(line);
        }
        var single = MacUnifiedLogCollector.Parse("m", string.Join('\n', lines), NoGuid, NoUid, out var s1, sub);
        var split = MacUnifiedLogCollector.ParsePasses("m", buckets.Select(b => string.Join('\n', b)).ToList(), NoGuid, NoUid, out var s2, sub);

        Assert.Equal(s1.Rows, s2.Rows);                       // identical row set before any §2c merge
        Assert.Equal(s1.PerEvent.OrderBy(k => k.Key), s2.PerEvent.OrderBy(k => k.Key));
        Assert.Equal(s1.Merged, s2.Merged);
        Assert.Equal(single.Select(Key).OrderBy(x => x, StringComparer.Ordinal), split.Select(Key).OrderBy(x => x, StringComparer.Ordinal));
        Assert.Equal(lines.Length, s2.Rows + s2.Malformed + s2.Unrecognised + s2.Skipped); // nothing fell between passes
    }

    [Fact]
    public void P1_live_split_passes_equal_the_single_pass()
    {
        const string guid = "11111111-2222-3333-4444-555555555555";
        AssertSplitEqualsSingle(MacUnifiedLogCollector.LivePasses, "Unified Logs",
            Row(T(1), "sudo", "alice : a password is required ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/true", uid: 0),
            Row(T(2), "sshd-session", "Accepted publickey for bob from 192.0.2.7 port 51000 ssh2"),
            Row(T(3), "screensharingd", "Authentication: SUCCEEDED :: User Name: carol :: Viewer Address: 10.0.0.9"),
            Row(T(4), Lw, "x | ======== SCREENLOCK ==== APEventTouchIDMatch ========="),
            Row(T(4, 2), Lw, Unlock),
            Row(T(5), Lw, "x | [Login1 doLogin] | shortUsername: dave"),
            Row(T(6), "opendirectoryd", $"Authentication failed for <private> ({guid}): bad", "auth"),
            Row(T(6, 1), "opendirectoryd", $"Authentication failed for <private> ({guid}): bad", "auth"),
            Row(T(7), "CoreServicesUIAgent", "malwareCheckEnded: { LSDownloadDestinationURLKey = \"file:///Users/a/Downloads/x.dmg\"; }"),
            Row(T(8), "XProtectRemediatorFoo", "{\"status_message\":\"bad\"}", "XPEvent.structured", "com.apple.XProtectFramework.PluginAPI"),
            Row(T(22), "bluetoothd", "Device ready - {cbuuid: AAAA-1111, devicename: iPhone}", "Server.TimeLine.Device"),
            Row(T(23), "bluetoothd", "Device disconnected - {cbuuid: AAAA-1111, devicename: iPhone}", "Server.TimeLine.Device"),
            Row(T(25), "sharingd", "Successfully issued sandbox extension for /Users/x/a.jpg to [1]"),
            Row(T(9), "mdmclient", "Installing profile Source: Manual", "", "com.apple.ManagedClient"));
    }

    [Fact]
    public void P1_lab_split_passes_equal_the_single_pass()
    {
        AssertSplitEqualsSingle(MacUnifiedLogCollector.LabPasses, "Unified Logs (Lab)",
            Row(T(1), "kernel", "USBMSC Identifier (non-unique): 0123456789AB 0x781 0x5575 0x100"),
            Row(T(10), "powerd", "Entering Sleep state due to 'Clamshell Sleep'", "sleepWake"),
            Row(T(11), Lw, Lock),
            Row(T(20), "powerd", "Wake from Deep Idle [X] : due to smc.sysState.Wake(0x7) lid UserActivity Assertion", "sleepWake"),
            Row(T(21), Lw, "x | ************* logout state: LogoutComplete"),
            Row(T(24), "securityd", "displaying keychain prompt for Chrome Safe Storage"),
            Row(T(26), "ReportCrash", "recordCrashEvent; isBeta false, log: '/Users/x/Library/Logs/DiagnosticReports/App-2026-01-02-214608.ips'"),
            Row(T(27), "sysextd", "extension com.v.e/teamID(\"ABCDE12345\") version 9 now in state activated_enabled"),
            Row(T(28), "NetAuthSysAgent", "URL = smb://server/share"),
            Row(T(29), "socketfilterfw", "Deny /Applications/X.app connecting"));
    }

    [Fact]
    public void P1_passes_are_disjoint_and_cover_the_full_predicate()
    {
        foreach (var passes in new[] { MacUnifiedLogCollector.LivePasses, MacUnifiedLogCollector.LabPasses })
        {
            var clauses = passes.SelectMany(p => p.Clauses).ToList();
            Assert.Equal(clauses.Count, clauses.Distinct().Count());
        }
        var lab = MacUnifiedLogCollector.LabPasses;
        Assert.Contains(MacUnifiedLogCollector.LivePasses, p => p.Predicate.Contains("sharingd") && p.Predicate.Contains("bluetoothd"));   // AirDrop and Bluetooth need no Lab scan
        var usb = Assert.Single(lab, p => p.Predicate.Contains("USBMSC"));
        Assert.Equal(TimeSpan.FromSeconds(180), usb.Timeout);
        Assert.All(MacUnifiedLogCollector.LivePasses.Concat(lab.Where(p => p != usb)), p => Assert.True(p.Timeout > usb.Timeout));
    }

    [Theory]
    [InlineData(4, 8, 4)]
    [InlineData(4, 4, 2)]
    [InlineData(3, 2, 1)]
    [InlineData(3, 1, 1)]
    [InlineData(8, 64, 8)]
    public void P1_child_cap_is_min_of_passes_and_half_the_cores(int passes, int cores, int expected) =>
        Assert.Equal(expected, MacUnifiedLogCollector.PassCap(passes, cores));

    // ---- P3: away sessions -------------------------------------------------------------------------

    [Fact]
    public void P3_lock_sleep_wake_is_one_away_session_and_unpaired_rows_survive()
    {
        var rows = new[]
        {
            Row(T(60), Lw, Lock),                                                                  // locked 20 s before the sleep
            Row(T(60, 20), "powerd", "Entering Sleep state due to 'Clamshell Sleep'", "sleepWake"),
            Row(T(180), "powerd", "Wake from Deep Idle [X] : due to smc.sysState.Wake(0x7) lid UserActivity Assertion", "sleepWake"),
            Row(T(200), "powerd", "Entering Sleep state due to 'Clamshell Sleep'", "sleepWake"),     // sleep with no wake before the next sleep
            Row(T(300), "powerd", "Entering Sleep state due to 'Clamshell Sleep'", "sleepWake"),
            Row(T(301), "powerd", "Wake from Deep Idle [X] : due to smc.sysState.Wake(0x7) lid SMC.OutboxNotEmpty/HID Activity", "sleepWake"),
            Row(T(10), "powerd", "Wake from Deep Idle [X] : due to smc.sysState.Wake(0x7) USB-C_plug SMC.OutboxNotEmpty/Notification", "sleepWake"), // wake with no earlier sleep
            Row(T(400), Lw, Lock),                                                                 // lock with no sleep after it
        };
        var f = MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), NoGuid, NoUid, out var s, "Unified Logs (Lab)");

        var aways = f.Where(x => x.Fields["event"] == "Away Session").OrderBy(x => x.Fields["event_time"]).ToList();
        Assert.Equal(2, aways.Count);
        Assert.Equal("3", aways[0].Fields["record_count"]);
        Assert.Equal("Yes", aways[0].Fields["screen_locked"]);
        Assert.Equal("1 h 59 min", aways[0].Fields["away_duration"]);
        Assert.Equal("Lid opened (user activity)", aways[0].Fields["wake_cause"]);
        Assert.StartsWith("2026-01-02T01:00:00", aways[0].Fields["event_time"]); // the absence starts at the lock
        Assert.StartsWith("2026-01-02T01:00:20", aways[0].Fields["lid_closed_at"]);
        Assert.Equal("Keyboard or trackpad activity", aways[1].Fields["wake_cause"]);
        Assert.Equal("No", aways[1].Fields["screen_locked"]);
        Assert.Equal(3, aways[0].Fields["message"].Split("\n---\n").Length);

        // Survival: unpaired rows stay as their own rows, and 8 input records = 8 records across the output.
        Assert.Single(f, x => x.Fields["event"] == "System Sleep");
        var wake = Assert.Single(f, x => x.Fields["event"] == "System Wake");
        Assert.Equal("USB-C cable plugged in", wake.Fields["wake_cause"]);
        Assert.Single(f, x => x.Fields["event"] == "Screen Locked");
        Assert.Equal(8, f.Sum(x => int.Parse(x.Fields.GetValueOrDefault("record_count", "1"))));
        Assert.Equal(s.Rows, f.Count + s.Merged + s.AwayMerged);
        Assert.Equal(5, f.Count);
        Assert.Equal(3, s.AwayMerged);
    }

    // ---- P4: Bluetooth -----------------------------------------------------------------------------

    [Fact]
    public void P4_bluetooth_matches_device_ready_and_groups_per_device_across_days()
    {
        Assert.Contains("Device ready", MacUnifiedLogCollector.Predicate);
        Assert.Contains("Device connected", MacUnifiedLogCollector.Predicate); // both wordings count as a connect
        const string cat = "Server.TimeLine.Device";
        var f = P(
            Row(T(1), "bluetoothd", "Device ready - {cbuuid: AAAA-1111, devicename: iPhone, lmHandle: 0x5c, result: 0}", cat),
            Row(T(2), "bluetoothd", "Device disconnected - {cbuuid: AAAA-1111, devicename: iPhone, lmHandle: 0x5c, result: 0}", cat),
            Row("2026-01-03 09:00:00.000000+0000", "bluetoothd", "Device ready - {cbuuid: AAAA-1111, devicename: iPhone, lmHandle: 0x5d}", cat),
            Row("2026-01-04 09:00:00.000000+0000", "bluetoothd", "Device disconnected - {cbuuid: AAAA-1111, devicename: iPhone, lmHandle: 0x5e}", cat),
            Row(T(3), "bluetoothd", "Device ready - {cbuuid: BBBB-2222, devicename: Watch}", cat));
        Assert.Equal(2, f.Count);
        var phone = Assert.Single(f, x => x.Fields["device_name"] == "iPhone");
        Assert.Equal("2", phone.Fields["connect_count"]);
        Assert.Equal("2", phone.Fields["disconnect_count"]);
        Assert.Equal("3", phone.Fields["days_active"]);
        Assert.Equal("4", phone.Fields["record_count"]);
        Assert.Equal("1", Assert.Single(f, x => x.Fields["device_name"] == "Watch").Fields["connect_count"]);
        Assert.Equal(5, f.Sum(x => int.Parse(x.Fields["connect_count"]) + int.Parse(x.Fields["disconnect_count"]))); // 5 ready+disconnected records read
        Assert.Contains("connected 2 time(s)", phone.Fields["summary"]);
    }

    // ---- P5: crash loops ---------------------------------------------------------------------------

    private static string Crash(int min, string app, int sec = 0) =>
        Row(T(min, sec), "ReportCrash", $"recordCrashEvent; isBeta false, log: '/Users/x/Library/Logs/DiagnosticReports/{app}-2026-01-02-{min:0000}{sec:00}.ips'", "postReportOps", uid: 501);

    [Fact]
    public void P5_crash_loop_chains_by_application_and_gap_not_by_report_path()
    {
        var f = P(
            Crash(100, "Dropbox"), Crash(104, "Dropbox"), Crash(108, "Dropbox"),   // gaps 4 min each: one loop even though 8 min from the first
            Crash(114, "Dropbox"),                                                   // 6 min after the last: its own row
            Crash(101, "Other"));
        Assert.Equal(3, f.Count);
        var loop = Assert.Single(f, x => x.Fields.ContainsKey("crash_count"));
        Assert.Equal("3", loop.Fields["crash_count"]);
        Assert.Equal("Dropbox", loop.Fields["application"]);
        Assert.Equal(3, loop.Fields["report_paths"].Split('\n').Length);
        Assert.Equal("3", loop.Fields["record_count"]);
        Assert.StartsWith("2026-01-02T01:40:00", loop.Fields["first_crash"]);
        Assert.StartsWith("2026-01-02T01:48:00", loop.Fields["last_crash"]);
        Assert.Contains("crashed 3 times", loop.Fields["summary"]);
        Assert.Equal(2, f.Count(x => x.Fields["event"] == "Application Crash" && !x.Fields.ContainsKey("crash_count")));
        // Survival: all five report paths are present across the three rows.
        var paths = f.SelectMany(x => x.Fields.ContainsKey("report_paths") ? x.Fields["report_paths"].Split('\n') : new[] { x.Fields["file_path"] }).ToList();
        Assert.Equal(5, paths.Distinct().Count());
    }

    [Fact]
    public void P5_report_path_list_is_capped_with_the_overflow_counted()
    {
        var rows = Enumerable.Range(0, 25).Select(i => Crash(100, "Loop", i)).ToArray();
        var f = MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), NoGuid, NoUid, out var s, "Unified Logs (Lab)");
        var loop = Assert.Single(f);
        Assert.Equal("25", loop.Fields["crash_count"]);
        Assert.Equal(20, loop.Fields["report_paths"].Split('\n').Length);
        Assert.Equal("5", loop.Fields["report_paths_omitted"]);
        Assert.Equal(s.Rows, f.Count + s.Merged + s.CrashMerged);
    }

    // ---- P6 / P7: columns --------------------------------------------------------------------------

    [Fact]
    public void P6_constant_columns_are_pruned_and_each_template_is_recorded_once()
    {
        var f = MacUnifiedLogCollector.Parse("m", string.Join('\n',
            Row(T(1), Lw, Unlock), Row(T(30), Lw, Unlock), Row(T(60), Lw, "x | ======== SCREENLOCK ==== APEventTouchIDMatch ========="), Row(T(60, 3), Lw, Unlock)),
            NoGuid, NoUid, out var s);
        Assert.Equal(3, f.Count);
        Assert.All(f, x =>
        {
            Assert.False(x.Fields.ContainsKey("message"));
            Assert.False(x.Fields.ContainsKey("outcome"));
            Assert.False(x.Fields.ContainsKey("process_path"));
            Assert.Equal("loginwindow", x.Fields["logging_process"]); // no PID fused to the name
            Assert.Null(x.Severity);
        });
        Assert.Equal("Unlocked with Touch ID.", f.Single(x => x.Fields["unlock_method"] == "Touch ID").Fields["summary"]);
        var tpl = Assert.Single(s.OmittedTemplates!["Screen Unlocked"].Keys);
        Assert.Equal(3, s.OmittedTemplates["Screen Unlocked"][tpl]);
        Assert.Contains("Screen Unlocked x3", MacUnifiedLogCollector.DescribeRun("Unified Logs", 3, s, true, 3, 3, Array.Empty<string>()));
    }

    [Fact]
    public void P6_message_differing_only_by_digits_is_kept_on_every_row()
    {
        var f = MacUnifiedLogCollector.Parse("m", string.Join('\n', Row(T(1), Lw, Unlock), Row(T(30), Lw, Unlock.Replace("token:1", "token:7"))), NoGuid, NoUid, out var s);
        Assert.All(f, x => Assert.True(x.Fields.ContainsKey("message")));
        Assert.Contains(f, x => x.Fields["message"].Contains("token:7"));
        Assert.Empty(s.OmittedTemplates!);
    }

    [Fact]
    public void L2_identical_messages_collapse_before_the_cap_so_repeats_do_not_crowd_out_distinct_text()
    {
        var rows = Enumerable.Range(0, 30).Select(i => Row(T(1, i), "sudo", "alice : TTY=t ; PWD=/ ; USER=root ; COMMAND=/bin/ls")).ToList();
        rows.Add(Row(T(1, 31), "sudo", "alice : TTY=t2 ; PWD=/ ; USER=root ; COMMAND=/bin/ls"));
        var f = Assert.Single(MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), NoGuid, NoUid, out var s));
        Assert.Equal("31", f.Fields["record_count"]);
        Assert.Contains("\u00d730", f.Fields["message"]);
        Assert.Contains("TTY=t2", f.Fields["message"]);
        Assert.Equal(0, s.RawDropped);
    }

    [Fact]
    public void L3_summaries_never_render_empty_parentheses_or_dangling_colons()
    {
        var f = P(Row(T(1), "powerd", "Wake from Deep Idle [X] : due to ", "sleepWake"), Row(T(5), "sudo", "alice : COMMAND=/bin/ls"));
        Assert.All(f, x => { Assert.DoesNotContain("()", x.Fields["summary"]); Assert.DoesNotContain(": .", x.Fields["summary"]); });
    }

    [Fact]
    public void Record_type_is_stamped_on_every_row_and_distinguishes_families()
    {
        var f = P(Row(T(1), Lw, Unlock), Row(T(2), "bluetoothd", "Device ready - {cbuuid: A-1, devicename: iPhone}", "Server.TimeLine.Device"),
                  Row(T(3), "ReportCrash", "recordCrashEvent; isBeta false, log: '/Users/x/DiagnosticReports/App-2026-01-02-214608.ips'"), Row("2026-01-02 05:00:00.000000+0000", "../tmp/x", "x"));
        Assert.All(f, x => Assert.False(string.IsNullOrEmpty(x.Fields["record_type"])));
        Assert.Equal(4, f.Select(x => x.Fields["record_type"]).Distinct().Count());
    }

    [Fact]
    public void M2_bluetooth_name_is_the_most_recent_and_differing_names_are_listed()
    {
        const string cat = "Server.TimeLine.Device";
        var f = Assert.Single(P(
            Row(T(1), "bluetoothd", "Device connected - {cbuuid: A-1, devicename: iPhone}", cat),
            Row(T(2), "bluetoothd", "Device ready - {cbuuid: A-1, devicename: Priyanshu's iPhone}", cat)));
        Assert.Equal("Priyanshu's iPhone", f.Fields["device_name"]);
        Assert.Equal("iPhone, Priyanshu's iPhone", f.Fields["device_names"]);
        Assert.Equal("2", f.Fields["connect_count"]);
    }

    [Fact]
    public void P6_varied_message_text_is_kept()
    {
        var msgs = new[] { "alpha one", "beta two", "gamma three", "delta four" };
        var f = P(msgs.Select((m, i) => Row(T(i * 10), Lw, "x | ************* logout state: LogoutComplete " + m)).ToArray());
        Assert.All(f, x => Assert.True(x.Fields.ContainsKey("message")));
    }

    [Fact]
    public void P7_password_rejected_reports_seconds_to_the_next_unlock_within_120s()
    {
        const string g = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        string Od(string ts) => Row(ts, "opendirectoryd", $"Authentication failed for <private> ({g}): bad", "auth", "com.apple.opendirectoryd");
        var f = MacUnifiedLogCollector.Parse("m", string.Join('\n',
            Od(T(10, 0)), Od(T(10, 1)),               // one attempt (2 s merge)
            Row(T(10, 30), Lw, Unlock),               // 29 s after the last record
            Od(T(60)),                                // no unlock soon after
            Row(T(90), Lw, Unlock)), new Dictionary<string, string> { [g] = "alice" }, NoUid, out _);
        var rej = f.Where(x => x.Fields["event"] == "Password Rejected").OrderBy(x => x.Fields["event_time"]).ToList();
        Assert.Equal(2, rej.Count);
        Assert.Equal("29", rej[0].Fields["followed_by_unlock_s"]);
        Assert.Contains("Wrong password for alice (x2); the screen was unlocked 29 s later.", rej[0].Fields["summary"]);
        Assert.False(rej[1].Fields.ContainsKey("followed_by_unlock_s"));
        Assert.Equal("Wrong password for alice.", rej[1].Fields["summary"]);
    }

    [Fact]
    public void P7_gatekeeper_row_carries_content_type_opened_via_and_rename()
    {
        const string csa = "CoreServicesUIAgent";
        string Msg(string suggested) =>
            "-[GKQuarantineResolver malwareCheckEnded:result:forURL:]: XProtect finished {\n LSDownloadContentTypeKey = \"public.mpeg-4\";\n" +
            " LSDownloadDestinationURLKey = \"file:///Users/a/Downloads/sauce.mp4\";\n LSDownloadRiskCategoryKey = LSRiskCategorySafe;\n" +
            $" LSDownloadSuggestedFilenameKey = \"{suggested}\";\n operation = \"operation:lsopen\";\n}}";
        var same = Assert.Single(P(Row(T(1), csa, Msg("sauce.mp4"))));
        Assert.Equal("public.mpeg-4", same.Fields["content_type"]);
        Assert.StartsWith("Launch Services", same.Fields["opened_via"]);
        Assert.Equal("Low-risk content type", same.Fields["risk_indicator"]);
        Assert.False(same.Fields.ContainsKey("name_changed_since_download"));
        var renamed = Assert.Single(P(Row(T(1), csa, Msg("evil.exe"))));
        Assert.Equal("Yes, downloaded as evil.exe", renamed.Fields["name_changed_since_download"]);
        // The log escapes a narrow no-break space as \U202f; the URL carries it raw: not a rename.
        var shot = Msg("Screenshot 9.57\\U202fAM.png").Replace("sauce.mp4\";\n LSDownloadRiskCategoryKey", "Screenshot%209.57%E2%80%AFAM.png\";\n LSDownloadRiskCategoryKey");
        Assert.False(Assert.Single(P(Row(T(1), csa, shot))).Fields.ContainsKey("name_changed_since_download"));
    }

    [Fact]
    public void P7_every_row_has_a_summary_and_Severity_stays_null()
    {
        var f = P(
            Row(T(1), "sudo", "alice : a password is required ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/true"),
            Row(T(2), "sharingd", "MetricEvent 'x.AirDrop.TransferResult' : { \"sender\" : 1, \"totalBytesBucket\" : \"5M\", \"success\" : true, \"bundleID\" : \"com.a.b\", }", "Metrics"),
            Row(T(3), "sysextd", "extension com.v.e/teamID(\"ABCDE12345\") version 9 now in state activated_enabled"));
        Assert.All(f, x => { Assert.False(string.IsNullOrWhiteSpace(x.Fields["summary"])); Assert.Null(x.Severity); });
        Assert.Equal("alice tried sudo /usr/bin/true as root and was refused: a password is required (in /tmp).", f.First(x => x.Fields["event"].StartsWith("Sudo")).Fields["summary"]);
        Assert.Equal("Sent an AirDrop of about 5 MB via com.a.b.", f.First(x => x.Fields["event"] == "AirDrop Transfer").Fields["summary"]);
        Assert.Equal("summary", f[0].Fields.Keys.ElementAt(2)); // right after event and event_time, so the report shows it first
    }

    // ---- P8: disclosures ---------------------------------------------------------------------------

    [Theory]
    [InlineData("Unified Logs", "SSH accepted/failed/invalid user", true)]
    [InlineData("Unified Logs (Lab)", "USB mass storage", false)]
    public void P8_disclosure_states_the_sudo_ceiling_and_the_unobserved_clauses(string sub, string family, bool sudo)
    {
        MacUnifiedLogCollector.Parse("m", "", NoGuid, NoUid, out var s, sub);
        var text = MacUnifiedLogCollector.DescribeRun(sub, 0, s, true, 4, 2, new[] { "'kernel USB storage' (coverage ends at 2026-01-02T01:00:00.0000000+00:00)" }, "Darwin 27.0.0");
        Assert.Equal(sudo, text.Contains("not observed in the unified log on Darwin 27.0.0"));
        Assert.Equal(sudo, text.Contains("missing Sudo Command rows do not show"));
        Assert.Contains(family, text);
        Assert.Contains("4 concurrent", text);
        Assert.Contains("at most 2 at a time", text);
        Assert.Contains("Stopped by timeout", text);
        Assert.Contains("coverage ends at 2026-01-02T01:00:00", text);
        Assert.Contains("not full coverage", text);
        Assert.Contains("Only 2 of 4 passes", text);
        Assert.Contains("leave up to 2", text);
    }
}
