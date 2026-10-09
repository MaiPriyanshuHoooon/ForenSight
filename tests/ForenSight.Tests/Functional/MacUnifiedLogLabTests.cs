using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #25 §9: Touch ID enrichment (Live) and the Lab-tier events, on synthetic rows modelled on real shapes.</summary>
public sealed class MacUnifiedLogLabTests
{
    private static string Row(string ts, string proc, string msg, string cat = "", int uid = 0) =>
        System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["timestamp"] = ts, ["eventMessage"] = msg, ["processImagePath"] = "/usr/libexec/" + proc, ["processID"] = 7,
            ["subsystem"] = "", ["category"] = cat, ["messageType"] = "Default", ["userID"] = uid,
        });

    private static IReadOnlyList<ForenSight.Core.Fact> P(params string[] rows) =>
        MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), new Dictionary<string, string>(), new Dictionary<int, string>(), out _, "Unified Logs (Lab)");

    private const string Lw = "loginwindow";
    private const string Unlock = "x | setNotifySharedSpace: com.apple.sessionagent.screenIsLocked, to value:0 using token:1";

    [Fact]
    public void Touch_id_match_within_10s_folds_into_unlock_and_nomatch_is_its_own_row()
    {
        var f = P(
            Row("2026-01-02 05:00:00.000000+0000", Lw, "x | ======== SCREENLOCK ==== APEventTouchIDMatch ========="),
            Row("2026-01-02 05:00:03.000000+0000", Lw, Unlock),
            Row("2026-01-02 06:00:30.000000+0000", Lw, Unlock),
            Row("2026-01-02 07:00:00.000000+0000", Lw, "x | ======== SCREENLOCK ==== APEventTouchIDNoMatch ========="));
        Assert.Equal(3, f.Count);
        Assert.DoesNotContain(f, x => x.Fields["event"] == "Touch ID Match");
        var u = f.Where(x => x.Fields["event"] == "Screen Unlocked").OrderBy(x => x.Fields["event_time"]).ToList();
        Assert.Equal("Touch ID", u[0].Fields["unlock_method"]);
        Assert.Equal("Password or other", u[1].Fields["unlock_method"]);
        var rej = Assert.Single(f, x => x.Fields["event"] == "Touch ID Rejected");
        Assert.False(rej.Fields.ContainsKey("outcome")); // implied by the event name (P6)
    }

    [Fact]
    public void AirDrop_transfer_and_sandbox_extension()
    {
        var f = P(
            Row("2026-01-02 00:05:19.000000+0000", "sharingd", "MetricEvent 'com.apple.sharing.AirDrop.TransferResult' : { \"legacy\" : false, \"sender\" : 1, \"totalBytesBucket\" : \"5M\", \"success\" : true, \"bundleID\" : \"com.example.app\", }", "Metrics", 501),
            Row("2026-01-02 01:05:19.000000+0000", "sharingd", "MetricEvent 'com.apple.sharing.AirDrop.TransferResult' : { \"sender\" : 0, \"totalBytesBucket\" : \"1K\", \"success\" : false, }", "Metrics", 501),
            Row("2026-01-02 02:00:00.000000+0000", "sharingd", "Successfully issued sandbox extension for /Users/x/Downloads/pic.jpg to [123]"));
        var sent = f.First(x => x.Fields.GetValueOrDefault("direction") == "Sent");
        Assert.Equal("about 5 MB", sent.Fields["approx_size"]);
        Assert.Equal("Success", sent.Fields["outcome"]);
        Assert.Equal("com.example.app", sent.Fields["source_app"]);
        var rcv = f.First(x => x.Fields.GetValueOrDefault("direction") == "Received");
        Assert.Equal("Failure", rcv.Fields["outcome"]);
        Assert.Equal("/Users/x/Downloads/pic.jpg", f.First(x => x.Fields.ContainsKey("file_path")).Fields["file_path"]);
    }

    [Fact]
    public void Bluetooth_is_one_row_per_device_across_days_with_raw_cap()
    {
        var rows = new List<string>();
        for (var i = 0; i < 30; i++)
            rows.Add(Row($"2026-01-02 10:{i:00}:00.000000+0000", "bluetoothd", $"Device {(i % 2 == 0 ? "ready" : "disconnected")} - {{cbuuid: AAAA-1111, devicename: iPhone, lmHandle: 0x{i:x}, adv-addr: <private>}}", "Server.TimeLine.Device"));
        rows.Add(Row("2026-01-03 10:00:00.000000+0000", "bluetoothd", "Device ready - {cbuuid: AAAA-1111, devicename: iPhone}", "Server.TimeLine.Device"));
        var f = MacUnifiedLogCollector.Parse("m", string.Join('\n', rows), new Dictionary<string, string>(), new Dictionary<int, string>(), out var s);
        var bt = Assert.Single(f);
        Assert.Equal("31", bt.Fields["record_count"]);
        Assert.Equal("16", bt.Fields["connect_count"]);
        Assert.Equal("15", bt.Fields["disconnect_count"]);
        Assert.Equal("2", bt.Fields["days_active"]);
        Assert.Equal("iPhone", bt.Fields["device_name"]);
        Assert.Equal(20, bt.Fields["message"].Split("\n---\n").Length);
        Assert.Equal(11, s.RawDropped);
    }

    [Fact]
    public void Sleep_wake_lock_logout_crash()
    {
        var f = P(
            Row("2026-01-02 04:10:00.000000+0000", "powerd", "Entering Sleep state due to 'Clamshell Sleep'", "sleepWake"),
            Row("2026-01-02 04:42:00.000000+0000", "powerd", "Wake from Deep Idle [CDNVA] : due to smc.sysState.Wake(0x7) lid UserActivity Assertion", "sleepWake"),
            Row("2026-01-02 04:43:00.000000+0000", Lw, "x | setNotifySharedSpace: com.apple.sessionagent.screenIsLocked, to value:1 using token:1"),
            Row("2026-01-02 04:44:00.000000+0000", Lw, "x | ************* logout state: LogoutComplete"),
            Row("2026-01-02 21:46:08.000000+0000", "ReportCrash", "recordCrashEvent; isBeta false, log: '/Users/x/Library/Logs/DiagnosticReports/SomeApp-2026-01-02-214608.ips'", "postReportOps", 501),
            Row("2026-01-02 21:47:08.000000+0000", "ReportCrash", "recordCrashEvent; isBeta false, log: ''", "postReportOps", 501));
        Assert.Equal(4, f.Count);
        var away = Assert.Single(f, x => x.Fields["event"] == "Away Session");
        Assert.Equal("Clamshell Sleep", away.Fields["sleep_reason"]);
        Assert.Equal("Lid opened (user activity)", away.Fields["wake_cause"]);
        Assert.Contains("Lid opened (user activity)", away.Fields["summary"]);
        Assert.Contains(f, x => x.Fields["event"] == "Screen Locked" && !x.Fields.ContainsKey("user_account")); // lock AFTER the wake is not part of the absence
        Assert.Contains(f, x => x.Fields["event"] == "User Logout");
        var c = Assert.Single(f, x => x.Fields["event"] == "Application Crash");
        Assert.Equal("SomeApp", c.Fields["application"]);
        Assert.EndsWith(".ips", c.Fields["file_path"]);
    }

    [Fact]
    public void System_extension_state_is_deduplicated()
    {
        const string m = "extension com.vendor.ext/teamID(\"ABCDE12345\") version 955 now in state activated_enabled";
        var f = P(Row("2026-01-02 01:00:00.000000+0000", "sysextd", m), Row("2026-01-03 01:00:00.000000+0000", "sysextd", m),
                  Row("2026-01-04 01:00:00.000000+0000", "sysextd", m.Replace("955", "956")));
        Assert.Equal(2, f.Count);
        var d = f.First(x => x.Fields["version"] == "955");
        Assert.Equal("2", d.Fields["record_count"]);
        Assert.Equal("ABCDE12345", d.Fields["team_id"]);
        Assert.Equal("activated_enabled", d.Fields["state"]);
        Assert.Equal("2026-01-02T01:00:00.0000000+00:00", d.Fields["first_seen"]);
        Assert.StartsWith("2026-01-03", d.Fields["last_seen"]);
    }

    [Fact]
    public void Share_usb_safe_storage_and_firewall()
    {
        var f = P(
            Row("2026-01-02 01:00:00.000000+0000", "NetAuthSysAgent", "URL = smb://server.example/share"),
            Row("2026-01-02 02:00:00.000000+0000", "kernel", "USBMSC Identifier (non-unique): 0123456789AB 0x781 0x5575 0x100"),
            Row("2026-01-02 03:00:00.000000+0000", "securityd", "displaying keychain prompt for Chrome Safe Storage"),
            Row("2026-01-02 04:00:00.000000+0000", "securityd", "ObjectAcl REJECTS access to Chrome Safe Storage"),
            Row("2026-01-02 05:00:00.000000+0000", "socketfilterfw", "Deny /Applications/X.app connecting"));
        Assert.Equal("smb://server.example/share", f.First(x => x.Fields["event"] == "Network Share Connection").Fields["remote_address"]);
        var usb = f.First(x => x.Fields["event"] == "USB Mass Storage Attached");
        Assert.Equal("0123456789AB", usb.Fields["serial"]);
        Assert.Equal("0x781", usb.Fields["vendor_id"]);
        Assert.Equal("0x5575", usb.Fields["product_id"]);
        var ss = f.Where(x => x.Fields["event"] == "Browser Safe Storage Access").ToList();
        Assert.Equal(new[] { "Prompted", "Denied" }, ss.Select(x => x.Fields["outcome"]).ToArray());
        Assert.Equal("Denied", f.First(x => x.Fields["event"] == "Firewall Blocked Connection").Fields["outcome"]);
        Assert.All(f, x => Assert.Null(x.Severity));
    }

    [Fact]
    public void Lab_predicate_has_no_live_clauses_and_live_predicate_has_touch_id()
    {
        Assert.DoesNotContain("'sudo'", MacUnifiedLogCollector.LabPredicate);
        Assert.Contains("APEventTouchID", MacUnifiedLogCollector.Predicate);
    }
}
