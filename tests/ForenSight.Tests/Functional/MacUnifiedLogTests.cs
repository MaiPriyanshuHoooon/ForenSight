using ForenSight.Modules.MacOS;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway #25: pure ndjson → facts parser, synthetic rows modelled on real `log show` shapes.</summary>
public sealed class MacUnifiedLogTests
{
    private static string Row(string ts, string proc, string msg, string sub = "", string cat = "", int uid = 501) =>
        System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["timestamp"] = ts, ["eventMessage"] = msg, ["processImagePath"] = proc, ["processID"] = 42,
            ["subsystem"] = sub, ["category"] = cat, ["messageType"] = "Default", ["userID"] = uid,
        });

    [Fact]
    public void Uid_zero_writer_yields_no_user_account()
    {
        var line = Row("2026-01-02 05:00:00.000001+0530", "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
            "x | setNotifySharedSpace: com.apple.sessionagent.screenIsLocked, to value:0 using token:1", uid: 0);
        var f = Assert.Single(MacUnifiedLogCollector.Parse("m", line, new Dictionary<string, string>(), new Dictionary<int, string> { [0] = "root" }, out _));
        Assert.Equal("Screen Unlocked", f.Fields["event"]);
        Assert.False(f.Fields.ContainsKey("user_account"));
    }

    [Fact]
    public void Parses_curated_events_merges_and_skips_trailer()
    {
        const string guid = "11111111-2222-3333-4444-555555555555";
        var lines = new[]
        {
            Row("2026-01-02 03:04:05.000001+0530", "/usr/bin/sudo", "alice : TTY=ttys000 ; PWD=/Users/alice/work ; USER=root ; COMMAND=/bin/ls -la", uid: 0),
            Row("2026-01-02 03:05:00.000001+0530", "/usr/bin/sudo", "alice : a password is required ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/true", uid: 0),
            Row("2026-01-02 04:00:00.000001+0530", "/usr/sbin/sshd-session", "Accepted publickey for bob from 192.0.2.7 port 51000 ssh2", uid: 0),
            Row("2026-01-02 05:00:00.000001+0530", "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow", "x | setNotifySharedSpace: com.apple.sessionagent.screenIsLocked, to value:0 using token:1", uid: 501),
            Row("2026-01-02 06:00:00.100000+0530", "/usr/libexec/opendirectoryd", $"Authentication failed for <private> ({guid}): ODErrorCredentialsInvalid", "com.apple.opendirectoryd", "auth", 0),
            Row("2026-01-02 06:00:01.100000+0530", "/usr/libexec/opendirectoryd", $"Authentication failed for <private> ({guid}): ODErrorCredentialsInvalid", "com.apple.opendirectoryd", "auth", 0),
            Row("2026-01-02 07:00:00.000000+0530", "/System/Library/CoreServices/CoreServicesUIAgent.app/Contents/MacOS/CoreServicesUIAgent",
                "-[GKQuarantineResolver malwareCheckEnded:result:forURL:]: done {\n    ctx =     {\n        LSDownloadDestinationURLKey = \"file:///Users/alice/Downloads/my%20tool\";\n        LSDownloadRiskCategoryKey = LSRiskCategoryUnknown;\n    };\n}"),
            Row("2026-01-02 08:00:00.000000+0530", "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediatorPirrit", "{\"status_message\":\"Found adware\",\"caused_by\":\"/tmp/x\"}", "com.apple.XProtectFramework.PluginAPI", "XPEvent.structured"),
            "not json",
            "{\"count\":9,\"finished\":1}",
        };
        var facts = MacUnifiedLogCollector.Parse("m", string.Join('\n', lines),
            new Dictionary<string, string> { [guid] = "alice" }, new Dictionary<int, string> { [501] = "alice" }, out var stats);

        Assert.Equal(7, facts.Count);
        Assert.Equal(8, stats.Rows);
        Assert.Equal(1, stats.Malformed);
        Assert.Equal(1, stats.Merged);
        Assert.All(facts, f => Assert.Null(f.Severity));

        var sudo = facts.First(f => f.Fields["event"] == "Sudo Command");
        Assert.Equal("alice", sudo.Fields["user_account"]);
        Assert.Equal("/bin/ls -la", sudo.Fields["command"]);
        Assert.Equal("root", sudo.Fields["run_as"]);
        Assert.Equal("/Users/alice/work", sudo.Fields["working_directory"]);
        Assert.Equal("Sudo Authentication Failure", facts.First(f => f.Fields["event"].StartsWith("Sudo Auth")).Fields["event"]);

        var ssh = facts.First(f => f.Fields["event"] == "SSH Login");
        Assert.Equal("192.0.2.7", ssh.Fields["remote_address"]);
        Assert.Equal("publickey", ssh.Fields["auth_method"]);

        Assert.Equal("alice", facts.First(f => f.Fields["event"] == "Screen Unlocked").Fields["user_account"]);

        var od = Assert.Single(facts, f => f.Fields["event"] == "Password Rejected");
        Assert.Equal("2", od.Fields["record_count"]);
        Assert.Equal("alice", od.Fields["user_account"]);

        var gk = facts.First(f => f.Fields["event"].StartsWith("Downloaded File Opened"));
        Assert.Equal("/Users/alice/Downloads/my tool", gk.Fields["file_path"]);
        Assert.Equal("Unknown risk (no low-risk type match)", gk.Fields["risk_indicator"]);
        Assert.Equal("LSRiskCategoryUnknown", gk.Fields["risk_raw"]);

        var xp = facts.First(f => f.Fields["event"] == "XProtect Remediator Detection");
        Assert.Equal("XProtectRemediatorPirrit", xp.Fields["logging_process"]);
        Assert.Contains("Found adware", xp.Fields["risk_indicator"]);
    }
}
