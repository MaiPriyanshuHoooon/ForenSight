using ForenSight.Modules.Crossplatform;

using System.Collections.Generic;

using ForenSight.Modules.Linux;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The Linux target sets. These assert the AXIS, not the size of the cut: a record is collected
/// because it evidences an actor action, and a record is dropped because it does not — never because
/// of how urgent the system said it was. Every dropped producer below is one of the top contributors
/// measured on a real Ubuntu 26.04 host (2026-09-02).
/// </summary>
public sealed class LinuxLogTargetTests
{
    [Theory]
    [InlineData("sshd-session")]  // who got on the machine
    [InlineData("sudo")]
    [InlineData("systemd-logind")]
    [InlineData("useradd")]
    [InlineData("gpasswd")]
    [InlineData("cron")]
    [InlineData("dpkg")]
    [InlineData("snapd")]
    [InlineData("dockerd")]
    [InlineData("openvpn")]
    [InlineData("udisksd")]
    [InlineData("pkexec")]
    public void An_actor_action_is_collected(string identifier) =>
        Assert.True(LinuxLogTargets.IsHighValueJournalRecord(identifier, null));

    [Theory]
    [InlineData("systemd")]           // 24,536 on the measured host — unit lifecycle churn
    [InlineData("kernel")]            // 16,735 — boot hardware enumeration
    [InlineData("dbus-daemon")]
    [InlineData("cups.cupsd")]
    [InlineData("NetworkManager")]
    [InlineData("sbkeysync")]
    [InlineData("ubuntu-insights")]
    [InlineData("gnome-shell")]
    public void A_system_default_is_not(string identifier) =>
        Assert.False(LinuxLogTargets.IsHighValueJournalRecord(identifier, null));

    [Theory]
    [InlineData("systemd-journald")]
    [InlineData("auditd")]
    [InlineData("logrotate")]
    public void The_tamper_trail_is_kept_unconditionally(string identifier) =>
        Assert.True(LinuxLogTargets.IsHighValueJournalRecord(identifier, null));

    [Fact]
    public void The_process_name_is_the_fallback_when_a_record_names_no_identifier()
    {
        Assert.True(LinuxLogTargets.IsHighValueJournalRecord(null, "sudo"));
        Assert.False(LinuxLogTargets.IsHighValueJournalRecord(null, "kernel"));
        Assert.False(LinuxLogTargets.IsHighValueJournalRecord(null, null));
    }

    [Theory]
    [InlineData("2026-04-23 01:17:55 install libfoo:arm64 <none> 1.2-3")]
    [InlineData("2026-04-23 01:17:55 upgrade libfoo:arm64 1.2-3 1.2-4")]
    [InlineData("2026-04-23 01:17:55 remove libfoo:arm64 1.2-3 <none>")]
    [InlineData("2026-04-23 01:17:55 purge libfoo:arm64 1.2-3 <none>")]
    [InlineData("2026-04-23 01:17:55 configure libfoo:arm64 1.2-3 <none>")]
    public void A_package_action_is_collected(string line) =>
        Assert.True(LinuxLogTargets.IsHighValuePackageLine(line));

    [Theory]
    [InlineData("2026-04-23 01:17:55 status installed libfoo:arm64 1.2-3")]
    [InlineData("2026-04-23 01:17:55 status half-configured libfoo:arm64 1.2-3")]
    [InlineData("2026-04-23 01:17:55 status unpacked libfoo:arm64 1.2-3")]
    [InlineData("2026-04-23 01:17:55 trigproc libc-bin:arm64 2.4-1 <none>")]
    public void Dpkgs_own_state_machine_is_not(string line) =>
        Assert.False(LinuxLogTargets.IsHighValuePackageLine(line));

    [Fact]
    public void A_line_that_cannot_be_judged_is_kept()
    {
        // Refusing to judge is the honest outcome: the collector cannot show these are noise.
        Assert.True(LinuxLogTargets.IsHighValuePackageLine("short line"));
        Assert.True(LinuxLogTargets.IsHighValuePackageLine(null));
        Assert.True(LinuxLogTargets.IsHighValueSyslogLine(null));   // unparsed syslog line
    }

    // ---- Gateway #19 message-level filtering (CLAUDE.md Forensic Relevance Standard) ------------

    [Theory]
    // cron brackets each job with a PAM pair; the CMD line is the evidence.
    [InlineData("CRON", "pam_unix(cron:session): session opened for user root(uid=0)", false)]
    [InlineData("CRON", "(root) CMD (/tmp/.systemd-helper 3)", true)]
    // snapd narrates its own Go source positions.
    [InlineData("snapd", "cache.go:320: removed 0 entries/    0 from downloads cache", false)]
    [InlineData("snapd", "overlord.go:313: Acquiring state lock file", false)]
    [InlineData("snapd", "auto-refresh: snap \"chromium\" has running apps", true)]
    // container daemons narrate startup/shutdown at info level.
    [InlineData("containerd", "time=\"2026-08-23T01:30:00\" level=info msg=\"Stop CRI service\"", false)]
    [InlineData("dockerd", "time=\"2026-08-23T01:30:00\" level=error msg=\"container died unexpectedly\"", true)]
    // docker.service's own periodic internal health probe, no level= tag at all.
    [InlineData("dockerd", "failed to determine if container is already mounted", false)]
    // the tamper trail, narrowed to records saying the log is no longer faithful.
    [InlineData("systemd-journald", "Journal started", false)]
    [InlineData("systemd-journald", "Journal stopped", false)]
    [InlineData("systemd-journald", "Vacuuming done, freed 512.0M of archived journals", true)]
    [InlineData("systemd-journald", "File /var/log/journal/x/system.journal corrupted or uncleanly shut down", true)]
    [InlineData("systemd-journald", "Suppressed 1420 messages from /system.slice", true)]
    [InlineData("rsyslogd", "rsyslogd's groupid changed to 101", false)]
    [InlineData("rsyslogd", "imuxsock: 512 messages dropped due to rate-limiting", true)]
    // auditd's own startup/shutdown banner carries no integrity-anomaly word and is dropped;
    // a real anomaly from the same producer (rate limiting dropping records) is kept.
    [InlineData("auditd", "No plugins found, not dispatching events", false)]
    [InlineData("auditd", "Init complete, auditd 4.1.2 listening for events", false)]
    [InlineData("auditd", "The audit daemon is exiting", false)]
    [InlineData("auditd", "audit: rate limit exceeded, dropped 12 records", true)]
    // anacron's own scheduler bookkeeping -- the job itself is still the CMD line, unaffected.
    [InlineData("anacron", "Normal exit (0 jobs run)", false)]
    [InlineData("anacron", "Will run job `cron.daily' in 5 min.", false)]
    [InlineData("anacron", "Jobs will be executed sequentially", false)]
    [InlineData("anacron", "Anacron 2.3 started on 2026-09-02", false)]
    [InlineData("anacron", "(root) CMD (/usr/bin/env true)", true)]
    // snapd's own per-user D-Bus session-agent plumbing -- same go-tag shape, different file.
    [InlineData("snapd", "session_agent.go:332: closed network connection", false)]
    [InlineData("snapd", "fdo.go:203: context canceled", false)]
    // a producer with no rule of its own is untouched.
    [InlineData("pkexec", "priyanshu: Executing command [USER=root]", true)]
    public void Message_level_rules_separate_actor_events_from_daemon_chatter(string identifier, string message, bool kept)
        => Assert.Equal(kept, LinuxLogTargets.IsHighValueLogMessage(identifier, message));

    /// <summary>Refusing to judge is the honest outcome -- an unattributable record is kept.</summary>
    [Fact]
    public void A_record_with_no_producer_or_no_message_is_kept()
    {
        Assert.True(LinuxLogTargets.IsHighValueLogMessage(null, "anything"));
        Assert.True(LinuxLogTargets.IsHighValueLogMessage("snapd", null));
    }

    [Theory]
    // machine-serviced sessions: the job or unit is the evidence, not the PAM pair around it.
    [InlineData("session_opened", "CRON", "pam_unix(cron:session): session opened for user root", false)]
    // sudo's own pair is KEPT here on purpose -- AggregateSudoSessions merges it into the command
    // row rather than discarding it, so the session lifecycle stays visible.
    [InlineData("session_closed", "sudo", "pam_unix(sudo:session): session closed for user root", true)]
    [InlineData("session_opened", "systemd-logind", "New session 5 of user gdm with class 'manager'", false)]
    // a human logging in stays.
    [InlineData("session_opened", "sshd-session", "pam_unix(sshd:session): session opened for user priyanshu", true)]
    // never judged: only session open/close is, so everything else survives whatever produced it.
    [InlineData("login_success", "sshd-session", "Accepted publickey for priyanshu from 10.0.0.1 port 22", true)]
    [InlineData("sudo", "sudo", "priyanshu : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/apt update", true)]
    [InlineData(null, "sshd-session", "some sshd line no classifier recognises", true)]
    public void Only_machine_generated_session_pairs_are_dropped(string? eventType, string producer, string message, bool kept)
        => Assert.Equal(kept, LinuxAuthCollector.IsInteractiveSession(eventType, producer, message));

    [Theory]
    [InlineData("Received disconnect from 172.16.247.1 port 65418:11: disconnected by user", true)]
    [InlineData("Disconnected from user priyanshu 172.16.247.1 port 65430", true)]
    [InlineData("Session 12 logged out. Waiting for processes to exit.", true)]
    [InlineData("Server listening on 0.0.0.0 port 22.", true)]
    [InlineData("Accepted publickey for priyanshu from 172.16.247.1 port 65418", false)]
    [InlineData("Failed password for invalid user admin from 10.0.0.9 port 22", false)]
    public void Session_teardown_and_daemon_lifecycle_are_operational_noise(string message, bool noise)
        => Assert.Equal(noise, LinuxAuthCollector.IsOperationalAuthNoise(message));

    /// <summary>journald carries the sudo event WITHOUT the "sudo:" prefix auth.log has -- requiring
    /// it classified 4,133 real sudo records on the measured host as nothing at all.</summary>
    [Fact]
    public void Sudo_commands_classify_in_both_the_auth_log_and_journald_spellings()
    {
        var authLog = LinuxAuthCollector.ClassifyAuthMessage(
            "sudo: priyanshu : TTY=pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/apt update");
        var journald = LinuxAuthCollector.ClassifyAuthMessage(
            "priyanshu : TTY=/dev/pts/0 ; PWD=/home/priyanshu ; USER=root ; COMMAND=/usr/bin/apt install -y openssh-server");

        Assert.Equal("sudo", authLog.EventType);
        Assert.Equal("priyanshu", authLog.User);
        Assert.Equal("/usr/bin/apt update", authLog.Detail);

        Assert.Equal("sudo", journald.EventType);
        Assert.Equal("priyanshu", journald.User);
        Assert.Equal("/usr/bin/apt install -y openssh-server", journald.Detail);
    }

    /// <summary>A sudo line names its user the same way a session line does, so order matters: the
    /// executed command must not be lost to a session_opened classification.</summary>
    [Fact]
    public void A_sudo_line_is_classified_as_sudo_not_as_a_session()
        => Assert.Equal("sudo", LinuxAuthCollector.ClassifyAuthMessage(
            "priyanshu : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/su - session opened for user root").EventType);


    // ---- CLAUDE.md §2c event aggregation --------------------------------------------------------

    /// <summary>auditd decomposes one syscall into SYSCALL + PROCTITLE (+ CWD/PATH). One act is one
    /// row, with the hex proctitle decoded into the command line and every raw line preserved.</summary>
    [Fact]
    public void Auditd_sibling_records_collapse_into_one_row_per_event()
    {
        var lines = new[]
        {
            "type=SYSCALL msg=audit(1788204030.523:150): arch=c00000b7 syscall=59 success=yes exit=0 ppid=1 pid=1111 auid=1000 uid=0 ses=3 comm=\"apt\" exe=\"/usr/bin/apt\" key=\"exec\"",
            "type=CWD msg=audit(1788204030.523:150): cwd=\"/home/priyanshu\"",
            // "/usr/bin/apt\0install\0curl" hex-encoded, NUL-separated argv.
            "type=PROCTITLE msg=audit(1788204030.523:150): proctitle=2F7573722F62696E2F61707400696E7374616C6C006375726C",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts).Fields;
        Assert.Equal("150", f["event_id"]);
        Assert.Equal("SYSCALL", f["event_type"]);
        Assert.Equal("/usr/bin/apt", f["executable"]);
        Assert.Equal("/usr/bin/apt install curl", f["command_line"]);
        Assert.Equal("/home/priyanshu", f["working_directory"]);
        Assert.Equal("Success", f["outcome"]);
        Assert.Equal("3", f["session_id"]);
        Assert.Equal("SYSCALL, CWD, PROCTITLE", f["record_types"]);
        Assert.Equal("3", f["record_count"]);
        // 100% of the evidentiary record survives the merge.
        Assert.Equal(3, f["raw_line"]!.Split('\n').Length);
    }

    /// <summary>auditd's serial resets, so two unrelated events can carry the same one. Correlating
    /// on the serial alone would merge a login into a syscall.</summary>
    [Fact]
    public void Auditd_events_sharing_a_serial_at_different_times_are_not_merged()
    {
        var lines = new[]
        {
            "type=SYSCALL msg=audit(1788204030.523:150): comm=\"apt\" success=yes",
            "type=USER_ACCT msg=audit(1788209999.100:150): acct=\"priyanshu\" res=failed",
        };

        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab", lines, "/var/log/audit/audit.log");

        Assert.Equal(2, facts.Count);
        Assert.Equal("Success", facts[0].Fields["outcome"]);
        Assert.Equal("Failed", facts[1].Fields["outcome"]);
        Assert.Equal("priyanshu", facts[1].Fields["user_account"]);
    }

    /// <summary>A line that never parsed has no event id to merge on, so it stays its own row.</summary>
    [Fact]
    public void An_unparseable_audit_line_is_never_merged_into_an_event()
    {
        var facts = LinuxAuditCollector.ParseLines("linux.artifacts.lab",
            new[] { "this is not an audit line", "type=SYSCALL msg=audit(1788204030.523:150): comm=\"apt\"" },
            "/var/log/audit/audit.log");

        Assert.Equal(2, facts.Count);
        Assert.Null(facts[0].Fields["event_type"]);
        Assert.Equal("this is not an audit line", facts[0].Fields["raw_line"]);
        // Same columns, same order, as every other row in this sub-artifact.
        Assert.Equal(facts[1].Fields.Keys, facts[0].Fields.Keys);
    }

    [Theory]
    [InlineData("2F7573722F62696E2F61707400696E7374616C6C006375726C", "/usr/bin/apt install curl")]
    [InlineData("/usr/bin/already-plain", "/usr/bin/already-plain")]  // not hex: passed through
    [InlineData("ABC", "ABC")]                                        // odd length: not hex
    [InlineData(null, null)]
    public void Proctitle_hex_decodes_to_the_command_line(string? raw, string? expected)
        => Assert.Equal(expected, LinuxAuditCollector.DecodeProctitle(raw));


    /// <summary>sudo writes session opened -> COMMAND -> session closed for ONE elevation. The
    /// command row survives carrying the lifecycle; the bookkeeping rows fold into it.</summary>
    [Fact]
    public void A_sudo_elevation_collapses_its_pam_triplet_into_the_command_row()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SudoFact("session_opened", "priyanshu", "4242", "2026-09-02T10:00:00Z", "pam_unix(sudo:session): session opened"),
            SudoFact("sudo", "priyanshu", "4242", "2026-09-02T10:00:00Z", "priyanshu : TTY=pts/0 ; COMMAND=/usr/bin/apt update"),
            SudoFact("session_closed", "priyanshu", "4242", "2026-09-02T10:00:02Z", "pam_unix(sudo:session): session closed"),
        };

        var result = LinuxAuthCollector.AggregateSudoSessions(facts, out var merged);

        var f = Assert.Single(result).Fields;
        Assert.Equal(2, merged);
        Assert.Equal("sudo", f["event_type"]);
        Assert.Equal("Opened \u2192 Executed \u2192 Closed", f["session_state"]);
        Assert.Equal("3", f["record_count"]);
        Assert.Equal(3, f["raw_line"]!.Split('\n').Length); // every original line survives
    }

    /// <summary>An elevation whose command was never classified is the MORE interesting case, so its
    /// session rows are left standing rather than silently absorbed into nothing.</summary>
    [Fact]
    public void Session_rows_with_no_command_to_merge_into_are_kept()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SudoFact("session_opened", "priyanshu", "9999", "2026-09-02T10:00:00Z", "pam_unix(sudo:session): session opened"),
            SudoFact("session_closed", "priyanshu", "9999", "2026-09-02T10:00:02Z", "pam_unix(sudo:session): session closed"),
        };

        var result = LinuxAuthCollector.AggregateSudoSessions(facts, out var merged);

        Assert.Equal(2, result.Count);
        Assert.Equal(0, merged);
    }

    /// <summary>pids are reused. Two elevations by the same user on different days must not merge.</summary>
    [Fact]
    public void A_reused_pid_on_another_day_is_a_different_elevation()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SudoFact("sudo", "priyanshu", "4242", "2026-09-02T10:00:00Z", "COMMAND=/usr/bin/apt update"),
            SudoFact("session_opened", "priyanshu", "4242", "2026-09-05T10:00:00Z", "pam_unix(sudo:session): session opened"),
        };

        var result = LinuxAuthCollector.AggregateSudoSessions(facts, out var merged);

        Assert.Equal(2, result.Count);
        Assert.Equal(0, merged);
    }

    /// <summary>One SSH connection, one row. sshd-session writes login_success, session_opened and
    /// session_closed as three journal entries sharing a pid; the merge collapses them and keeps
    /// every raw line.</summary>
    [Fact]
    public void An_ssh_connections_lifecycle_collapses_into_one_row()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SshFact("login_success", "4242", "2026-09-02T10:00:00Z", "Accepted publickey for priyanshu from 10.0.0.1 port 22"),
            SshFact("session_opened", "4242", "2026-09-02T10:00:00Z", "pam_unix(sshd:session): session opened for user priyanshu"),
            SshFact("session_closed", "4242", "2026-09-02T10:00:05Z", "pam_unix(sshd:session): session closed for user priyanshu"),
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out var merged);

        var f = Assert.Single(result).Fields;
        Assert.Equal(2, merged);
        Assert.Equal("login_success", f["event_type"]);
        Assert.Equal("Login → Session Opened → Session Closed", f["session_state"]);
        Assert.Equal("3", f["record_count"]);
        Assert.Equal(3, f["raw_line"]!.Split('\n').Length);
    }

    /// <summary>auditd's own session-start marker never repeats mid-session, so a pid reused hours
    /// later by an unrelated connection must start a brand new group, never fuse into the first.</summary>
    [Fact]
    public void A_reused_pid_starts_a_new_ssh_session_at_the_next_login_success()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SshFact("login_success", "4242", "2026-09-02T04:35:10Z", "Accepted publickey for a from 10.0.0.1 port 22"),
            SshFact("session_opened", "4242", "2026-09-02T04:35:10Z", "session opened for user a"),
            SshFact("session_closed", "4242", "2026-09-02T04:35:12Z", "session closed for user a"),
            // same pid, ~10 hours later — a different connection entirely.
            SshFact("login_success", "4242", "2026-09-02T14:58:43Z", "Accepted publickey for b from 10.0.0.2 port 22"),
            SshFact("session_opened", "4242", "2026-09-02T14:58:43Z", "session opened for user b"),
            SshFact("session_closed", "4242", "2026-09-02T14:58:44Z", "session closed for user b"),
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out var merged);

        Assert.Equal(2, result.Count);
        Assert.Equal(4, merged);
        Assert.All(result, f => Assert.Equal("Login → Session Opened → Session Closed", f.Fields["session_state"]));
    }

    /// <summary>A session interactively held open for minutes must not be split by a time window —
    /// the boundary here is 'login_success' itself, never a gap threshold.</summary>
    [Fact]
    public void A_long_held_open_session_is_not_split()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SshFact("login_success", "5000", "2026-09-02T10:00:00Z", "Accepted publickey for priyanshu from 10.0.0.1 port 22"),
            SshFact("session_opened", "5000", "2026-09-02T10:00:00Z", "session opened for user priyanshu"),
            SshFact("session_closed", "5000", "2026-09-02T10:12:42Z", "session closed for user priyanshu"), // 12m42s later
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out var merged);

        Assert.Single(result);
        Assert.Equal(2, merged);
    }

    /// <summary>An orphan session_opened+session_closed with no preceding login_success in view (a
    /// truncated log, or a session that predates the capture window) is kept, not silently dropped.</summary>
    [Fact]
    public void An_orphan_ssh_session_pair_with_no_login_success_is_kept()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SshFact("session_opened", "6000", "2026-09-02T10:00:00Z", "session opened for user priyanshu"),
            SshFact("session_closed", "6000", "2026-09-02T10:00:05Z", "session closed for user priyanshu"),
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out var merged);

        var f = Assert.Single(result).Fields;
        Assert.Equal(1, merged);
        Assert.Equal("Session Opened → Closed (no preceding login record in this log)", f["session_state"]);
    }

    /// <summary>A login with no close because the log ends mid-session is kept open, not silently
    /// completed.</summary>
    [Fact]
    public void A_login_with_no_close_because_the_log_ended_is_kept_open()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SshFact("login_success", "7000", "2026-09-02T10:00:00Z", "Accepted publickey for priyanshu from 10.0.0.1 port 22"),
            SshFact("session_opened", "7000", "2026-09-02T10:00:00Z", "session opened for user priyanshu"),
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out var merged);

        var f = Assert.Single(result).Fields;
        Assert.Equal(1, merged);
        Assert.Equal("Login → Session Opened (not closed in this log)", f["session_state"]);
    }

    /// <summary>login_failure is a different event_type entirely and must never be touched by this
    /// merge — it is the highest-value negative-space evidence in the artifact.</summary>
    [Fact]
    public void A_login_failure_row_is_never_absorbed()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SshFact("login_failure", "8000", "2026-09-02T10:00:00Z", "Failed password for invalid user admin from 10.0.0.9 port 22"),
            SshFact("login_success", "4242", "2026-09-02T10:00:00Z", "Accepted publickey for priyanshu from 10.0.0.1 port 22"),
            SshFact("session_opened", "4242", "2026-09-02T10:00:00Z", "session opened for user priyanshu"),
            SshFact("session_closed", "4242", "2026-09-02T10:00:02Z", "session closed for user priyanshu"),
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out _);

        Assert.Equal(2, result.Count);
        Assert.Contains(result, f => f.Fields["event_type"] == "login_failure");
    }

    /// <summary>sudo's own session pair shares the event_type spelling but a different process, and
    /// must be left untouched by this merge — AggregateSudoSessions owns it.</summary>
    [Fact]
    public void A_sudo_session_pair_is_not_touched_by_the_ssh_lifecycle_merge()
    {
        var facts = new List<ForenSight.Core.Fact>
        {
            SudoFact("session_opened", "priyanshu", "9000", "2026-09-02T10:00:00Z", "pam_unix(sudo:session): session opened"),
            SudoFact("session_closed", "priyanshu", "9000", "2026-09-02T10:00:02Z", "pam_unix(sudo:session): session closed"),
        };

        var result = LinuxAuthCollector.AggregateSshSessionLifecycle(facts, out var merged);

        Assert.Equal(2, result.Count);
        Assert.Equal(0, merged);
    }

    private static ForenSight.Core.Fact SshFact(string eventType, string pid, string ts, string raw) =>
        new("linux.artifacts", "Auth / Logons (journald)", ForenSight.Core.FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["event_type"] = eventType,
                ["process"] = "sshd-session",
                ["pid"] = pid,
                ["timestamp_utc"] = ts,
                ["raw_line"] = raw,
            });

    private static ForenSight.Core.Fact SudoFact(string eventType, string user, string pid, string ts, string raw) =>
        new("linux.artifacts", "Auth / Logons (journald)", ForenSight.Core.FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["event_type"] = eventType,
                ["user"] = user,
                ["process"] = "sudo",
                ["pid"] = pid,
                ["timestamp_utc"] = ts,
                ["raw_line"] = raw,
            });


    /// <summary>The structural tests reject an all-0xFF slot, but a partially-overwritten one can
    /// satisfy them while carrying a residual dtime of a few thousand seconds. Measured on a real
    /// host: 23 of 389 reported deletions landed in 1970.</summary>
    [Theory]
    [InlineData(11822, false)]              // 1970-01-01 03:17 -- residual garbage
    [InlineData(0, false)]                  // never deleted
    [InlineData(946684799, false)]          // 1999-12-31, before ext4 existed
    [InlineData(1788187575, true)]          // 2026-08-31, a real deletion on the test host
    [InlineData(uint.MaxValue, false)]      // the all-ones sentinel
    public void Only_a_deletion_time_that_could_have_happened_is_accepted(long dtime, bool plausible)
        => Assert.Equal(plausible, LinuxDeletedCollector.IsPlausibleDeletionTime((uint)dtime));

    /// <summary>A clock set years ahead is itself worth reporting, so the upper bound cuts only the
    /// physically impossible rather than anything merely surprising.</summary>
    [Fact]
    public void A_deletion_dated_slightly_in_the_future_is_kept_but_a_far_future_one_is_not()
    {
        var soon = (uint)DateTimeOffset.UtcNow.AddDays(30).ToUnixTimeSeconds();
        var absurd = (uint)DateTimeOffset.UtcNow.AddYears(20).ToUnixTimeSeconds();

        Assert.True(LinuxDeletedCollector.IsPlausibleDeletionTime(soon));
        Assert.False(LinuxDeletedCollector.IsPlausibleDeletionTime(absurd));
    }

    [Theory]
    [InlineData("CRON", "(root) CMD (/tmp/.systemd-helper 3)", true)]
    [InlineData("CRON", "(evidence2) CMD (/usr/bin/env true)", true)]
    // cron complaining it could not mail the output records nothing a person did.
    [InlineData("CRON", "(CRON) info (No MTA installed, discarding output)", false)]
    [InlineData("CRON", "(CRON) STARTUP (V5.0)", false)]
    public void Cron_status_chatter_is_dropped_and_the_command_line_is_kept(string id, string message, bool kept)
        => Assert.Equal(kept, LinuxLogTargets.IsHighValueLogMessage(id, message));


    /// <summary>auditd's ENRICHED records append a second field block after an ASCII group separator
    /// (0x1D). Without cutting there, 2,534 rows on the measured host carried an audit_key of
    /// "(null)\u001DARCH=aarch64" -- the separator and everything after it inside the value.</summary>
    [Fact]
    public void An_enriched_audit_record_does_not_leak_its_second_field_block_into_a_value()
    {
        var line = "type=SYSCALL msg=audit(1788204030.523:150): comm=\"apt\" key=\"forensight-exec\"\u001DARCH=aarch64 UID=\"root\"";

        var f = Assert.Single(LinuxAuditCollector.ParseLines("m", new[] { line }, "/var/log/audit/audit.log")).Fields;

        Assert.Equal("forensight-exec", f["audit_key"]);
        Assert.Equal("apt", f["process_name"]);
    }

    /// <summary>auditd's own enriched AUID= resolution (done at record time, on the record's OWN
    /// host) is preferred over the local scanning machine's /etc/passwd lookup — the exact shape
    /// measured on the real baseline, where a bare USER_END has no 'acct' field of its own.</summary>
    [Fact]
    public void The_enriched_AUID_name_resolves_the_account_when_acct_is_absent()
    {
        var line = "type=USER_END msg=audit(1788187633.632:1014): pid=16733 uid=0 auid=1000 ses=23 subj=unconfined " +
            "msg='op=PAM:session_close res=success'UID=\"root\" AUID=\"priyanshu\"";

        var f = Assert.Single(LinuxAuditCollector.ParseLines("m", new[] { line }, "/var/log/audit/audit.log")).Fields;

        Assert.Equal("priyanshu", f["user_account"]);
    }

    /// <summary>auditd spells an unresolved enriched name as the literal "unset" — carrying that
    /// through would put the word "unset" in the account column instead of leaving it null.</summary>
    [Fact]
    public void The_enriched_unset_placeholder_never_becomes_the_account_name()
    {
        var line = "type=USER_ACCT msg=audit(1788369756.119:2956): auid=4294967295 pid=955 uid=4294967295 ses=4294967295 " +
            "res=successAUID=\"unset\" UID=\"unset\"";

        var f = Assert.Single(LinuxAuditCollector.ParseLines("m", new[] { line }, "/var/log/audit/audit.log")).Fields;

        Assert.True(string.IsNullOrEmpty(f["user_account"]));
    }

    /// <summary>An unquoted value glued directly to the separator (no space) used to swallow the
    /// WHOLE enriched block into that value, so UID= never became its own field at all.</summary>
    [Fact]
    public void An_enriched_field_glued_to_the_preceding_unquoted_value_is_still_parsed()
    {
        var line = "type=USER_END msg=audit(1788187633.632:1014): pid=1 uid=0 auid=1000 ses=1 res=success'UID=\"root\" AUID=\"priyanshu\" GID=\"root\"";

        var f = Assert.Single(LinuxAuditCollector.ParseLines("m", new[] { line }, "/var/log/audit/audit.log")).Fields;

        // res still resolves clean (the swallow bug did not corrupt outcome before either).
        Assert.Equal("Success", f["outcome"]);
        Assert.Equal("priyanshu", f["user_account"]);
    }

    /// <summary>auditd spells "no value" as the literal (null); carrying it through renders a column
    /// full of the word rather than an empty cell.</summary>
    [Fact]
    public void The_literal_null_placeholder_becomes_an_empty_cell()
    {
        var line = "type=SYSCALL msg=audit(1788204030.523:151): comm=\"sh\" key=\"(null)\"\u001DARCH=aarch64";

        var f = Assert.Single(LinuxAuditCollector.ParseLines("m", new[] { line }, "/var/log/audit/audit.log")).Fields;

        Assert.True(string.IsNullOrEmpty(f["audit_key"]));
    }

    [Theory]
    // The machine configuring itself: systemd units, BPF loads, firewall installs, credential refresh.
    [InlineData("type=SERVICE_START msg=audit(1788204030.523:200): unit=cups comm=\"systemd\"", 0)]
    [InlineData("type=BPF msg=audit(1788204030.523:201): prog-id=42 op=LOAD", 0)]
    [InlineData("type=NETFILTER_CFG msg=audit(1788204030.523:202): table=filter family=2 entries=0", 0)]
    [InlineData("type=CRED_REFR msg=audit(1788204030.523:203): acct=\"root\" res=success", 0)]
    // AppArmor narrating the profiles it loads at boot -- hundreds per boot, evidence of nothing.
    [InlineData("type=AVC msg=audit(1788204030.523:204): apparmor=\"STATUS\" operation=\"profile_load\" name=\"/usr/bin/x\"", 0)]
    // An AppArmor DENIAL is a security event: something was blocked.
    [InlineData("type=AVC msg=audit(1788204030.523:205): apparmor=\"DENIED\" operation=\"open\" name=\"/etc/shadow\"", 1)]
    // A person's act is never ambient.
    [InlineData("type=SYSCALL msg=audit(1788204030.523:206): comm=\"sudo\" exe=\"/usr/bin/sudo\" success=yes", 1)]
    [InlineData("type=USER_ACCT msg=audit(1788204030.523:207): acct=\"priyanshu\" res=success", 1)]
    public void Ambient_kernel_and_service_events_are_dropped_but_denials_and_acts_are_kept(string line, int expected)
        => Assert.Equal(expected, LinuxAuditCollector.ParseLines("m", new[] { line }, "/var/log/audit/audit.log").Count);

    /// <summary>A SYSCALL SUPPORTS whatever it accompanies rather than rescuing it. Every audited
    /// act carries one, ambient acts included -- an AppArmor profile load is AVC + SYSCALL +
    /// PROCTITLE because apparmor_parser made a syscall to load the profile. Treating the syscall as
    /// proof a person acted kept all 1,301 profile loads on the measured host.</summary>
    [Fact]
    public void A_supporting_syscall_does_not_rescue_an_ambient_event()
    {
        var lines = new[]
        {
            "type=AVC msg=audit(1788204030.523:300): apparmor=\"STATUS\" operation=\"profile_load\" name=\"podman\"",
            "type=SYSCALL msg=audit(1788204030.523:300): comm=\"apparmor_parser\" exe=\"/sbin/apparmor_parser\" success=yes",
            "type=PROCTITLE msg=audit(1788204030.523:300): proctitle=2F7362696E2F61707061726D6F725F706172736572",
        };

        Assert.Empty(LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log"));
    }

    /// <summary>A record that stands on its own -- a login, an execve, a config change -- makes the
    /// whole event real however much ambient traffic shares its instant. D-A5 (2026-09-14): the two
    /// records here carry no pid at all and are UNRELATED acts (a systemd unit start, a PAM account
    /// check) that merely happen to land in the same millisecond -- CLAUDE.md §2c's correlating key
    /// (a shared pid/session/event id, not a coincidental timestamp) does not hold between them, so
    /// they are split and judged independently: the ambient one is dropped, the real one survives on
    /// its own. Updated from the pre-D-A5 assertion (both merged into one row) -- that was the exact
    /// "ambient borrows a real record's verdict by sharing its timestamp" defect D-A5 fixed.</summary>
    [Fact]
    public void An_independent_record_sharing_an_instant_with_an_ambient_one_keeps_the_event()
    {
        var lines = new[]
        {
            "type=SERVICE_START msg=audit(1788204030.523:301): unit=ssh comm=\"systemd\"",
            "type=USER_ACCT msg=audit(1788204030.523:301): acct=\"priyanshu\" res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts).Fields; // SERVICE_START is ambient and dropped; only USER_ACCT survives
        Assert.Equal("1", f["record_count"]);
        Assert.Equal("priyanshu", f["user_account"]);
    }

    /// <summary>A syscall with only supporting records around it is a genuine execution -- the
    /// ambient test must not swallow the ordinary case.</summary>
    [Fact]
    public void A_plain_syscall_event_is_never_ambient()
    {
        var lines = new[]
        {
            "type=SYSCALL msg=audit(1788204030.523:302): comm=\"sudo\" exe=\"/usr/bin/sudo\" success=yes",
            "type=PROCTITLE msg=audit(1788204030.523:302): proctitle=2F7573722F62696E2F7375646F",
        };

        Assert.Single(LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log"));
    }

    /// <summary>A real login's steps carry the unset ses sentinel right up until USER_START opens
    /// the real session — the (phase, pid, ses) key can never join them, so this chains on pid and a
    /// short time gap instead. Reproduces the exact real-host shape from the plan's own trace.</summary>
    [Fact]
    public void A_full_login_sequence_with_a_late_real_session_id_merges_into_one_row()
    {
        var lines = new[]
        {
            "type=USER_LOGIN msg=audit(1788187649.092:1000): pid=17067 uid=0 auid=1000 ses=4294967295 acct=\"priyanshu\" res=success",
            "type=USER_ACCT msg=audit(1788187649.111:1001): pid=17067 uid=0 auid=1000 ses=4294967295 acct=\"priyanshu\" res=success",
            "type=CRED_ACQ msg=audit(1788187649.112:1002): pid=17067 uid=0 auid=1000 ses=4294967295 res=success",
            "type=USER_START msg=audit(1788187649.199:1003): pid=17067 uid=0 auid=1000 ses=26 acct=\"priyanshu\" res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log");

        var f = Assert.Single(facts).Fields;
        Assert.Equal("login", f["event_type"]);
        Assert.Equal("priyanshu", f["user_account"]);
        Assert.Equal("4", f["record_count"]);
        Assert.Equal(4, f["raw_line"]!.Split('\n').Length);
    }

    /// <summary>A pid reused hours later by a completely different login must split into two rows,
    /// never fuse into one just because the pid matches.</summary>
    [Fact]
    public void A_pid_reused_for_a_later_login_is_not_fused_into_the_earlier_one()
    {
        var lines = new[]
        {
            "type=USER_ACCT msg=audit(1788187510.000:2000): pid=1831 uid=0 auid=1000 ses=4294967295 acct=\"a\" res=success",
            "type=USER_START msg=audit(1788187510.199:2001): pid=1831 uid=0 auid=1000 ses=3 acct=\"a\" res=success",
            // ~10 hours later, same pid, unrelated login.
            "type=USER_ACCT msg=audit(1788224923.000:2100): pid=1831 uid=0 auid=1000 ses=4294967295 acct=\"b\" res=success",
            "type=USER_START msg=audit(1788224923.199:2101): pid=1831 uid=0 auid=1000 ses=9 acct=\"b\" res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log");

        Assert.Equal(2, facts.Count);
        Assert.Equal("a", facts[0].Fields["user_account"]);
        Assert.Equal("b", facts[1].Fields["user_account"]);
        Assert.Equal("2", facts[0].Fields["record_count"]);
        Assert.Equal("2", facts[1].Fields["record_count"]);
    }

    /// <summary>Logout-phase records already carry a real ses from their first record and are left
    /// on the existing (phase, pid, ses) key — this step touches login only.</summary>
    [Fact]
    public void Logout_phase_records_are_untouched_by_the_login_chain()
    {
        var lines = new[]
        {
            "type=USER_END msg=audit(1788187650.000:3000): pid=17067 uid=0 auid=1000 ses=26 acct=\"priyanshu\" res=success",
            "type=CRED_DISP msg=audit(1788187650.010:3001): pid=17067 uid=0 auid=1000 ses=26 acct=\"priyanshu\" res=success",
        };

        var f = Assert.Single(LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log")).Fields;
        Assert.Equal("logout", f["event_type"]);
        Assert.Equal("2", f["record_count"]);
    }

    /// <summary>A gap far past the 30s chain window starts a fresh group even with no ses change at
    /// all -- the boundary is purely time, once the phase is login.</summary>
    [Fact]
    public void A_login_phase_record_more_than_30_seconds_later_starts_a_new_group()
    {
        var lines = new[]
        {
            "type=USER_ACCT msg=audit(1788187510.000:4000): pid=555 uid=0 auid=1000 ses=4294967295 acct=\"c\" res=success",
            "type=USER_ACCT msg=audit(1788187541.000:4001): pid=555 uid=0 auid=1000 ses=4294967295 acct=\"c\" res=success",
        };

        var facts = LinuxAuditCollector.ParseLines("m", lines, "/var/log/audit/audit.log");

        Assert.Equal(2, facts.Count);
        Assert.All(facts, f => Assert.Equal("1", f.Fields["record_count"]));
    }

    /// <summary>--all-log-records reverses the filter, per Gateway #19 6.3.</summary>
    [Fact]
    public void The_operator_can_ask_for_every_record_back()
    {
        var line = "type=BPF msg=audit(1788204030.523:400): prog-id=42 op=LOAD";

        Assert.Empty(LinuxAuditCollector.ParseLines("m", new[] { line }, "/p", allRecords: false, out var dropped));
        Assert.Equal(1, dropped);
        Assert.Single(LinuxAuditCollector.ParseLines("m", new[] { line }, "/p", allRecords: true, out var none));
        Assert.Equal(0, none);
    }

}
