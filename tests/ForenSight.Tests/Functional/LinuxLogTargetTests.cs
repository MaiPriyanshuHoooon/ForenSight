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
    // the tamper trail, narrowed to records saying the log is no longer faithful.
    [InlineData("systemd-journald", "Journal started", false)]
    [InlineData("systemd-journald", "Journal stopped", false)]
    [InlineData("systemd-journald", "Vacuuming done, freed 512.0M of archived journals", true)]
    [InlineData("systemd-journald", "File /var/log/journal/x/system.journal corrupted or uncleanly shut down", true)]
    [InlineData("systemd-journald", "Suppressed 1420 messages from /system.slice", true)]
    [InlineData("rsyslogd", "rsyslogd's groupid changed to 101", false)]
    [InlineData("rsyslogd", "imuxsock: 512 messages dropped due to rate-limiting", true)]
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
    [InlineData("session_closed", "sudo", "pam_unix(sudo:session): session closed for user root", false)]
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

}
