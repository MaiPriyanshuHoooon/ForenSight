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
}
