using System.Linq;
using System.Text.RegularExpressions;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Gateway #19 §6 targeted collection for Linux log artifacts — the direct counterpart of
/// <c>EventLogChannels.IsHighValueRecord</c> on Windows, and built on the SAME axis: a record is
/// collected because it records SOMEONE DOING SOMETHING, not because the system was unhappy.
///
/// That axis is the whole design. The obvious rule for journald is "keep priority ≤ warning", and it
/// is wrong for this tool: priority is system HEALTH. A kernel DMA warning is high priority and no
/// evidence of anything; an ordinary "session opened for user root" is priority 6 (info) and is the
/// single most investigated line on the machine. Windows made the same choice by keeping 4624/4688/
/// 4720/7045 rather than "all errors", and this keeps it identically.
///
/// WHY IT MATTERS, measured on a real Ubuntu 26.04 host (2026-09-02): the Lab tier collected 197,312
/// journald facts, 96.7% of them priority 6, dominated by identifiers no investigation reads —
/// systemd unit lifecycle (24,536), kernel boot enumeration (16,735), dbus, cups, NetworkManager,
/// sbkeysync, ubuntu-insights.
///
/// SATISFIES §6.3: it keys on the record's own SYSLOG_IDENTIFIER/_COMM — what produced the record,
/// which is what the record provably IS — never on which file or directory it came from; the
/// dismissed count is disclosed per sub-artifact; <c>--all-log-records</c> reverses it from the CLI;
/// and the tamper trail below is kept unconditionally, so the Linux equivalent of Windows' 1102/104
/// log-clearing floor can never be dismissed.
/// </summary>
internal static class LinuxLogTargets
{
    /// <summary>
    /// Producers whose records ARE actor actions. Grouped by what an examiner is looking for, and
    /// deliberately not by how noisy each one is.
    /// </summary>
    private static readonly HashSet<string> ActorIdentifiers = new(StringComparer.OrdinalIgnoreCase)
    {
        // Authentication and session establishment — who got on this machine, when, from where.
        "sshd", "sshd-session", "sshd-auth", "systemd-logind", "login", "su", "sudo", "doas",
        "polkitd", "pkexec", "gdm-password", "gdm-launch-environment", "lightdm", "sddm",
        "unix_chkpwd", "dbus-daemon-launch-helper",

        // Account and credential changes — persistence by creating or elevating a user.
        "useradd", "usermod", "userdel", "groupadd", "groupdel", "groupmod", "gpasswd",
        "passwd", "chpasswd", "chage", "newusers", "vipw", "visudo",

        // Deferred and scheduled execution — the classic persistence mechanism.
        "cron", "crond", "anacron", "atd", "at", "systemd-run",

        // Software installation — what was put on the machine.
        "dpkg", "apt", "apt-get", "aptd", "unattended-upgrade", "snapd", "snap",
        "dnf", "yum", "rpm", "flatpak", "pip", "pip3",

        // Container runtimes — execution that does not appear as an ordinary process tree.
        "dockerd", "docker", "containerd", "podman", "runc", "crio",

        // Remote access and tunnelling — exfiltration and lateral movement paths.
        "openvpn", "wg-quick", "wireguard", "xrdp", "vncserver", "x11vnc",
        "teamviewerd", "anydesk", "rustdesk", "ngrok", "tailscaled", "zerotier-one",

        // Removable media and mounts — what was attached, and what was copied off.
        "udisksd", "mount", "umount", "usbguard", "gvfsd", "gvfs-udisks2-volume-monitor",
    };

    /// <summary>
    /// The anti-forensic trail. These stay REGARDLESS of anything else, the way Windows keeps
    /// 1102/104: a journal being vacuumed or the audit daemon being stopped is the evidence that
    /// evidence was removed, and a rule that could dismiss it would outrank a severity floor.
    /// </summary>
    private static readonly HashSet<string> TamperTrailIdentifiers = new(StringComparer.OrdinalIgnoreCase)
    {
        "systemd-journald", "auditd", "audit", "rsyslogd", "syslog-ng", "journalctl", "logrotate",
    };

    /// <summary>True when a journald record is one the Lab tier collects. <paramref name="comm"/> is
    /// the fallback for a record carrying no SYSLOG_IDENTIFIER — the process name is the same claim
    /// about what produced it.</summary>
    public static bool IsHighValueJournalRecord(string? syslogIdentifier, string? comm)
    {
        var id = !string.IsNullOrEmpty(syslogIdentifier) ? syslogIdentifier : comm;
        if (string.IsNullOrEmpty(id))
            return false;
        return TamperTrailIdentifiers.Contains(id) || ActorIdentifiers.Contains(id);
    }

    /// <summary>Same test for a syslog line, which names its producer in the same way once the line
    /// has parsed. An UNPARSED line is kept: the collector cannot show it is noise, and refusing to
    /// judge is the honest outcome — see <c>LinuxSyslogCollector</c>, whose parser silently produced
    /// null for every field on modern rsyslog hosts until 2026-09-02.</summary>
    public static bool IsHighValueSyslogLine(string? process) =>
        string.IsNullOrEmpty(process) || IsHighValueJournalRecord(process, null);

    /// <summary>
    /// Producers that are SERVICES: they emit both actor events and their own operational chatter,
    /// so "who produced this" cannot separate the two and the message has to be read as well.
    /// Measured on a real Ubuntu 26.04 host, these five accounted for 2,074 of the 3,094 records
    /// that survived the producer test — 67% of what was left was a daemon narrating its own
    /// lifecycle.
    /// </summary>
    /// <param name="message">The record's own message text.</param>
    /// <returns>False when the record is that producer talking about itself.</returns>
    public static bool IsHighValueLogMessage(string? identifier, string? message)
    {
        if (string.IsNullOrEmpty(identifier) || string.IsNullOrEmpty(message))
            return true; // cannot judge it — keep it, same posture as the unparsed-syslog rule

        switch (identifier.ToLowerInvariant())
        {
            // cron brackets EVERY job with a PAM session pair. The CMD line records what actually
            // ran; the pair around it is implied by that line, exactly like dpkg's status lines.
            // anacron additionally narrates its own scheduler bookkeeping ("Normal exit (0 jobs
            // run)", "Will run job...", "Anacron 2.3 started on...") -- pure self-talk, never a job
            // a person scheduled (the job itself is still the CMD line, unaffected).
            case "cron":
            case "crond":
            case "anacron":
                return !message.Contains("pam_unix(cron:session)", StringComparison.Ordinal)
                       && !message.Contains("pam_unix(crond:session)", StringComparison.Ordinal)
                       && !message.StartsWith("(CRON) info", StringComparison.Ordinal)
                       && !message.StartsWith("(CRON) STARTUP", StringComparison.Ordinal)
                       && !message.StartsWith("(CRON) INFO", StringComparison.Ordinal)
                       && !message.StartsWith("Normal exit", StringComparison.Ordinal)
                       && !message.StartsWith("Will run job", StringComparison.Ordinal)
                       && !message.StartsWith("Jobs will be executed", StringComparison.Ordinal)
                       && !message.StartsWith("Anacron ", StringComparison.Ordinal);

            // snapd tags its own log lines with the Go source file and line that emitted them -- a
            // convention the Go compiler/logger maintains, not a name this tool invented, so a
            // shape match (CLAUDE.md §4B "prefer a signal the OS already maintains") replaces the
            // hand-kept prefix list this used to be: that list was already missing real snapd
            // source files seen on a real host (session_agent.go, fdo.go) the day it was written,
            // which is exactly how a denylist rots.
            case "snapd":
            case "snap":
                return !SnapdGoSourceTag.IsMatch(message);

            // Container-runtime daemons narrate startup/shutdown at level=info, plus a periodic
            // internal health probe with no level= tag at all (docker.service polling whether a
            // container's mount is already in place -- identical in shape on every occurrence, a
            // machine talking to itself, never an actor). Real container activity is the
            // linux.containers module's subject, not this artifact's.
            case "dockerd":
            case "docker":
            case "containerd":
            case "runc":
            case "crio":
            case "podman":
                return !message.Contains("level=info", StringComparison.Ordinal)
                       && !message.Contains("failed to determine if container is already mounted", StringComparison.Ordinal);

            // The tamper trail, narrowed. Keeping these producers UNCONDITIONALLY meant keeping
            // "Journal started"/"Journal stopped" at every boot (or auditd's own "Init complete"/
            // "No plugins found"/"The audit daemon is exiting" startup-shutdown banner), none of
            // which is evidence that evidence was removed. The anomaly words below are: a journal
            // being vacuumed or truncated, a corrupt file, records the logger admits it dropped or
            // suppressed, and a clock that moved -- the ways a log stops being a faithful record.
            case "systemd-journald":
            case "rsyslogd":
            case "syslog-ng":
            case "journalctl":
            case "logrotate":
            case "auditd":
            case "audit":
                return IntegrityAnomalyWords.Any(w => message.Contains(w, StringComparison.OrdinalIgnoreCase));

            default:
                return true;
        }
    }

    // S5-style bounded match timeout, same discipline every other regex in this codebase's Linux
    // tier applies to a suspect-controlled string.
    private static readonly Regex SnapdGoSourceTag = new(
        @"^\w+\.go:\d+:", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    /// <summary>The only reason to keep a logger's own record: it is reporting that the log itself
    /// is no longer complete or truthful. Substrings, not whole words -- "truncat" catches
    /// truncated/truncating, "dropped" catches "Suppressed N messages"/"dropped N messages".</summary>
    private static readonly string[] IntegrityAnomalyWords =
    {
        "vacuum", "corrupt", "truncat", "suppress", "dropped", "clock stepped", "time changed",
    };

    /// <summary>
    /// dpkg's own state machine, not a package action. A dpkg.log operation writes several
    /// "status &lt;state&gt; &lt;pkg&gt;" lines (half-configured, unpacked, installed) around each real
    /// action, plus "trigproc" for trigger processing — 10,772 of 15,164 lines (71%) on the measured
    /// host. Every one of them is implied by the install/upgrade/remove/purge line it brackets, so
    /// nothing about what was installed is lost by dropping them.
    /// </summary>
    public static bool IsHighValuePackageLine(string? rawLine)
    {
        if (string.IsNullOrEmpty(rawLine))
            return true; // cannot judge it — keep it
        // "2026-04-23 01:17:55 status installed foo:arm64 1.2-3" — the action is the third token.
        var parts = rawLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 3)
            return true;
        var action = parts[2];
        return !action.Equals("status", StringComparison.OrdinalIgnoreCase)
               && !action.Equals("trigproc", StringComparison.OrdinalIgnoreCase);
    }
}
