using ForenSight.Core;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux sub-collector for the OS Artifacts / Operating System Metrics module
/// (docs/gateways/os-artifacts-metrics.md, Option C hybrid routing). STUB — this dev
/// machine is macOS, so this class is compile-verified and runtime-OS-gated but not
/// runtime-tested. It contributes nothing when the parent runs on a non-Linux host,
/// and nothing yet (returns empty) even when it IS the host OS, until fleshed out.
///
/// Planned mechanism per sub-artifact (§5 locked decisions, Option C routing; UAC-style
/// "shell to native tools / parse native config" discipline, no distro-specific package
/// beyond what ships on every mainstream distro):
///
/// Persistent history → direct file/config reads (no live API querying for these):
///   - USB connection history        → /var/log/syslog | journalctl -k grep (kernel USB
///                                      enumeration lines) or udevadm info --query=all
///                                      --export-db (current + historical udev database)
///   - Installed applications         → dpkg --get-selections / `dpkg-query -W` (Debian-family),
///                                      rpm -qa (RHEL-family) — read the package DB directly,
///                                      never a network package-manager call
///   - Saved Wi-Fi network profiles   → /etc/NetworkManager/system-connections/*.nmconnection
///                                      (profile fields only; PSK is a separate elevated path)
///   - OS install info                → /etc/os-release (NAME/VERSION), filesystem creation
///                                      time of /etc (or /lost+found) as an install-date proxy,
///                                      /etc/timezone or /etc/localtime symlink target for TZ
///   - Scheduled tasks / services     → out of scope on Linux (§7 tags this "(Win)"); systemd
///                                      timer/unit enumeration could be a later cross-reference,
///                                      not part of this module's v1 Linux scope
///   - User account list              → /etc/passwd (real users: UID >= 1000 by convention,
///                                      excluding nobody/nologin shells)
///
/// Volatile live state → argument-array CLI shell-out (no on-disk artifact exists for these):
///   - Active network connections     → `ss -tanp` (falls back to `netstat -tanp` if absent)
///   - Mapped network drives          → `mount` filtered to nfs/cifs/smbfs entries, or
///                                      /proc/mounts read directly
///   - Currently logged-on session    → `who` / `w` (reads utmp, read-only)
///   - System UUID / hardware         → /sys/class/dmi/id/product_uuid (root-readable only —
///                                      elevation-gated), /proc/cpuinfo, /proc/meminfo
///
/// Elevation-gated cleartext secret, always logged (attempt AND skip):
///   - Saved Wi-Fi passwords (PSK)    → NetworkManager `.nmconnection` files are root-readable
///                                      only (permissions 600); read attempted only when
///                                      Environment.IsPrivilegedProcess is true, every
///                                      attempt/skip recorded to Footprint with the privilege
///                                      actually used.
/// </summary>
internal static class LinuxOsMetricsCollector
{
    public static Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a Linux-only code path off-host, never throws.
        if (context.HostOs != HostOs.Linux)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        // Not implemented yet — ponytail: smallest working slice is the macOS collector;
        // flesh this out artifact-by-artifact per the plan above when Linux is the target.
        _ = moduleId;
        return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
