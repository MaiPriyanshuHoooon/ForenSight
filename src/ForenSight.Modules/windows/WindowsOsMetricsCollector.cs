using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows sub-collector for the OS Artifacts / Operating System Metrics module
/// (docs/gateways/os-artifacts-metrics.md, Option C hybrid routing). STUB — this dev
/// machine is macOS, so this class is compile-verified and runtime-OS-gated but not
/// runtime-tested. It contributes nothing when the parent runs on a non-Windows host,
/// and nothing yet (returns empty) even when it IS the host OS, until fleshed out.
///
/// Planned mechanism per sub-artifact (§5 locked decisions, Option C routing):
///
/// Persistent history → raw-volume NTFS read (never VSS — a shadow copy is a write) of
/// the locked hive files, parsed offline with the Zimmerman `Registry` NuGet
/// (MIT-licensed `Registry.dll`, same court-tested library RECmd embeds):
///   - USB connection history        → SYSTEM hive: CurrentControlSet\Enum\USBSTOR,
///                                      SOFTWARE hive: MountedDevices, NTUSER.DAT: MountPoints2
///   - Installed applications         → SOFTWARE hive: Microsoft\Windows\CurrentVersion\Uninstall
///                                      (both 32/64-bit views) — NEVER Win32_Product (MSI
///                                      self-repair write side effect, forbidden by the gateway)
///   - Saved Wi-Fi network profiles   → SOFTWARE hive: Microsoft\WlanSvc\Interfaces (profile
///                                      list only; cleartext key is a separate elevated path)
///   - OS install info                → SOFTWARE hive: Microsoft\Windows NT\CurrentVersion
///                                      (InstallDate, RegisteredOwner, ProductName); time zone
///                                      from SYSTEM hive: CurrentControlSet\Control\TimeZoneInformation
///   - Scheduled tasks                → %WINDIR%\System32\Tasks XML definitions (raw read)
///   - Windows services definitions   → SYSTEM hive: CurrentControlSet\Services
///   - User account list              → SAM hive: SAM\Domains\Account\Users (raw read; live
///                                      enumeration mirrored via CIM as the low-friction default)
///
/// Volatile live state → live CIM (System.Management), never Win32_Product:
///   - Active network connections     → GetActiveTcpConnections/GetActiveTcpListeners
///                                      (System.Net.NetworkInformation) or Win32_NetworkConnection
///   - Mapped network drives          → Win32_MappedLogicalDisk / Win32_NetworkConnection
///   - Currently logged-on session    → Win32_ComputerSystem.UserName / Win32_LogonSession
///   - System UUID / hardware         → Win32_ComputerSystemProduct.UUID, Win32_BIOS.SerialNumber
///
/// Elevation-gated cleartext secret, always logged (attempt AND skip):
///   - Saved Wi-Fi passwords          → `netsh wlan show profile "&lt;ssid&gt;" key=clear`
///                                      (ArgumentList, never a concatenated string); the
///                                      cleartext key line only appears when elevated —
///                                      unprivileged runs get the profile list with no key.
/// </summary>
internal static class WindowsOsMetricsCollector
{
    public static Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a Windows-only code path off-host, never throws.
        if (context.HostOs != HostOs.Windows)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        // Not implemented yet — ponytail: smallest working slice is the macOS collector;
        // flesh this out artifact-by-artifact per the plan above when Windows is the target.
        _ = moduleId;
        return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
