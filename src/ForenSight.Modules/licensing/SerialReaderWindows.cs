using System.Runtime.Versioning;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// Windows controller-serial reader (docs/gateways/licensing.md §7 Q1). RUNTIME-OS-GATED: on any
/// non-Windows host it returns <see cref="SerialReadResult.Unreadable"/> immediately, never spawning
/// (§4). On Windows it reads <c>Win32_DiskDrive.SerialNumber</c> via a PowerShell CIM query — an
/// absolute-path (SystemDirectory) arg-array spawn, no shell string, no PATH lookup (Gateway #5 H1).
///
/// UNVERIFIED CEILING [§17]: this dev host is macOS-arm64, so the live SetupAPI/WMI behaviour and the
/// exact tool-volume → physical-disk mapping are NOT hardware-verified here — only the JSON parser is
/// fixture-tested. First-physical-serial is used pending the §17 provisioning bindability gate that
/// pins the exact stick. Disclosed, never silently trusted.
/// </summary>
internal static class SerialReaderWindows
{
    public static SerialReadResult Read(string toolDir, FootprintLog footprint)
    {
        if (!OperatingSystem.IsWindows())
            return SerialReadResult.Unreadable("windows reader",
                $"Windows serial reader invoked on {HostOsDetector.Current} — runtime-gated to no-op.");
        return ReadOnWindows(toolDir, footprint);
    }

    [SupportedOSPlatform("windows")]
    private static SerialReadResult ReadOnWindows(string toolDir, FootprintLog footprint)
    {
        var powershell = System.IO.Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!System.IO.File.Exists(powershell))
            return SerialReadResult.Unreadable("windows powershell",
                "powershell.exe not found under SystemDirectory — cannot query Win32_DiskDrive (hard fail).");
        try
        {
            var args = new[]
            {
                "-NoProfile", "-NonInteractive", "-Command",
                "Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,SerialNumber | ConvertTo-Json -Compress",
            };
            // §4 honest disclosure: ProcessRunner records the SPAWN, but a PowerShell child also
            // LITTERS the target, and that residue was invisible in the report until the 16 Aug
            // change-journal census found it. Recorded before the spawn so it is disclosed even if
            // the child then fails or times out — the files are written either way.
            footprint.Record(FootprintKind.Other, "licensing",
                "Device Serial: starting a PowerShell child WRITES to the target, over and above the " +
                "spawn recorded separately below. Verified by NTFS change-journal census on Windows 11 " +
                "(2026-08-16), per run: AMSI script-policy probe files '%LOCALAPPDATA%\\Temp\\" +
                "__PSScriptPolicyTest_<random>.ps1/.psm1' are created and then deleted (deletion leaves " +
                "a record in '$Extend\\$Deleted' and in the change journal — deleted is not erased), and " +
                "'%LOCALAPPDATA%\\Microsoft\\Windows\\PowerShell\\StartupProfileData-NonInteractive' is " +
                "rewritten. A PowerShell Operational event-log write " +
                "('Microsoft-Windows-PowerShell%4Operational.evtx') was observed on one of three census " +
                "runs — event-log flushing is periodic, so treat it as expected on any given run rather " +
                "than absent. This is the licence gate reading the controller serial, so it happens on " +
                "EVERY run, before any module is selected, and it cannot be switched off without " +
                "disabling licence enforcement.");

            var (exit, stdout, _) = ProcessRunner.RunAsync(
                powershell, args, "licensing", "Device Serial", footprint, CancellationToken.None, TimeSpan.FromSeconds(30))
                .GetAwaiter().GetResult();
            if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
                return SerialReadResult.Unreadable("windows powershell",
                    "Win32_DiskDrive query returned no data — controller serial unreadable (hard fail).");
            var serial = ParseFirstSerial(stdout);
            return serial is null
                ? SerialReadResult.Unreadable("windows Win32_DiskDrive",
                    "no non-empty SerialNumber in Win32_DiskDrive (VM / bridge report absent/duplicate) — hard fail.")
                : new SerialReadResult(serial, "windows Win32_DiskDrive.SerialNumber",
                    "first physical-disk serial used; exact tool-volume→disk binding is not yet resolved.");
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return SerialReadResult.Unreadable("windows powershell",
                $"Win32_DiskDrive query could not run ({ex.GetType().Name}) — controller serial unreadable (hard fail).");
        }
    }

    /// <summary>Extract the first non-empty SerialNumber from ConvertTo-Json output (either a single
    /// object or an array). Pure — fixture-tested without a Windows host.</summary>
    internal static string? ParseFirstSerial(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in root.EnumerateArray())
                {
                    var s = ReadSerial(item);
                    if (s is not null)
                        return s;
                }
                return null;
            }
            return ReadSerial(root);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string? ReadSerial(JsonElement obj)
    {
        if (obj.ValueKind == JsonValueKind.Object &&
            obj.TryGetProperty("SerialNumber", out var s) &&
            s.ValueKind == JsonValueKind.String)
        {
            var v = s.GetString()?.Trim();
            return string.IsNullOrWhiteSpace(v) ? null : v;
        }
        return null;
    }
}
