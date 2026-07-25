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
                $"Windows serial reader invoked on {HostOsDetector.Current} — runtime-gated to no-op (§4).");
        return ReadOnWindows(toolDir, footprint);
    }

    [SupportedOSPlatform("windows")]
    private static SerialReadResult ReadOnWindows(string toolDir, FootprintLog footprint)
    {
        var powershell = System.IO.Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!System.IO.File.Exists(powershell))
            return SerialReadResult.Unreadable("windows powershell",
                "powershell.exe not found under SystemDirectory — cannot query Win32_DiskDrive (Q5 hard fail).");
        try
        {
            var args = new[]
            {
                "-NoProfile", "-NonInteractive", "-Command",
                "Get-CimInstance Win32_DiskDrive | Select-Object DeviceID,SerialNumber | ConvertTo-Json -Compress",
            };
            var (exit, stdout, _) = ProcessRunner.RunAsync(
                powershell, args, "licensing", "Device Serial", footprint, CancellationToken.None, TimeSpan.FromSeconds(30))
                .GetAwaiter().GetResult();
            if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
                return SerialReadResult.Unreadable("windows powershell",
                    "Win32_DiskDrive query returned no data — controller serial unreadable (Q5 hard fail).");
            var serial = ParseFirstSerial(stdout);
            return serial is null
                ? SerialReadResult.Unreadable("windows Win32_DiskDrive",
                    "no non-empty SerialNumber in Win32_DiskDrive (VM / bridge report absent/duplicate) — Q5 hard fail.")
                : new SerialReadResult(serial, "windows Win32_DiskDrive.SerialNumber",
                    "first physical-disk serial used; exact tool-volume→disk binding is §17-hardware [TK].");
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return SerialReadResult.Unreadable("windows powershell",
                $"Win32_DiskDrive query could not run ({ex.GetType().Name}) — controller serial unreadable (Q5 hard fail).");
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
