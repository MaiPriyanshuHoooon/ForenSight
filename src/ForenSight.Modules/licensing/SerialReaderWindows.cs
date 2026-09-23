using System.Runtime.Versioning;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// Windows controller-serial reader (docs/gateways/licensing.md §7 Q1). RUNTIME-OS-GATED: on any
/// non-Windows host it returns <see cref="SerialReadResult.Unreadable"/> immediately, never spawning
/// (§4). On Windows it resolves the volume the TOOL BINARY sits on, maps that volume to its physical
/// disk, and reads THAT disk's <c>Win32_DiskDrive.SerialNumber</c> via a PowerShell CIM query — an
/// absolute-path (SystemDirectory) arg-array spawn, no shell string, no PATH lookup (Gateway #5 H1).
///
/// It used to take the FIRST row Win32_DiskDrive returned and ignore the tool's own volume entirely,
/// which inverted the whole scheme (proved on the Windows VM, 2026-08-16, ledger item lic-2): running
/// the binary from a second physical disk produced the host disk's fingerprint, so a licensed USB was
/// refused on every machine except the one it was minted on — the exact field deployment this product
/// exists for — while a licence copied to a second stick on the same machine still ran. WMI does not
/// even enumerate in disk-index order (PHYSICALDRIVE1 came back before PHYSICALDRIVE0 with two disks
/// attached), so "first" was not a stable notion either. Q1 binds to the MEDIUM the tool ships on,
/// whatever its bus — USB stick, external SSD or internal disk are all just a physical disk with a
/// controller serial — which is what SerialReaderMacOs and SerialReaderLinux already do.
///
/// If the tool's disk cannot be resolved, this returns Unreadable. It must NEVER fall back to another
/// disk's serial: that silent degrade to a weaker anchor is precisely the bug above (Q5).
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
        // The volume GUID path, not the drive letter: a tool folder can sit on a volume mounted as a
        // DIRECTORY, and a letter comparison would silently answer about the wrong disk (the Gate-2
        // lesson in WindowsVolumeIdentity, same root cause as lic-2).
        var volumeGuidPath = WindowsVolumeIdentity.TryGetVolumeGuidPath(toolDir);
        var driveRoot = TryGetDriveRoot(toolDir);
        if (volumeGuidPath is null && driveRoot is null)
            return SerialReadResult.Unreadable("windows volume resolution",
                $"the volume holding the tool binary ('{toolDir}') could not be resolved (a network share or a " +
                "removed device?) — the licence binds to the tool's own media, so this is a hard fail.");

        var powershell = System.IO.Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
        if (!System.IO.File.Exists(powershell))
            return SerialReadResult.Unreadable("windows powershell",
                "powershell.exe not found under SystemDirectory — cannot query Win32_DiskDrive (hard fail).");
        try
        {
            // One spawn, two queries, zero selection logic in PowerShell — the join and the choice of
            // disk happen in SelectSerialForToolVolume below, where they are fixture-testable without a
            // Windows host. No caller-supplied string is interpolated into the command.
            var args = new[]
            {
                "-NoProfile", "-NonInteractive", "-Command",
                "ConvertTo-Json -Compress -Depth 4 @{ " +
                "Disks = @(Get-CimInstance Win32_DiskDrive | Select-Object Index,DeviceID,SerialNumber,Model,Size,InterfaceType); " +
                "Partitions = @(Get-Partition -ErrorAction SilentlyContinue | Select-Object DiskNumber,DriveLetter,AccessPaths) }",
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

            var (serial, diskNumber, failure, medium) = SelectSerialForToolVolume(stdout, volumeGuidPath, driveRoot);
            return serial is null
                ? SerialReadResult.Unreadable("windows Win32_DiskDrive",
                    $"{failure} The licence binds to the medium the tool runs from, so no other disk's serial is " +
                    "substituted — this is a hard fail, never a silent degrade to a weaker anchor.")
                : new SerialReadResult(serial, $"windows Win32_DiskDrive.SerialNumber (PHYSICALDRIVE{diskNumber})",
                    $"bound to the physical disk holding the tool binary ('{toolDir}' → " +
                    $"{volumeGuidPath ?? driveRoot} → PHYSICALDRIVE{diskNumber}), not merely the first disk the OS " +
                    "happened to list. One licence = one medium: a USB stick, an external SSD or an internal disk " +
                    "all bind the same way.",
                    medium);
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return SerialReadResult.Unreadable("windows powershell",
                $"Win32_DiskDrive query could not run ({ex.GetType().Name}) — controller serial unreadable (hard fail).");
        }
    }

    /// <summary>The "E:\" style root of a drive-letter path, or null for a UNC/relative one. Only a
    /// secondary match — <see cref="WindowsVolumeIdentity"/> is authoritative; this covers hosts where
    /// Get-Partition reports a DriveLetter but no usable AccessPaths. Parsed by shape rather than via
    /// Path.GetPathRoot so it is testable off-Windows, where those APIs use Unix separator rules.</summary>
    internal static string? TryGetDriveRoot(string? path) =>
        path is { Length: >= 3 } && char.IsLetter(path[0]) && path[1] == ':' && (path[2] == '\\' || path[2] == '/')
            ? $"{char.ToUpperInvariant(path[0])}:\\"
            : null;

    /// <summary>
    /// Join the two CIM result sets and return the serial of the disk that actually holds the tool.
    /// Pure — fixture-tested without a Windows host. Returns a null serial plus the reason when the
    /// tool's disk cannot be identified, or when that disk reports no serial (a virtual disk, a cheap
    /// flash controller, or a USB bridge that hides it): both are hard fails, not fall-throughs.
    /// </summary>
    internal static (string? Serial, int DiskNumber, string Failure, string? Medium) SelectSerialForToolVolume(
        string json, string? volumeGuidPath, string? driveRoot)
    {
        JsonElement root;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json); root = doc.RootElement; }
        catch (JsonException) { return (null, -1, "the disk/partition query returned unparseable JSON.", null); }

        using (doc)
        {
            var serials = ReadDiskSerials(root);
            var diskNumber = FindToolDiskNumber(root, volumeGuidPath, driveRoot);
            if (diskNumber < 0)
                return (null, -1,
                    $"no partition reported the volume holding the tool binary ({volumeGuidPath ?? driveRoot}), so the " +
                    "physical disk it ships on could not be identified.", null);
            if (!serials.TryGetValue(diskNumber, out var disk) || string.IsNullOrWhiteSpace(disk.Serial))
                return (null, diskNumber,
                    $"PHYSICALDRIVE{diskNumber} holds the tool binary but reports no controller serial (a virtual " +
                    "disk, a cheap flash controller, or a USB bridge that hides it).", null);
            return (disk.Serial, diskNumber, "", disk.Medium);
        }
    }

    private static Dictionary<int, (string Serial, string? Medium)> ReadDiskSerials(JsonElement root)
    {
        var map = new Dictionary<int, (string, string?)>();
        if (!TryGetArray(root, "Disks", out var disks))
            return map;
        foreach (var d in disks.EnumerateArray())
        {
            if (d.ValueKind != JsonValueKind.Object ||
                !d.TryGetProperty("Index", out var idx) || !idx.TryGetInt32(out var index))
                continue;
            if (d.TryGetProperty("SerialNumber", out var s) && s.ValueKind == JsonValueKind.String)
            {
                var v = s.GetString()?.Trim();
                if (!string.IsNullOrWhiteSpace(v))
                    map[index] = (v!, DescribeDisk(d));
            }
        }
        return map;
    }

    /// <summary>"SanDisk Cruzer Blade USB Device, 61.5 GB, USB" from the same row the serial came from —
    /// descriptive only, for the vendor's eyeball check on a licence request. Never load-bearing.</summary>
    private static string? DescribeDisk(JsonElement disk)
    {
        var model = disk.TryGetProperty("Model", out var m) && m.ValueKind == JsonValueKind.String
            ? m.GetString()?.Trim() : null;
        var bus = disk.TryGetProperty("InterfaceType", out var i) && i.ValueKind == JsonValueKind.String
            ? i.GetString()?.Trim() : null;
        // Win32_DiskDrive.Size is a uint64 that ConvertTo-Json may render as a number or as a string.
        long size = disk.TryGetProperty("Size", out var sz)
            ? sz.ValueKind switch
            {
                JsonValueKind.Number when sz.TryGetInt64(out var n) => n,
                JsonValueKind.String when long.TryParse(sz.GetString(), out var n) => n,
                _ => 0,
            }
            : 0;
        if (model is null && size == 0)
            return null;
        return $"{model ?? "unnamed device"}, {ForenSight.Modules.Common.HardwareText.DescribeCapacity(size)}" +
               (bus is null ? "" : $", {bus}");
    }

    private static int FindToolDiskNumber(JsonElement root, string? volumeGuidPath, string? driveRoot)
    {
        if (!TryGetArray(root, "Partitions", out var partitions))
            return -1;
        foreach (var p in partitions.EnumerateArray())
        {
            if (p.ValueKind != JsonValueKind.Object ||
                !p.TryGetProperty("DiskNumber", out var dn) || !dn.TryGetInt32(out var diskNumber))
                continue;
            if (MatchesAccessPath(p, volumeGuidPath) || MatchesDriveLetter(p, driveRoot))
                return diskNumber;
        }
        return -1;
    }

    private static bool MatchesAccessPath(JsonElement partition, string? volumeGuidPath)
    {
        if (volumeGuidPath is null || !partition.TryGetProperty("AccessPaths", out var paths) ||
            paths.ValueKind != JsonValueKind.Array)
            return false;
        foreach (var ap in paths.EnumerateArray())
            if (ap.ValueKind == JsonValueKind.String &&
                string.Equals(ap.GetString()?.TrimEnd('\\'), volumeGuidPath.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    /// <summary>MSFT_Partition.DriveLetter is a char16, and ConvertTo-Json renders a char as its NUMERIC
    /// code point on Windows PowerShell 5.1 but as a string elsewhere — accept both, or this fallback
    /// silently never matches.</summary>
    private static bool MatchesDriveLetter(JsonElement partition, string? driveRoot)
    {
        if (driveRoot is null || !partition.TryGetProperty("DriveLetter", out var dl))
            return false;
        var letter = dl.ValueKind switch
        {
            JsonValueKind.String => dl.GetString() is { Length: 1 } s ? s[0] : '\0',
            JsonValueKind.Number when dl.TryGetInt32(out var code) && code is > 0 and < 0x110000 => (char)code,
            _ => '\0',
        };
        return letter != '\0' && char.ToUpperInvariant(letter) == char.ToUpperInvariant(driveRoot[0]);
    }

    private static bool TryGetArray(JsonElement root, string name, out JsonElement array)
    {
        array = default;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty(name, out var el))
            return false;
        array = el;
        return el.ValueKind == JsonValueKind.Array;
    }
}
