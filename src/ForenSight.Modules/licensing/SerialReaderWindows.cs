using System.Runtime.Versioning;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// Windows controller-serial reader (docs/decisions/licensing.md §7 Q1). RUNTIME-OS-GATED: on any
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
    public static async Task<SerialReadResult> ReadAsync(string toolDir, FootprintLog footprint, CancellationToken ct)
    {
        if (!OperatingSystem.IsWindows())
            return SerialReadResult.Unreadable("windows reader",
                $"Windows serial reader invoked on {HostOsDetector.Current} — runtime-gated to no-op.");
        return await ReadOnWindowsAsync(toolDir, footprint, ct);
    }

    // Truly async: this used to block synchronously on ProcessRunner (sync-over-async), which deadlocked the
    // GUI for good when the Licensing tab re-read the serial on the UI thread (Import licence freeze).
    [SupportedOSPlatform("windows")]
    private static async Task<SerialReadResult> ReadOnWindowsAsync(string toolDir, FootprintLog footprint, CancellationToken ct)
    {
        // The volume GUID path, not the drive letter: a tool folder can sit on a volume mounted as a
        // DIRECTORY, and a letter comparison would silently answer about the wrong disk (the Gate-2
        // lesson in WindowsVolumeIdentity, same root cause as lic-2).
        var volumeGuidPath = WindowsVolumeIdentity.TryGetVolumeGuidPath(toolDir);
        var driveRoot = TryGetDriveRoot(toolDir);
        if (volumeGuidPath is null && driveRoot is null)
            return SerialReadResult.Unreadable("windows volume resolution",
                $"the volume holding the tool binary ('{toolDir}') could not be resolved (a network share or a " +
                "removed device?) — the license binds to the tool's own media, so this is a hard fail.");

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
                // Each disk carries its PnP ancestry (instance ID + capabilities), walked via
                // DEVPKEY_Device_Parent up to the first USB device or PCI/ACPI/ROOT node — data only; which
                // ancestor binds is decided in C#. Depth 6: root > Disks > disk > Ancestors > entry.
                "ConvertTo-Json -Compress -Depth 6 @{ " +
                "Disks = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { " +
                "$a = @(); $id = $_.PNPDeviceID; " +
                "for ($i = 0; $i -lt 8 -and $id; $i++) { " +
                "$p = @(Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_Parent,DEVPKEY_Device_Capabilities -ErrorAction SilentlyContinue); " +
                "$a += @{ Id = $id; Caps = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_Capabilities').Data }; " +
                "if ($id -match '^(USB\\\\VID_|PCI\\\\|ACPI\\\\|ROOT\\\\)' -and $id -notmatch '&MI_') { break }; " +
                "$id = ($p | Where-Object KeyName -eq 'DEVPKEY_Device_Parent').Data }; " +
                "[pscustomobject]@{ Index = $_.Index; DeviceID = $_.DeviceID; SerialNumber = $_.SerialNumber; Model = $_.Model; " +
                "Size = $_.Size; InterfaceType = $_.InterfaceType; Ancestors = $a } }); " +
                "Partitions = @(Get-Partition -ErrorAction SilentlyContinue | Select-Object DiskNumber,DriveLetter,AccessPaths) }",
            };
            // §4 honest disclosure: ProcessRunner records the SPAWN, but a PowerShell child also
            // LITTERS the target, and that residue was invisible in the report until the 16 Aug
            // change-journal census found it. Recorded before the spawn so it is disclosed even if
            // the child then fails or times out — the files are written either way.
            footprint.Record(FootprintKind.Other, "licensing",
                "Reading the device serial starts PowerShell, which writes to the target, over and above the " +
                "spawn recorded separately below. Verified by NTFS change-journal census on Windows 11 " +
                "(2026-08-16), per run: AMSI script-policy check files '%LOCALAPPDATA%\\Temp\\" +
                "__PSScriptPolicyTest_<random>.ps1/.psm1' are created and then deleted (deletion leaves " +
                "a record in '$Extend\\$Deleted' and in the change journal — deleted is not erased), and " +
                "'%LOCALAPPDATA%\\Microsoft\\Windows\\PowerShell\\StartupProfileData-NonInteractive' is " +
                "rewritten. A PowerShell Operational event-log write " +
                "('Microsoft-Windows-PowerShell%4Operational.evtx') was observed on one of three census " +
                "runs — event-log flushing is periodic, so treat it as expected on any given run rather " +
                "than absent. The same child also walks each disk's PnP parent chain with " +
                "Get-PnpDeviceProperty (to read a USB medium's own USB serial); that auto-loads the PnpDevice " +
                "module, and if PowerShell's module-analysis cache ('%LOCALAPPDATA%\\Microsoft\\Windows\\" +
                "PowerShell\\ModuleAnalysisCache') is stale it may be rewritten too — not yet covered by a " +
                "change-journal census. This is the license gate reading the controller serial, so it happens on " +
                "EVERY run, before any module is selected, and it cannot be switched off without " +
                "disabling license enforcement.");

            var (exit, stdout, _) = await ProcessRunner.RunAsync(
                powershell, args, "licensing", "Device Serial", footprint, ct, TimeSpan.FromSeconds(30));
            if (exit != 0 || string.IsNullOrWhiteSpace(stdout))
                return SerialReadResult.Unreadable("windows powershell",
                    "Win32_DiskDrive query returned no data — controller serial unreadable (hard fail).");

            var (serial, diskNumber, failure, medium, usbDevice) = SelectSerialForToolVolume(stdout, volumeGuidPath, driveRoot);
            return serial is null
                ? SerialReadResult.Unreadable("windows Win32_DiskDrive",
                    $"{failure} The license binds to the medium the tool runs from, so no other disk's serial is " +
                    "substituted — this is a hard fail, never a silent degrade to a weaker anchor.")
                : new SerialReadResult(serial, usbDevice is null
                        ? $"windows Win32_DiskDrive.SerialNumber (PHYSICALDRIVE{diskNumber})"
                        : $"windows USB device instance ID serial ({usbDevice}, PHYSICALDRIVE{diskNumber})",
                    $"bound to the physical disk holding the tool binary ('{toolDir}' → " +
                    $"{volumeGuidPath ?? driveRoot} → PHYSICALDRIVE{diskNumber}), not merely the first disk the OS " +
                    "happened to list. One license = one medium: a USB stick, an external SSD or an internal disk " +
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
    /// Join the two CIM result sets and return the anchor of the disk that actually holds the tool.
    /// Pure — fixture-tested without a Windows host. A disk whose PnP ancestry reaches a USB device binds
    /// to that device's iSerialNumber (the instance-ID tail), canonicalised — the anchor macOS and Linux
    /// read for the same stick; Win32_DiskDrive.SerialNumber is the bridge's/inner drive's SCSI serial
    /// there and differs per OS. Any other disk keeps Win32_DiskDrive.SerialNumber byte-for-byte. Returns
    /// a null serial plus the reason on every unresolvable case: all hard fails, never fall-throughs.
    /// </summary>
    internal static (string? Serial, int DiskNumber, string Failure, string? Medium, string? UsbDevice) SelectSerialForToolVolume(
        string json, string? volumeGuidPath, string? driveRoot)
    {
        JsonElement root;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json); root = doc.RootElement; }
        catch (JsonException) { return (null, -1, "the disk/partition query returned unparseable JSON.", null, null); }

        using (doc)
        {
            var diskNumber = FindToolDiskNumber(root, volumeGuidPath, driveRoot);
            if (diskNumber < 0)
                return (null, -1,
                    $"no partition reported the volume holding the tool binary ({volumeGuidPath ?? driveRoot}), so the " +
                    "physical disk it ships on could not be identified.", null, null);
            if (FindDisk(root, diskNumber) is not { } disk)
                return (null, diskNumber, $"PHYSICALDRIVE{diskNumber} holds the tool binary but Win32_DiskDrive does not list it.", null, null);

            // Every real disk has a PnP parent; without one we cannot tell a USB medium from an internal one.
            var ancestors = ReadAncestors(disk);
            if (ancestors.Count < 2)
                return (null, diskNumber,
                    $"the device ancestry of PHYSICALDRIVE{diskNumber} could not be read, so whether it is a USB medium " +
                    "(bound by its USB serial) or an internal one cannot be decided.", null, null);

            var usb = ancestors.FirstOrDefault(a => IsUsbDeviceId(a.Id));
            if (usb.Id is not null)
            {
                var serial = UsbSerialFromInstanceId(usb.Id, usb.Caps);
                var usbDevice = usb.Id[..usb.Id.LastIndexOf('\\')]; // "USB\VID_04E8&PID_4001" — never the serial
                return serial is null
                    ? (null, diskNumber,
                        $"PHYSICALDRIVE{diskNumber} holds the tool binary on USB device {usbDevice}, which reports no USB " +
                        "serial number (Windows generated its instance ID). A USB medium binds only to its USB serial.",
                        null, usbDevice)
                    : (serial, diskNumber, "", DescribeDisk(disk, busOverride: "USB"), usbDevice);
            }

            // No USB ancestor counts only if the walk reached the bus root; a truncated walk may have stopped below a USB device.
            if (!IsBusRoot(ancestors[^1].Id))
                return (null, diskNumber,
                    $"the device ancestry of PHYSICALDRIVE{diskNumber} was cut short before the bus root, so whether it is a " +
                    "USB medium (bound by its USB serial) or an internal one cannot be decided.", null, null);

            var driveSerial = disk.TryGetProperty("SerialNumber", out var s) && s.ValueKind == JsonValueKind.String
                ? s.GetString()?.Trim() : null;
            return string.IsNullOrWhiteSpace(driveSerial)
                ? (null, diskNumber,
                    $"PHYSICALDRIVE{diskNumber} holds the tool binary but reports no controller serial (a virtual " +
                    "disk, a cheap flash controller, or a USB bridge that hides it).", null, null)
                : (driveSerial, diskNumber, "", DescribeDisk(disk), null);
        }
    }

    // CM_DEVCAP_UNIQUEID: set by the USB hub driver only when the device reported a valid iSerialNumber.
    private const uint CmDevcapUniqueId = 0x10;

    private const string UsbHub3SerialPrefix = "MSFT30";

    // The top of a completed PnP walk: the PowerShell loop stops at PCI/ACPI/ROOT, and HTREE\ROOT\0 has no parent.
    internal static bool IsBusRoot(string? id) =>
        id is not null && (id.StartsWith("PCI\\", StringComparison.OrdinalIgnoreCase) || id.StartsWith("ACPI\\", StringComparison.OrdinalIgnoreCase) ||
                           id.StartsWith("ROOT\\", StringComparison.OrdinalIgnoreCase) || id.StartsWith("HTREE\\ROOT", StringComparison.OrdinalIgnoreCase));

    /// <summary>"USB\VID_xxxx&amp;PID_xxxx\&lt;tail&gt;" — a USB DEVICE, not a composite interface (&amp;MI_).</summary>
    internal static bool IsUsbDeviceId(string? id) =>
        id is not null && id.StartsWith("USB\\VID_", StringComparison.OrdinalIgnoreCase) &&
        !id.Contains("&MI_", StringComparison.OrdinalIgnoreCase) && id.Count(c => c == '\\') == 2;

    /// <summary>The iSerial carried as a USB device instance-ID tail, canonicalised — or null when Windows
    /// generated the tail because the device has no usable serial ("5&amp;2b1c3d4e&amp;0&amp;2"): the
    /// UniqueID capability is then clear, and a generated tail always contains '&amp;'. Either test alone
    /// rejects it; both are required so a missing capability read can never pass a generated ID.</summary>
    internal static string? UsbSerialFromInstanceId(string instanceId, uint? capabilities)
    {
        if (capabilities is not { } caps || (caps & CmDevcapUniqueId) == 0)
            return null;
        var tail = instanceId[(instanceId.LastIndexOf('\\') + 1)..];
        // usbhub3 prefixes a SuperSpeed device's iSerial with "MSFT30" (seen on a real T7: MSFT30S6XPNS0T722830R).
        if (tail.StartsWith(UsbHub3SerialPrefix, StringComparison.OrdinalIgnoreCase))
            tail = tail[UsbHub3SerialPrefix.Length..]; // a bare "MSFT30" leaves "" and is refused below
        return tail.Contains('&') ? null : DeviceFingerprint.CanonicalUsbSerial(tail);
    }

    private static JsonElement? FindDisk(JsonElement root, int diskNumber)
    {
        if (!TryGetArray(root, "Disks", out var disks))
            return null;
        foreach (var d in disks.EnumerateArray())
            if (d.ValueKind == JsonValueKind.Object && d.TryGetProperty("Index", out var idx) &&
                idx.TryGetInt32(out var index) && index == diskNumber)
                return d;
        return null;
    }

    private static List<(string? Id, uint? Caps)> ReadAncestors(JsonElement disk)
    {
        var list = new List<(string?, uint?)>();
        if (!disk.TryGetProperty("Ancestors", out var arr) || arr.ValueKind != JsonValueKind.Array)
            return list;
        foreach (var a in arr.EnumerateArray())
        {
            if (a.ValueKind != JsonValueKind.Object || !a.TryGetProperty("Id", out var id) || id.ValueKind != JsonValueKind.String)
                continue;
            uint? caps = a.TryGetProperty("Caps", out var c) && c.ValueKind == JsonValueKind.Number && c.TryGetUInt32(out var v) ? v : null;
            list.Add((id.GetString(), caps));
        }
        return list;
    }

    /// <summary>"SanDisk Cruzer Blade USB Device, 61.5 GB, USB" from the same row the serial came from —
    /// descriptive only, for the vendor's eyeball check on a licence request. Never load-bearing.</summary>
    private static string? DescribeDisk(JsonElement disk, string? busOverride = null)
    {
        var model = disk.TryGetProperty("Model", out var m) && m.ValueKind == JsonValueKind.String
            ? m.GetString()?.Trim() : null;
        var bus = busOverride ?? (disk.TryGetProperty("InterfaceType", out var i) && i.ValueKind == JsonValueKind.String
            ? i.GetString()?.Trim() : null);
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
