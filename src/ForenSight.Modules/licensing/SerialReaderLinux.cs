using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// Linux controller-serial reader (docs/decisions/licensing.md §7 Q1). RUNTIME-OS-GATED: off-Linux it
/// returns <see cref="SerialReadResult.Unreadable"/> without touching sysfs (§4). On Linux it resolves
/// the block device backing the tool volume from <c>/proc/mounts</c> (longest-prefix mount), reduces it
/// to the whole disk, and reads the udev-exposed serial from <c>/sys/block/&lt;disk&gt;/device/serial</c>
/// — a read-only sysfs read, no spawn needed. A disk under a USB device instead binds to that usb_device's
/// own <c>serial</c> (its iSerialNumber, canonicalised) — the anchor macOS and Windows read for the same stick.
///
/// UNVERIFIED CEILING [§17]: not hardware-verified on this macOS dev host — only the /proc/mounts +
/// device-name parsers are fixture-tested. Some controllers expose the serial only via
/// <c>ID_SERIAL_SHORT</c> from <c>udevadm</c>/<c>/dev/disk/by-id</c>; the §17 provisioning gate pins the
/// exact stick. Disclosed, never silently trusted.
/// </summary>
internal static class SerialReaderLinux
{
    public static SerialReadResult Read(string toolDir, FootprintLog footprint)
    {
        if (!OperatingSystem.IsLinux())
            return SerialReadResult.Unreadable("linux reader",
                $"Linux serial reader invoked on {HostOsDetector.Current} — runtime-gated to no-op.");

        string mounts;
        try
        {
            mounts = File.ReadAllText("/proc/mounts");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return SerialReadResult.Unreadable("linux /proc/mounts",
                $"/proc/mounts unreadable ({ex.GetType().Name}) — controller serial unreadable (hard fail).");
        }

        var device = ResolveMountDevice(mounts, toolDir);
        if (device is null)
            return SerialReadResult.Unreadable("linux /proc/mounts",
                "no block device backs the tool path in /proc/mounts (overlay/tmpfs?) — hard fail.");

        var disk = WholeDiskName(device);
        if (disk is null)
            return SerialReadResult.Unreadable("linux block device",
                $"could not reduce '{device}' to a whole disk — hard fail.");

        // USB-attached medium: bind to the USB device's own iSerial (canonicalised), exactly what macOS
        // and Windows read for the same stick — never the SCSI/NVMe inner serial, never a hub's serial.
        var blockDir = ResolveBlockDir(disk);
        if (blockDir is null)
            return SerialReadResult.Unreadable("linux sysfs",
                $"/sys/block/{disk} could not be resolved, so whether '{disk}' is a USB medium cannot be decided — hard fail.");
        var usbDevice = NearestUsbDevice(blockDir);
        if (usbDevice is not null)
        {
            var usbSerial = ReadUsbSerial(usbDevice);
            return usbSerial is null
                ? SerialReadResult.Unreadable("linux sysfs usb_device",
                    $"'{disk}' sits on a USB device ({usbDevice}) that reports no USB serial number (iSerialNumber). A " +
                    "USB medium binds only to its USB serial, the one identifier every OS reads alike, so no inner " +
                    "SCSI/NVMe or other device's serial is substituted (hard fail).")
                : new SerialReadResult(usbSerial, $"linux sysfs usb_device serial ({usbDevice})",
                    $"bound to the USB serial number of the medium holding the tool binary ('{toolDir}' → {disk}), the " +
                    "same anchor the macOS and Windows readers take for this stick. One licence = one medium.",
                    DescribeDisk(disk));
        }

        foreach (var candidate in SerialPathCandidates(disk))
        {
            try
            {
                if (!File.Exists(candidate))
                    continue;
                var serial = File.ReadAllText(candidate).Trim();
                if (!string.IsNullOrWhiteSpace(serial))
                    return new SerialReadResult(serial, $"linux {candidate}",
                        $"bound to the physical medium holding the tool binary ('{toolDir}' → {disk}), never to " +
                        "another disk. One licence = one medium: a USB stick, an external SSD or an internal disk " +
                        "all bind the same way.",
                        DescribeDisk(disk));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // try the next candidate; an unreadable node is not an answer about another disk
            }
        }
        return SerialReadResult.Unreadable("linux sysfs",
            $"'{disk}' holds the tool binary but publishes no serial under /sys (controller may expose it only via " +
            "ID_SERIAL_SHORT/udevadm) — hard fail. No other disk's serial is substituted.");
    }

    /// <summary>"SanDisk Cruzer Blade, 61.5 GB, removable" from sysfs beside the serial we just read —
    /// descriptive only, for the vendor's eyeball check on a licence request. Never load-bearing: every
    /// read here is best-effort and a miss yields a null medium line, never a failed serial read.</summary>
    private static string? DescribeDisk(string disk)
    {
        var vendor = ReadSysfs($"/sys/block/{disk}/device/vendor");
        var model = ReadSysfs($"/sys/block/{disk}/device/model");
        // /sys/block/<disk>/size is in 512-byte sectors regardless of the device's own logical block size.
        var sectors = long.TryParse(ReadSysfs($"/sys/block/{disk}/size"), out var s) ? s : 0;
        var removable = ReadSysfs($"/sys/block/{disk}/removable") == "1" ? "removable" : "fixed";
        var name = string.Join(' ', new[] { vendor, model }.Where(x => x is not null));
        if (name.Length == 0 && sectors == 0)
            return null;
        return $"{(name.Length == 0 ? "unnamed device" : name)}, " +
               $"{ForenSight.Modules.Common.HardwareText.DescribeCapacity(sectors * 512L)}, {removable}";
    }

    private static string? ReadSysfs(string path)
    {
        try
        {
            if (!File.Exists(path))
                return null;
            var v = File.ReadAllText(path).Trim();
            return v.Length == 0 ? null : v;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Longest-prefix mount match over /proc/mounts → the device backing <paramref name="path"/>.
    /// Pure — fixture-tested without a Linux host.</summary>
    internal static string? ResolveMountDevice(string procMounts, string path)
    {
        string? bestDevice = null;
        var bestLen = -1;
        foreach (var line in procMounts.Split('\n'))
        {
            var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (cols.Length < 2)
                continue;
            var dev = cols[0];
            var mountPoint = cols[1];
            if (!dev.StartsWith("/dev/", StringComparison.Ordinal))
                continue;
            if ((path == mountPoint || path.StartsWith(mountPoint.TrimEnd('/') + "/", StringComparison.Ordinal) || mountPoint == "/")
                && mountPoint.Length > bestLen)
            {
                bestLen = mountPoint.Length;
                bestDevice = dev;
            }
        }
        return bestDevice;
    }

    /// <summary>
    /// Sysfs paths that may carry the disk's hardware serial, most specific first. The device node
    /// itself covers NVMe and SCSI; a USB stick or an external SSD behind a USB bridge does NOT publish
    /// <c>serial</c> at the SCSI layer — it lives on the usb_device several levels up
    /// (<c>/sys/devices/…/usb1/1-1/serial</c>), so the real path of <c>/sys/block/&lt;disk&gt;</c> is
    /// walked upwards for the first ancestor that has one. Same rule as the macOS ioreg walk: the
    /// medium the tool ships on, whatever its bus.
    ///
    /// UNVERIFIED [CLAUDE.md real-host gate]: there is no Linux VM in this project yet, so this
    /// candidate list has NEVER run against a real /sys. Only the pure path logic is fixture-tested.
    /// Treat Linux binding as unproven until it is run on real hardware with a real stick.
    /// </summary>
    internal static IEnumerable<string> SerialPathCandidates(string disk)
    {
        yield return $"/sys/block/{disk}/device/serial";

        var dir = ResolveBlockDir(disk);

        // Bounded walk: /sys/devices/... is at most a couple of dozen levels, and stopping at /sys keeps
        // this inside sysfs rather than wandering the filesystem.
        for (var i = 0; i < 24 && dir is not null && dir.StartsWith("/sys/", StringComparison.Ordinal); i++)
        {
            yield return Path.Combine(dir, "serial");
            dir = Path.GetDirectoryName(dir);
        }
    }

    /// <summary>/sys/block/&lt;disk&gt; resolved into /sys/devices/…, where the ancestor chain exists; null if absent.</summary>
    private static string? ResolveBlockDir(string disk)
    {
        try
        {
            var blockPath = $"/sys/block/{disk}";
            return new DirectoryInfo(blockPath).ResolveLinkTarget(returnFinalTarget: true)?.FullName
                   ?? (Directory.Exists(blockPath) ? blockPath : null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The nearest ancestor of a block device's sysfs dir that is a usb_device (it has an
    /// <c>idVendor</c> attribute; a USB interface dir has none), or null for a non-USB disk. Bounded and
    /// confined to <paramref name="sysRoot"/>. Pure over the filesystem — fixture-tested with a fake tree.</summary>
    internal static string? NearestUsbDevice(string? dir, string sysRoot = "/sys")
    {
        for (var i = 0; i < 24 && dir is not null && dir.StartsWith(sysRoot + "/", StringComparison.Ordinal); i++)
        {
            if (File.Exists(Path.Combine(dir, "idVendor")))
                return dir;
            dir = Path.GetDirectoryName(dir);
        }
        return null;
    }

    /// <summary>The usb_device's own <c>serial</c> attribute (its iSerialNumber), canonicalised; null when
    /// the device has none. Never walks further up: a hub's or root hub's serial is not this medium's.</summary>
    internal static string? ReadUsbSerial(string usbDeviceDir)
    {
        try
        {
            var path = Path.Combine(usbDeviceDir, "serial");
            return File.Exists(path) ? DeviceFingerprint.CanonicalUsbSerial(File.ReadAllText(path)) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>Reduce a partition device node to its whole-disk sysfs name:
    /// "/dev/sda3"→"sda", "/dev/nvme0n1p2"→"nvme0n1", "/dev/mmcblk0p1"→"mmcblk0". Pure/fixture-tested.</summary>
    internal static string? WholeDiskName(string device)
    {
        if (!device.StartsWith("/dev/", StringComparison.Ordinal))
            return null;
        var name = device["/dev/".Length..];
        if (name.Length == 0)
            return null;

        // nvme/mmcblk/loop use a 'p<partnum>' partition suffix; sd/hd/vd use a bare trailing number.
        if (name.Contains("nvme", StringComparison.Ordinal) ||
            name.StartsWith("mmcblk", StringComparison.Ordinal) ||
            name.StartsWith("loop", StringComparison.Ordinal))
        {
            var pIdx = name.LastIndexOf('p');
            if (pIdx > 0 && pIdx < name.Length - 1 && name[(pIdx + 1)..].All(char.IsDigit))
                return name[..pIdx];
            return name;
        }
        return name.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9');
    }
}
