using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// Linux controller-serial reader (docs/gateways/licensing.md §7 Q1). RUNTIME-OS-GATED: off-Linux it
/// returns <see cref="SerialReadResult.Unreadable"/> without touching sysfs (§4). On Linux it resolves
/// the block device backing the tool volume from <c>/proc/mounts</c> (longest-prefix mount), reduces it
/// to the whole disk, and reads the udev-exposed serial from <c>/sys/block/&lt;disk&gt;/device/serial</c>
/// — a read-only sysfs read, no spawn needed.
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
                $"Linux serial reader invoked on {HostOsDetector.Current} — runtime-gated to no-op (§4).");

        string mounts;
        try
        {
            mounts = File.ReadAllText("/proc/mounts");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return SerialReadResult.Unreadable("linux /proc/mounts",
                $"/proc/mounts unreadable ({ex.GetType().Name}) — controller serial unreadable (Q5 hard fail).");
        }

        var device = ResolveMountDevice(mounts, toolDir);
        if (device is null)
            return SerialReadResult.Unreadable("linux /proc/mounts",
                "no block device backs the tool path in /proc/mounts (overlay/tmpfs?) — Q5 hard fail.");

        var disk = WholeDiskName(device);
        if (disk is null)
            return SerialReadResult.Unreadable("linux block device",
                $"could not reduce '{device}' to a whole disk — Q5 hard fail.");

        var serialPath = $"/sys/block/{disk}/device/serial";
        try
        {
            if (File.Exists(serialPath))
            {
                var serial = File.ReadAllText(serialPath).Trim();
                if (!string.IsNullOrWhiteSpace(serial))
                    return new SerialReadResult(serial, $"linux {serialPath}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // fall through to the unreadable disclosure
        }
        return SerialReadResult.Unreadable("linux sysfs",
            $"no serial at /sys/block/{disk}/device/serial (controller may expose it only via ID_SERIAL_SHORT/" +
            "udevadm — §17 refinement) — Q5 hard fail.");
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
