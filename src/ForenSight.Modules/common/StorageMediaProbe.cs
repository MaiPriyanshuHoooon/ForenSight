using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using ForenSight.Core;
using Microsoft.Win32.SafeHandles;

namespace ForenSight.Modules.Common;

/// <summary>
/// Is the disk behind the scan target a spinning HDD? Feeds <see cref="ScanRunner"/>'s parallel-module
/// cap (<see cref="RotationalMediaProbe"/>): overlapping modules on an HDD turns sequential reads into
/// seeks. Read-only, offline, runtime-OS-gated; a failure throws and ScanRunner records it as "undetectable".
///   Linux:   /proc/self/mountinfo → /sys/dev/block/MAJ:MIN (partition → parent disk) → queue/rotational.
///   Windows: IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS on \\.\C: → IOCTL_STORAGE_QUERY_PROPERTY
///            (StorageDeviceSeekPenaltyProperty) on \\.\PhysicalDriveN. Handles opened with no read access.
///   macOS:   stat -f %Sd → diskutil info -plist → SolidState (argument arrays, footprint-logged).
/// </summary>
public static partial class StorageMediaProbe
{
    // Exceptions are turned into "undetectable" by ScanRunner.ResolveParallelCapAsync, the one catch site.
    public static async Task<(bool? Rotational, string Detail)> ProbeAsync(
        string target, FootprintLog footprint, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsLinux())
            return ProbeLinux(Path.GetFullPath(target));
        if (OperatingSystem.IsWindows())
            return ProbeWindows(Path.GetFullPath(target));
        if (OperatingSystem.IsMacOS())
            return await ProbeMacAsync(Path.GetFullPath(target), footprint, cancellationToken);
        return (null, "no media-type probe exists for this operating system");
    }

    // ---- Linux ----------------------------------------------------------------------------------

    private static (bool?, string) ProbeLinux(string target)
    {
        // Longest mount point containing the target wins; on stacked mounts the LAST (visible) one wins.
        string? majMin = null, source = null, mountPoint = null;
        foreach (var line in File.ReadLines("/proc/self/mountinfo"))
        {
            var sep = line.IndexOf(" - ", StringComparison.Ordinal);
            if (sep < 0)
                continue;
            var left = line[..sep].Split(' ');
            var right = line[(sep + 3)..].Split(' ');
            if (left.Length < 5 || right.Length < 2)
                continue;
            var mp = UnescapeMountinfo(left[4]);
            if (!IsUnderMount(target, mp) || (mountPoint is not null && mp.Length < mountPoint.Length))
                continue;
            (mountPoint, majMin, source) = (mp, left[2], right[1]);
        }
        if (majMin is null)
            return (null, $"no mount in /proc/self/mountinfo contains '{target}'");

        var candidates = new List<string> { $"/sys/dev/block/{majMin}" };
        if (source!.StartsWith("/dev/", StringComparison.Ordinal))
            candidates.Add($"/sys/class/block/{Path.GetFileName(source)}");
        foreach (var candidate in candidates)
        {
            if (!Directory.Exists(candidate))
                continue;
            var dir = Directory.ResolveLinkTarget(candidate, returnFinalTarget: true)?.FullName ?? candidate;
            if (File.Exists(Path.Combine(dir, "partition")))
                dir = Path.GetDirectoryName(dir)!;
            var flag = Path.Combine(dir, "queue", "rotational");
            if (!File.Exists(flag))
                continue;
            var value = File.ReadAllText(flag).Trim();
            var disk = Path.GetFileName(dir);
            if (value == "1")
                return (true, $"/sys/block/{disk}/queue/rotational = 1 for '{mountPoint}' ({source})");
            if (value == "0")
                return (false, $"/sys/block/{disk}/queue/rotational = 0 for '{mountPoint}' ({source})");
        }
        return (null, $"no queue/rotational flag for '{mountPoint}' ({source}, device {majMin})");
    }

    // mountinfo escapes space, tab, newline and backslash as \ooo octal.
    private static string UnescapeMountinfo(string s) =>
        Regex.Replace(s, @"\\([0-7]{3})", m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString());

    private static bool IsUnderMount(string path, string mountPoint) =>
        mountPoint == "/" || path == mountPoint || path.StartsWith(mountPoint + "/", StringComparison.Ordinal);

    // ---- Windows --------------------------------------------------------------------------------

    private const uint IoctlVolumeGetVolumeDiskExtents = 0x00560000;
    private const uint IoctlStorageQueryProperty = 0x002D1400;
    private const int StorageDeviceSeekPenaltyProperty = 7;

    private static (bool?, string) ProbeWindows(string target)
    {
        var root = Path.GetPathRoot(target);
        if (root is not { Length: >= 2 } || root[1] != ':')
            return (null, $"'{target}' is not on a drive-letter volume");
        var volume = $@"\\.\{root[..2]}";

        var disks = new SortedSet<uint>();
        using (var handle = OpenNoAccess(volume))
        {
            if (handle.IsInvalid)
                return (null, $"could not open {volume} (Win32 error {Marshal.GetLastPInvokeError()})");
            var extents = new byte[8 + 24 * 32];
            if (!DeviceIoControl(handle, IoctlVolumeGetVolumeDiskExtents, null, 0, extents, extents.Length, out _, IntPtr.Zero))
                return (null, $"volume disk extents of {volume} unavailable (Win32 error {Marshal.GetLastPInvokeError()})");
            var count = Math.Min(BitConverter.ToUInt32(extents, 0), 32u);
            for (var i = 0; i < count; i++)
                disks.Add(BitConverter.ToUInt32(extents, 8 + 24 * i));
        }

        var answers = new List<string>();
        bool? rotational = null;
        foreach (var disk in disks)
        {
            using var handle = OpenNoAccess($@"\\.\PhysicalDrive{disk}");
            var query = new byte[12];
            BitConverter.TryWriteBytes(query.AsSpan(0, 4), StorageDeviceSeekPenaltyProperty);
            var result = new byte[12];
            if (handle.IsInvalid || !DeviceIoControl(handle, IoctlStorageQueryProperty, query, query.Length, result, result.Length, out var got, IntPtr.Zero) || got < 9)
            {
                answers.Add($"PhysicalDrive{disk}: seek-penalty property unavailable");
                continue;
            }
            var seekPenalty = result[8] != 0;
            answers.Add($"PhysicalDrive{disk}: IncursSeekPenalty = {seekPenalty}");
            rotational = rotational == true || seekPenalty;
        }
        return (rotational, $"{volume} → {string.Join("; ", answers)}");
    }

    /// <summary>Physical disk numbers backing a volume device path (<c>\\.\C:</c> or a <c>\\?\Volume{guid}</c>, no
    /// trailing separator); null when unreadable or off Windows. The carve self-output guard fails closed on null.</summary>
    internal static int[]? DiskNumbersOf(string volumePath)
    {
        if (!OperatingSystem.IsWindows()) return null;
        using var handle = OpenNoAccess(volumePath.TrimEnd('\\'));
        if (handle.IsInvalid) return null;
        var extents = new byte[8 + 24 * 32];
        if (!DeviceIoControl(handle, IoctlVolumeGetVolumeDiskExtents, null, 0, extents, extents.Length, out _, IntPtr.Zero)) return null;
        var count = (int)Math.Min(BitConverter.ToUInt32(extents, 0), 32u);
        return Enumerable.Range(0, count).Select(i => (int)BitConverter.ToUInt32(extents, 8 + 24 * i)).Distinct().ToArray();
    }

    /// <summary>STORAGE_BUS_TYPE of a physical disk (14 = virtual, 15 = file-backed virtual: a VHD/VHDX mounted from a file that may sit on the carve surface);
    /// null when it cannot be read or off Windows.</summary>
    internal static int? BusTypeOf(int diskNumber)
    {
        if (!OperatingSystem.IsWindows()) return null;
        using var handle = OpenNoAccess($@"\\.\PhysicalDrive{diskNumber}");
        if (handle.IsInvalid) return null;
        var query = new byte[12];   // STORAGE_PROPERTY_QUERY: PropertyId 0 (StorageDeviceProperty), QueryType 0 (standard)
        var result = new byte[1024];
        if (!DeviceIoControl(handle, IoctlStorageQueryProperty, query, query.Length, result, result.Length, out var got, IntPtr.Zero) || got < 32) return null;
        return (int)BitConverter.ToUInt32(result, 28);   // STORAGE_DEVICE_DESCRIPTOR.BusType
    }

    // Access 0 = query only: the device is never opened for reading, so nothing on it is touched.
    private static SafeFileHandle OpenNoAccess(string path) =>
        CreateFileW(path, 0, 0x1 | 0x2, IntPtr.Zero, 3, 0, IntPtr.Zero);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle hDevice, uint dwIoControlCode, byte[]? lpInBuffer, int nInBufferSize,
        byte[] lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);

    // ---- macOS ----------------------------------------------------------------------------------

    private static async Task<(bool?, string)> ProbeMacAsync(string target, FootprintLog footprint, CancellationToken ct)
    {
        const string Sub = "Parallel-Module Media Probe";
        var timeout = TimeSpan.FromSeconds(10);
        var (sexit, sout, _) = await ProcessRunner.RunAsync("/usr/bin/stat", new[] { "-f", "%Sd", target }, "scan", Sub, footprint, ct, timeout);
        var dev = sexit == 0 ? sout.Trim() : "";
        if (!dev.StartsWith("disk", StringComparison.Ordinal) || !dev.All(char.IsAsciiLetterOrDigit))
            return (null, $"stat could not name the device holding '{target}'");
        var (dexit, dout, _) = await ProcessRunner.RunAsync("/usr/sbin/diskutil", new[] { "info", "-plist", "/dev/" + dev }, "scan", Sub, footprint, ct, timeout);
        var match = SolidStateKey().Match(dexit == 0 ? dout : "");
        if (!match.Success)
            return (null, $"diskutil reports no SolidState key for /dev/{dev}");
        var solid = match.Groups[1].Value == "true";
        return (!solid, $"diskutil info /dev/{dev}: SolidState = {solid}");
    }

    [GeneratedRegex(@"<key>SolidState</key>\s*<(true|false)/>")]
    private static partial Regex SolidStateKey();
}
