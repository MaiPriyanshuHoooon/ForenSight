using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace ForenSight.Modules.Common;

/// <summary>The pre-flight capacity verdict (docs/gateways/ram-acquisition.md §6 Q5, LOCKED).</summary>
internal enum CapacityVerdict
{
    /// <summary>Free space ≥ required raw image size — proceed uncompressed (evidentiary default).</summary>
    OkUncompressed,

    /// <summary>Raw won't fit but a compressed image is estimated to — proceed WITH compression,
    /// disclosed. The hash covers the STORED (compressed) artifact (§6 Q5).</summary>
    OkCompressed,

    /// <summary>Even a compressed image is estimated not to fit — HARD REFUSE before any driver
    /// loads, with a clear message. Never start-and-fail.</summary>
    HardRefuse,
}

internal readonly record struct CapacityDecision(CapacityVerdict Verdict, long RequiredBytes, long FreeBytes, long CompressedEstimateBytes);

/// <summary>
/// Mandatory pre-flight free-space check on the operator's <c>--output</c>/external destination,
/// BEFORE any driver/module loads (docs/gateways/ram-acquisition.md §6 Q5, LOCKED). Dump size ≈
/// physical RAM size. Raw/uncompressed is the evidentiary default; if free space is short we
/// auto-enable compression (disclosed); if a compressed image still won't fit we hard-refuse rather
/// than start-and-fail. The decision math is pure and unit-checkable; the OS probes are isolated so
/// the same policy is testable without a real device or a real capture.
/// </summary>
internal static class RamCapacityCheck
{
    // A raw physical image is padded to ≈ RAM size plus a small margin for LiME/section headers and
    // memory-hole padding; +2% is generous for the metadata a raw/LiME image prepends per range.
    private const double RawOverhead = 1.02;

    // Conservative compression estimate: real RAM compresses well (lots of zero/low-entropy pages),
    // but an evidentiary pre-flight must not PROMISE more than it can deliver — assume only ~50%.
    // Under-promising here means we compress-and-fit rather than refusing a capture that would fit.
    private const double CompressedFraction = 0.5;

    /// <summary>Pure decision (docs/gateways/ram-acquisition.md §6 Q5). <paramref name="ramBytes"/>
    /// is the physical RAM size estimate, <paramref name="freeBytes"/> the destination free space,
    /// <paramref name="compressionAvailable"/> whether the acquirer/format can compress. No I/O.</summary>
    /// <param name="imageOverBytes">Extra bytes the on-disk image carries beyond <paramref name="ramBytes"/>.
    /// A raw image whose file offset IS the physical address is as large as the HIGHEST physical
    /// address, holes included — not as large as installed RAM. On a host whose RAM does not start at
    /// 0 that gap is enormous: the ARM64 test host has 4.29 GB of RAM but a 6.44 GB image, so
    /// budgeting ramBytes alone under-reserves by 47% and lets a capture start that cannot finish.</param>
    public static CapacityDecision Decide(long ramBytes, long freeBytes, bool compressionAvailable,
                                          long imageOverBytes = 0)
    {
        if (imageOverBytes < 0) imageOverBytes = 0;
        long required = (long)(ramBytes * RawOverhead) + imageOverBytes;
        long compressed = (long)(ramBytes * CompressedFraction * RawOverhead);

        if (freeBytes >= required)
            return new CapacityDecision(CapacityVerdict.OkUncompressed, required, freeBytes, compressed);
        if (compressionAvailable && freeBytes >= compressed)
            return new CapacityDecision(CapacityVerdict.OkCompressed, required, freeBytes, compressed);
        return new CapacityDecision(CapacityVerdict.HardRefuse, required, freeBytes, compressed);
    }

    private const long MinPlausibleRamBytes = 64L * 1024 * 1024;
    private const long MaxPlausibleRamBytes = 1L << 48;

    public static (long Bytes, string Source) ProbePhysicalRam() => MemoizedProbe.Value;

    private static readonly Lazy<(long Bytes, string Source)> MemoizedProbe =
        new(ProbePhysicalRamUncached, LazyThreadSafetyMode.ExecutionAndPublication);

    private static (long Bytes, string Source) ProbePhysicalRamUncached()
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                var probed = WindowsTotalPhys();
                if (IsPlausible(probed))
                    return (probed, "GlobalMemoryStatusEx.ullTotalPhys");
            }
            else if (OperatingSystem.IsMacOS())
            {
                var probed = MacTotalPhys();
                if (IsPlausible(probed))
                    return (probed, "sysctlbyname hw.memsize");
            }
            else if (OperatingSystem.IsLinux())
            {
                var probed = ParseMemTotalBytes(TryReadMeminfo("/proc/meminfo"));
                if (IsPlausible(probed))
                    return (probed, "/proc/meminfo MemTotal");
            }
        }
        catch
        {
        }

        return (GC.GetGCMemoryInfo().TotalAvailableMemoryBytes,
            "GC.TotalAvailableMemoryBytes FALLBACK — the authoritative OS RAM-size probe was unavailable or returned " +
            "an implausible value on this host; this value can UNDER-report physical RAM under a cgroup/container " +
            "memory limit, so treat it as a lower bound rather than a measured hardware capacity");
    }

    public static bool IsPlausible(long ramBytes) =>
        ramBytes >= MinPlausibleRamBytes && ramBytes <= MaxPlausibleRamBytes;

    public static long ParseMemTotalBytes(string? meminfo)
    {
        if (string.IsNullOrEmpty(meminfo))
            return 0;

        foreach (var line in meminfo.Split('\n'))
        {
            if (!line.StartsWith("MemTotal:", StringComparison.Ordinal))
                continue;
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2
                || !long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var kb)
                || kb <= 0
                || kb > long.MaxValue / 1024)
                return 0;
            if (parts.Length > 2 && !parts[2].Equals("kB", StringComparison.OrdinalIgnoreCase))
                return 0;
            return kb * 1024;
        }
        return 0;
    }

    private static string? TryReadMeminfo(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var buffer = new byte[MeminfoReadCap];
            var read = stream.ReadAtLeast(buffer, MeminfoReadCap, throwOnEndOfStream: false);
            return Encoding.UTF8.GetString(buffer, 0, read);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return null;
        }
    }

    private const int MeminfoReadCap = 64 * 1024;

    [SupportedOSPlatform("macos")]
    private static long MacTotalPhys()
    {
        long value = 0;
        nint size = sizeof(long);
        return sysctlbyname("hw.memsize", ref value, ref size, IntPtr.Zero, 0) == 0 && size == sizeof(long) && value > 0
            ? value
            : 0;
    }

    [DllImport("libc", CharSet = CharSet.Ansi)]
    private static extern int sysctlbyname(string name, ref long oldp, ref nint oldlenp, IntPtr newp, nint newlen);

    [SupportedOSPlatform("windows")]
    private static long WindowsTotalPhys()
    {
        var status = new MemoryStatusEx { dwLength = (uint)Marshal.SizeOf<MemoryStatusEx>() };
        return GlobalMemoryStatusEx(ref status) && status.ullTotalPhys <= long.MaxValue
            ? (long)status.ullTotalPhys
            : 0;
    }

    [DllImport("kernel32.dll")]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatusEx lpBuffer);

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryStatusEx
    {
        public uint dwLength;
        public uint dwMemoryLoad;
        public ulong ullTotalPhys;
        public ulong ullAvailPhys;
        public ulong ullTotalPageFile;
        public ulong ullAvailPageFile;
        public ulong ullTotalVirtual;
        public ulong ullAvailVirtual;
        public ulong ullAvailExtendedVirtual;
    }

    /// <summary>Free bytes on the volume ACTUALLY backing <paramref name="destinationDir"/>, or -1
    /// if it cannot be determined — the caller discloses the skip and refuses rather than guessing.
    /// NOT <c>Path.GetPathRoot</c>: on Unix that returns "/" for every absolute path, so a --output
    /// on /Volumes/EVIDENCE or /media/user/USB would be sized against the BOOT volume. This resolves
    /// the real mount by longest-prefix match over the mounted volumes.</summary>
    public static long AvailableFreeBytes(string destinationDir)
    {
        try
        {
            var drive = ResolveDrive(destinationDir);
            return drive?.AvailableFreeSpace ?? -1;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return -1;
        }
    }

    /// <summary>The mounted volume whose mount point is the longest prefix of
    /// <paramref name="path"/> (the volume that actually backs it), or null if none matches / probing
    /// the drive list throws. Windows "C:\" and Unix "/" + "/Volumes/X" all resolve correctly.</summary>
    public static DriveInfo? ResolveDrive(string path)
    {
        DriveInfo[] drives;
        try { drives = DriveInfo.GetDrives(); }
        catch (IOException) { return null; }

        var full = Path.GetFullPath(path);
        var bestRoot = ResolveMountRoot(drives.Select(d => d.RootDirectory.FullName).ToList(), full);
        return bestRoot is null ? null : drives.FirstOrDefault(d => d.RootDirectory.FullName == bestRoot);
    }

    /// <summary>Pure longest-prefix mount resolution (unit-testable without a real filesystem): the
    /// mount root in <paramref name="mountRoots"/> that is the longest path-boundary prefix of
    /// <paramref name="fullPath"/>, or null. A prefix only counts on a path separator boundary, so
    /// "/Volumes/EV" does not spuriously match "/Volumes/EVIDENCE".</summary>
    public static string? ResolveMountRoot(IReadOnlyList<string> mountRoots, string fullPath)
    {
        string? best = null;
        foreach (var root in mountRoots)
        {
            if (!PrefixOnBoundary(fullPath, root))
                continue;
            if (best is null || root.Length > best.Length)
                best = root;
        }
        return best;
    }

    private static bool PrefixOnBoundary(string fullPath, string root)
    {
        if (root.Length == 0 || !fullPath.StartsWith(root, StringComparison.Ordinal))
            return false;
        if (fullPath.Length == root.Length)
            return true; // exact mount point
        // The char after the matched root must be a separator, unless root itself ends with one
        // (Unix "/" or a Windows drive root "C:\").
        var lastRootChar = root[^1];
        if (lastRootChar == Path.DirectorySeparatorChar || lastRootChar == Path.AltDirectorySeparatorChar)
            return true;
        var next = fullPath[root.Length];
        return next == Path.DirectorySeparatorChar || next == Path.AltDirectorySeparatorChar;
    }
}
