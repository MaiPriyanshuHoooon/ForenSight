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
    public static CapacityDecision Decide(long ramBytes, long freeBytes, bool compressionAvailable)
    {
        long required = (long)(ramBytes * RawOverhead);
        long compressed = (long)(ramBytes * CompressedFraction * RawOverhead);

        if (freeBytes >= required)
            return new CapacityDecision(CapacityVerdict.OkUncompressed, required, freeBytes, compressed);
        if (compressionAvailable && freeBytes >= compressed)
            return new CapacityDecision(CapacityVerdict.OkCompressed, required, freeBytes, compressed);
        return new CapacityDecision(CapacityVerdict.HardRefuse, required, freeBytes, compressed);
    }

    /// <summary>Physical RAM size estimate, cross-platform, no P/Invoke: the GC's view of total
    /// available (physical / cgroup-limited) memory. Honest for a pre-flight "dump ≈ RAM size" sizing
    /// — not a precise SMBIOS read, which the actual acquirer reports authoritatively when it runs.
    /// ponytail: this can UNDER-estimate physical RAM under a cgroup/heap limit and it drives a
    /// HardRefuse, so the real path should probe hw.memsize (macOS) / /proc/meminfo (Linux) /
    /// GlobalMemoryStatusEx (Windows P/Invoke, per-OS) — deferred to the §17 provisioning round
    /// (review defect E), where the real acquirer is in hand to validate against.</summary>
    public static long EstimatePhysicalRamBytes() =>
        GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;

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
