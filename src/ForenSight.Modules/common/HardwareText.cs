namespace ForenSight.Modules.Common;

/// <summary>
/// Shared formatting for the cross-OS Hardware Footprint columns. Exists so `physical_memory` reads
/// the same on every OS: the three collectors previously reported "8 GB" (macOS system_profiler),
/// "8039312 kB" (Linux /proc/meminfo) and nothing at all (Windows), which is three different columns
/// wearing one name.
/// </summary>
internal static class HardwareText
{
    /// <summary>Physical RAM as a single normalized string, or null for an implausible reading.
    /// Reported in GB (10^9) because that is what a machine is sold and described as, with the exact
    /// byte count alongside so the rounding never hides the measurement.</summary>
    public static string? DescribeMemory(long bytes) =>
        RamCapacityCheck.IsPlausible(bytes) ? $"{bytes / 1_000_000_000.0:0.##} GB ({bytes:N0} bytes)" : null;

    // Storage capacity for a human-readable medium description; GB/TB in 10^9 like the label on the box.
    public static string DescribeCapacity(long bytes) =>
        bytes >= 1_000_000_000_000L ? $"{bytes / 1_000_000_000_000.0:0.##} TB"
        : bytes >= 1_000_000_000L ? $"{bytes / 1_000_000_000.0:0.##} GB"
        : bytes > 0 ? $"{bytes / 1_000_000.0:0.##} MB"
        : "size unknown";
}
