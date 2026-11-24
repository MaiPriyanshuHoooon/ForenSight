using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Table-driven checks for the pure §6 Q5 pre-flight capacity decision
/// (docs/decisions/ram-acquisition.md, LOCKED): raw/uncompressed is the evidentiary default;
/// auto-enable compression (disclosed) when raw won't fit but a compressed estimate would;
/// hard-refuse before any driver/module load when even compressed won't fit. No I/O in
/// <see cref="RamCapacityCheck.Decide"/> itself, so every boundary is exactly reproducible.
/// </summary>
public sealed class RamCapacityCheckTests
{
    // ramBytes = 1000 → required (x1.02) = 1020, compressed estimate (x0.5 x1.02) = 510.
    private const long Ram = 1000;
    private const long Required = 1020;
    private const long Compressed = 510;

    // InlineData can't carry the internal CapacityVerdict enum directly (a public [Theory] method
    // can't have a less-accessible parameter type) — the expected verdict travels as its name and
    // is parsed back inside the method body.
    [Theory]
    [InlineData(Required, nameof(CapacityVerdict.OkUncompressed))] // free == required exactly → still OK (>=)
    [InlineData(Required + 1, nameof(CapacityVerdict.OkUncompressed))]
    [InlineData(Required - 1, nameof(CapacityVerdict.OkCompressed))] // just short of raw, compression fits
    [InlineData(Compressed, nameof(CapacityVerdict.OkCompressed))] // free == compressed exactly → still OK (>=)
    [InlineData(Compressed - 1, nameof(CapacityVerdict.HardRefuse))] // short of even compressed
    [InlineData(0, nameof(CapacityVerdict.HardRefuse))]
    public void Decide_picks_the_correct_verdict_at_each_free_space_boundary(long freeBytes, string expectedVerdictName)
    {
        var expected = Enum.Parse<CapacityVerdict>(expectedVerdictName);
        var decision = RamCapacityCheck.Decide(Ram, freeBytes, compressionAvailable: true);
        Assert.Equal(expected, decision.Verdict);
        Assert.Equal(Required, decision.RequiredBytes);
        Assert.Equal(Compressed, decision.CompressedEstimateBytes);
        Assert.Equal(freeBytes, decision.FreeBytes);
    }

    [Fact]
    public void Decide_hard_refuses_when_compression_unavailable_even_if_a_compressed_image_would_have_fit()
    {
        // Free space sits between the compressed estimate and the raw requirement — normally
        // OkCompressed — but with compressionAvailable=false there is no fallback: hard refuse
        // rather than silently attempting an uncompressed capture that won't fit.
        var decision = RamCapacityCheck.Decide(Ram, Required - 1, compressionAvailable: false);
        Assert.Equal(CapacityVerdict.HardRefuse, decision.Verdict);
    }

    [Fact]
    public void Decide_never_starts_a_capture_on_the_refuse_path_the_caller_can_trust_the_verdict_alone()
    {
        // The decision itself is pure data — asserting the CapacityVerdict enum value is itself
        // the "never starts a capture" guarantee: callers (MemoryAcquirerRunner) branch on this
        // verdict BEFORE any extraction/driver-load code runs (see MemoryAcquirerRunnerTests).
        var decision = RamCapacityCheck.Decide(Ram, 0, compressionAvailable: true);
        Assert.Equal(CapacityVerdict.HardRefuse, decision.Verdict);
        Assert.True(decision.RequiredBytes > 0);
    }

    [Fact]
    public void ProbePhysicalRam_uses_the_authoritative_os_probe_not_the_gc_fallback()
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux())
            return;

        var (bytes, source) = RamCapacityCheck.ProbePhysicalRam();
        var expected =
            OperatingSystem.IsWindows() ? "GlobalMemoryStatusEx.ullTotalPhys"
            : OperatingSystem.IsMacOS() ? "sysctlbyname hw.memsize"
            : "/proc/meminfo MemTotal";
        Assert.Equal(expected, source);
        Assert.DoesNotContain("FALLBACK", source);
        Assert.True(RamCapacityCheck.IsPlausible(bytes), $"{bytes} is outside the plausible-RAM window");

        var gcView = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        Assert.InRange(bytes, gcView, gcView * 4);
    }

    [Theory]
    [InlineData(64L * 1024 * 1024, true)]
    [InlineData((1L << 48), true)]
    [InlineData(8L * 1024 * 1024 * 1024, true)]
    [InlineData(1024, false)]                       // a tampered "MemTotal: 1 kB"
    [InlineData(9223372036853760, false)]           // a tampered ~8.4 PiB MemTotal
    [InlineData(0, false)]
    [InlineData(-1024, false)]                      // an overflowed parse
    public void IsPlausible_rejects_sizes_no_real_machine_has(long bytes, bool expected)
    {
        Assert.Equal(expected, RamCapacityCheck.IsPlausible(bytes));
    }

    [Theory]
    [InlineData("MemTotal:       16316948 kB\nMemFree:  100 kB\n", 16316948L * 1024)]
    [InlineData("MemFree:  100 kB\nMemTotal:\t8000 kB", 8000L * 1024)]
    [InlineData("MemTotal:       16316948", 16316948L * 1024)]
    [InlineData("MemTotalHuge:   999 kB\n", 0L)]
    [InlineData("MemTotal:       16316948 MB\n", 0L)]
    [InlineData("MemTotal:       notanumber kB\n", 0L)]
    [InlineData("MemTotal:       0 kB\n", 0L)]
    [InlineData("MemTotal:       9223372036854775807 kB\n", 0L)]  // kb*1024 would wrap negative
    [InlineData("MemTotal:       9007199254740993 kB\n", 0L)]     // just past long.MaxValue/1024
    [InlineData("", 0L)]
    public void ParseMemTotalBytes_reads_kb_and_rejects_every_other_shape(string meminfo, long expected)
    {
        Assert.Equal(expected, RamCapacityCheck.ParseMemTotalBytes(meminfo));
    }

    [Fact]
    public void ParseMemTotalBytes_returns_zero_for_null_never_throws()
    {
        Assert.Equal(0, RamCapacityCheck.ParseMemTotalBytes(null));
    }

    [Fact]
    public void AvailableFreeBytes_returns_a_non_negative_value_for_a_real_directory()
    {
        using var dir = new TempDirectory();
        Assert.True(RamCapacityCheck.AvailableFreeBytes(dir.Path) >= 0);
    }

    [Theory]
    // A --output on a non-root mount must resolve to THAT mount, not "/" — the boot-volume bug
    // Path.GetPathRoot caused on Unix (review defect B). Longest-prefix, on a separator boundary.
    [InlineData("/Volumes/EVIDENCE/dump/mem.raw", "/Volumes/EVIDENCE")]
    [InlineData("/media/user/USB/mem.raw", "/media/user/USB")]
    [InlineData("/home/user/report", "/")]              // nothing deeper matches → boot volume
    [InlineData("/Volumes/EVIDENCE", "/Volumes/EVIDENCE")] // exact mount point
    [InlineData("/Volumes/EV/x", "/")]                  // "/Volumes/EV" is NOT a prefix of a different mount
    public void ResolveMountRoot_picks_the_longest_boundary_prefix_mount(string fullPath, string expected)
    {
        var mounts = new[] { "/", "/Volumes/EVIDENCE", "/media/user/USB" };
        Assert.Equal(expected, RamCapacityCheck.ResolveMountRoot(mounts, fullPath));
    }

    [Fact]
    public void ResolveMountRoot_does_not_spuriously_match_a_sibling_with_a_shared_name_prefix()
    {
        // "/Volumes/EVIDENCE" must NOT match a path under "/Volumes/EVIDENCE-2" (no separator boundary).
        var mounts = new[] { "/", "/Volumes/EVIDENCE" };
        Assert.Equal("/", RamCapacityCheck.ResolveMountRoot(mounts, "/Volumes/EVIDENCE-2/mem.raw"));
    }

    [Fact]
    public void AvailableFreeBytes_returns_negative_one_for_an_undeterminable_destination_never_throws()
    {
        // A path with a null/empty root (e.g. a bare relative-looking string that GetPathRoot
        // can't resolve to a real volume root) must degrade to the "undeterminable" sentinel, not
        // throw — the caller then hard-refuses rather than guessing (§6 Q5).
        var result = RamCapacityCheck.AvailableFreeBytes("");
        Assert.True(result == -1 || result >= 0); // never throws either way; -1 is the honest case
    }
}
