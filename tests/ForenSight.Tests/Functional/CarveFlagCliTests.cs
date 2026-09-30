using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The carve flags as the real CLI parser sees them (operator decision 2026-09-30): free space
/// is --carve-unallocated, the whole disk is --carve-whole-disk, and the old --carve-free-space-only is gone.</summary>
public sealed class CarveFlagCliTests
{
    [Fact]
    public async Task Scan_help_offers_the_new_carve_flags_and_not_the_removed_one()
    {
        var (_, stdout, _) = await RunCliAsync("scan", "--help");
        Assert.Contains("--carve-unallocated", stdout);
        Assert.Contains("--carve-whole-disk", stdout);
        Assert.DoesNotContain("--carve-free-space-only", stdout);
    }

    [Fact]
    public async Task The_removed_free_space_only_flag_is_rejected_by_the_parser()
    {
        var output = Path.Combine(Path.GetTempPath(), "forensight-carveflag-" + Guid.NewGuid().ToString("N"));
        var (exit, _, stderr) = await RunCliAsync("scan", "--module", "crossplatform.carving", "--target",
            Path.GetTempPath(), "--output", output, "--case-number", "TEST-CASE-0001", "--carve-free-space-only");
        Assert.NotEqual(0, exit);
        Assert.Contains("--carve-free-space-only", stderr);
        Assert.False(Directory.Exists(output)); // refused before anything was written
    }

    private static async Task<(int Exit, string StdOut, string StdErr)> RunCliAsync(params string[] args)
    {
        var dll = FindTriageDll();
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
            CreateNoWindow = true, WorkingDirectory = Path.GetDirectoryName(dll)!,
        };
        psi.ArgumentList.Add(dll);
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["DOTNET_ROLL_FORWARD"] = "LatestMajor";
        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var so = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var se = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await so, await se);
    }

    // Same lookup every CLI integrity fixture uses: newest forensight.dll the ProjectReference built.
    private static string FindTriageDll()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln")))
            dir = dir.Parent;
        var cliBinDir = Path.Combine(dir!.FullName, "src", "ForenSight.Cli", "bin");
        return Directory.EnumerateFiles(cliBinDir, "forensight.dll", SearchOption.AllDirectories)
            .OrderByDescending(File.GetLastWriteTimeUtc).First();
    }
}
