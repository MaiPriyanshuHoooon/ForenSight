using System.Diagnostics;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>The phone commands as the real CLI runs them, out of process, against the fake adb / idevice*
/// scripts (Gateways #26/#27, docs/mobile/HANDOFF.md step 7). Proves the pipeline end to end, not the phone.</summary>
[Collection(CollectorApkPin.Name)]
public sealed class MobileCliTests
{
    [Fact]
    public async Task Devices_lists_the_phone_and_prints_its_footprint()
    {
        if (OperatingSystem.IsWindows()) return; // the fakes are POSIX scripts
        using var dir = new TempDirectory();
        using var fake = new FakeAdb(dir.Path, new[] { ("shell getprop", "[ro.product.marketname]: [Galaxy A54 5G]\n[ro.build.version.release]: [14]\n") },
            agentLines: null, withApk: false);

        var (exit, stdout, stderr) = await RunCliAsync("devices", "--sidecar", fake.Sidecar);

        Assert.Equal(0, exit);
        Assert.Contains("android:R58N91XYZAB", stdout);
        Assert.Contains("Galaxy A54 5G", stdout);
        Assert.Contains("Footprint of this command:", stderr);
        Assert.Contains("spawned", stderr);          // every adb spawn is listed
        Assert.Contains("127.0.0.1:5037", stderr);   // and what adb leaves on this computer
        Assert.Contains(fake.Calls, c => c == "kill-server");
    }

    [Fact]
    public async Task A_computer_module_named_for_a_phone_points_at_all_and_devices()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var license = await ForenSight.Tests.ForensicIntegrity.DevLicense.IssueAsync(Path.Combine(dir.Path, "test.forensight"));
        var output = Path.Combine(dir.Path, "out");
        var (exit, _, stderr) = await RunCliAsync("scan", "--device", "android:R58N91XYZAB", "-m", "linux.artifacts",
            "--output", output, "--case-number", "TEST-CASE-0001", "--license", license);
        Assert.NotEqual(0, exit);
        Assert.Contains("'-m all'", stderr);
        Assert.Contains("triage devices", stderr);
        Assert.DoesNotContain("list-modules --device", stderr); // the old hint named a command that does not take --device
        Assert.False(Directory.Exists(output));
    }

    internal static async Task<(int Exit, string StdOut, string StdErr)> RunCliAsync(params string[] args)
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
        // The fakes are found in the sidecar; a real adb/idevice* on this PATH must never be reached instead.
        psi.Environment["PATH"] = "/usr/bin:/bin";
        using var proc = Process.Start(psi)!;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(3));
        var so = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var se = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        return (proc.ExitCode, await so, await se);
    }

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
