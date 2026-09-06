using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Step 15 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7: Shimcache and Amcache list every
/// AppCompatCache/Amcache entry Windows itself cached, with no filtering at all — CLAUDE.md's own
/// example of the Linux installed-applications failure ("Amcache/Shimcache (filtered to
/// non-standard/user binaries)"). Sub-scoped <c>noise-rules.json</c> entries reuse the stock-directory
/// fragment list <c>SystemPathExclusions.WindowsFragments</c> already enumerates, as CLASSIFY-AND-HIDE
/// (an attacker-run LOLBin from System32 is exactly what this artifact exists to catch, so it is never
/// hard-excluded). Measured on the real host
/// (vm-results/windows/baseline-20260905T225315Z/facts.json): Shimcache 427 -&gt; 254 visible,
/// Amcache 410 -&gt; 163 visible.
/// </summary>
public sealed class AppCompatVolumeNoiseTests
{
    private const string Sidecar = "/nonexistent-sidecar";

    private static Fact Row(string sub, string path) => new(
        "windows.artifacts.lab", sub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = path });

    [Theory]
    [InlineData("Shimcache", @"C:\Windows\System32\cmd.exe")]
    [InlineData("Shimcache", @"c:\windows\winsxs\amd64_microsoft-windows-notepad_31bf3856ad364e35_10.0.26100.1_none\notepad.exe")]
    [InlineData("Shimcache", @"C:\Windows\SysWOW64\rundll32.exe")]
    [InlineData("Amcache", @"c:\windows\system32\powershell.exe")]
    [InlineData("Amcache", @"C:\Program Files\WindowsApps\Microsoft.Copilot_1.0_arm64__8wekyb3d8bbwe\Copilot.exe")]
    public void Stock_directory_entries_are_classified_hidden(string sub, string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row(sub, path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>What must survive — the exact rows §7.5 checked by name: real, launchable software
    /// under Program Files (x86), an actual user-run executable, and the seeded "a suspect installed
    /// something" row.</summary>
    [Theory]
    [InlineData("Shimcache", @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")]
    [InlineData("Amcache", @"C:\Program Files (x86)\Microsoft\OneDrive\OneDrive.exe")]
    [InlineData("Amcache", @"C:\Users\Priyanshu\Downloads\tool.exe")]
    [InlineData("Amcache", @"C:\Program Files\Seed App\svc.exe")]
    public void Real_software_and_user_run_executables_are_never_classified(string sub, string path)
    {
        var result = NoiseClassifier.Classify(new[] { Row(sub, path) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    /// <summary>The rule is scoped to Shimcache/Amcache only — the same fragment appearing as a path
    /// on an unrelated artifact must never be swept up by these particular rule ids.</summary>
    [Fact]
    public void The_rule_never_reaches_a_different_sub_artifact()
    {
        var fact = new Fact("windows.artifacts", "Prefetch", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = @"C:\Windows\System32\cmd.exe" });
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }
}
