using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Steps 13 and 14 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7 — the two proposals the plan itself
/// flagged as riskiest (§7.8), both implemented in a CORRECTED form after tracing the collector fields
/// they key on, per this task's mandated premise check.
///
/// Step 13's draft ("hide binary_path_outside_system_dirs == False") was traced to
/// WindowsLiveIocParsers.IsOutsideSystemDirs, which only tests membership under the WHOLE \Windows,
/// \Program Files, \Program Files (x86) trees — it does not know \Windows\Temp and \Windows\Tasks are
/// user-writable subtrees NtfsCollectionScope itself already treats as suspect-reachable. The fix
/// reuses AuthenticodeVerifier.LooksUserWritable rather than trusting the field alone.
///
/// Step 14's draft ("hide task_name starting with \Microsoft\") was tightened to verify every path
/// segment (no trailing whitespace, no '.'/'..'), since a bare string prefix does not verify Task
/// Scheduler's own namespace ownership.
/// </summary>
public sealed class PersistenceAndScheduledTaskNoiseTests
{
    private const string Sidecar = "/nonexistent-sidecar";
    private const string PersistenceSub = "Persistence (Live Snapshot)";

    private static Fact ServiceRow(string name, string target, string outsideSystemDirs) => new(
        "windows.artifacts.lab", PersistenceSub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["type"] = "Service",
            ["name"] = name,
            ["target"] = target,
            ["binary_path_outside_system_dirs"] = outsideSystemDirs,
        });

    // ---- Step 13 ----

    [Theory]
    [InlineData("MDCoreSvc", @"""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26080.3-0\MpDefenderCoreService.exe""")]
    [InlineData("Spooler", @"C:\Windows\System32\spoolsv.exe")]
    [InlineData("BITS", @"C:\Windows\system32\svchost.exe -k netsvcs -p")]
    public void A_service_genuinely_inside_a_stock_directory_is_classified_hidden(string name, string target)
    {
        var fact = ServiceRow(name, target, outsideSystemDirs: "False");
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassStockServiceBinary, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>THE PREMISE-CHECK REGRESSION TEST. Before the fix, a service pointed at
    /// C:\Windows\Temp\evil.exe or C:\Windows\Tasks\evil.exe reads binary_path_outside_system_dirs =
    /// False from the collector's own field (it only checks membership under the whole \Windows tree),
    /// so the plan's draft rule ("hide whenever False") would have hidden a malicious service planted
    /// in exactly the subtree NtfsCollectionScope itself calls out as suspect-reachable. It must not.</summary>
    [Theory]
    [InlineData(@"C:\Windows\Temp\evil.exe")]
    [InlineData(@"""C:\Windows\Temp\evil.exe"" -silent")]
    [InlineData(@"C:\Windows\Tasks\evil.exe")]
    public void A_service_in_a_writable_Windows_subtree_is_never_classified_even_when_the_field_says_False(string target)
    {
        var fact = ServiceRow("SeedOutsideSvcInSubtree", target, outsideSystemDirs: "False");
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void A_service_the_field_already_marks_outside_is_never_classified()
    {
        var fact = ServiceRow("SeedOutsideSvc", @"C:\Users\Public\svchost-update.exe", outsideSystemDirs: "True");
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void A_registry_run_key_row_is_never_touched_by_the_service_rule()
    {
        var fact = new Fact("windows.artifacts.lab", PersistenceSub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["type"] = "Registry Run Key",
                ["name"] = "SeedMachineTask",
                ["target"] = @"C:\Users\Public\svchost-update.exe",
            });
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    // ---- Step 14 ----

    private const string TasksSub = "Scheduled Tasks";

    private static Fact TaskRow(string taskName, string signatureStatus, string? riskIndicator = null) => new(
        "windows.artifacts", TasksSub, FactClassification.SystemContextMetric,
        new Dictionary<string, string?>
        {
            ["task_name"] = taskName,
            ["signature_status"] = signatureStatus,
            ["risk_indicator"] = riskIndicator,
        });

    [Theory]
    [InlineData(@"\Microsoft\Windows\Defender\Windows Defender Cache Maintenance", "Trusted")]
    [InlineData(@"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan", "NotApplicable")]
    public void A_genuine_Microsoft_task_with_no_masquerading_signal_is_classified_hidden(string taskName, string signature)
    {
        var result = NoiseClassifier.Classify(new[] { TaskRow(taskName, signature) }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassStockScheduledTask, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    /// <summary>THE PREMISE-CHECK REGRESSION TESTS. A bare `task_name.StartsWith(@"\Microsoft\")`
    /// would have matched both of these — the trailing space on 'Windows ' and the literal '..'
    /// segment — hiding a typo-squatted task alongside every real one, provided its binary also
    /// happened to pass signature/risk_indicator. The segment check must reject the path itself.</summary>
    [Theory]
    [InlineData("\\Microsoft\\Windows \\Defender\\evil")]
    [InlineData(@"\Microsoft\Windows\Defender\..\evil")]
    public void A_typo_squatted_Microsoft_path_is_never_classified_regardless_of_signature(string taskName)
    {
        var result = NoiseClassifier.Classify(new[] { TaskRow(taskName, "Trusted") }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    /// <summary>The masquerading safety valve. A genuinely Microsoft-signed binary invoked from a
    /// user-writable location is exactly what masquerading looks like even with a valid signature —
    /// AuthenticodeVerifier already flags it, and this rule must never override that flag.</summary>
    [Fact]
    public void A_Microsoft_task_with_a_risk_indicator_is_never_classified_even_when_Trusted()
    {
        var fact = TaskRow(@"\Microsoft\Windows\Defender\Windows Defender Cache Maintenance", "Trusted",
            riskIndicator: "runs from a user-writable location rather than a program directory");
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData("Unreadable")]
    [InlineData("Unsigned")]
    [InlineData("Untrusted")]
    public void A_Microsoft_task_without_a_trusted_or_na_signature_is_never_classified(string signature)
    {
        var fact = TaskRow(@"\Microsoft\Windows\UpdateOrchestrator\USO_UxBroker", signature);
        var result = NoiseClassifier.Classify(new[] { fact }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    /// <summary>A real, user-installed application's own scheduling (OneDrive, seeded fixtures) is not
    /// in the \Microsoft\ namespace at all and must never be reached by this rule.</summary>
    [Theory]
    [InlineData(@"\OneDrive Standalone Update Task-S-1-5-21-1")]
    [InlineData(@"\MicrosoftEdgeUpdateTaskMachineCore{7D96EA38}")]
    [InlineData(@"\ForenSightSeedTask")]
    public void A_non_Microsoft_namespace_task_is_never_classified(string taskName)
    {
        var result = NoiseClassifier.Classify(new[] { TaskRow(taskName, "Trusted") }, HostOs.Windows, null, Sidecar, new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }
}
