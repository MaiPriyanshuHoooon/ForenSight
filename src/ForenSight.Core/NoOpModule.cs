namespace ForenSight.Core;

/// <summary>
/// Placeholder collector that exercises the full vertical slice (progress telemetry,
/// footprint log, fact emission, store write) without touching the target. It proves the
/// headless path end-to-end before any real collector exists. collector-dev replaces/augments
/// this via <see cref="ModuleRegistry.CreateDefault"/> — it is NOT the osmetrics module.
/// </summary>
public sealed class NoOpModule : ICollectorModule
{
    public string Id => "crossplatform.smoke";
    public string DisplayName => "Smoke Test (no-op placeholder)";

    // Runs identically on all three OS — a cross-platform module.
    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate: return empty cleanly on an unsupported host, never throw (§4).
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        context.Progress.SetPhase("Command Execution");

        // A System Context Metric fact: baseline host identity (no scoring — §6.1).
        var hostFact = new Fact(
            Id,
            "Runtime Host",
            FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["host_os"] = context.HostOs.ToString(),
                ["lab_mode"] = context.LabMode.ToString(),
                ["target_path"] = context.TargetPath,
            });
        context.Progress.ReportItems();

        // A second demo fact so the store/report path handles multiple sub-artifacts.
        var buildFact = new Fact(
            Id,
            "Tool Build",
            FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["framework"] = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
            });
        context.Progress.ReportItems();

        // Demonstrate the footprint sink: this module spawns nothing, but records that it ran.
        context.Footprint.Record(FootprintKind.Other, Id, "Placeholder module executed; no target access, no process spawn.");

        IReadOnlyList<Fact> facts = new[] { hostFact, buildFact };
        return Task.FromResult(facts);
    }
}
