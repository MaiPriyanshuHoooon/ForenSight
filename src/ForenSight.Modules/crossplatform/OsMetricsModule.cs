using ForenSight.Core;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// OS Artifacts / Operating System Metrics — Gateway Review #1 (docs/gateways/os-artifacts-metrics.md),
/// approved 2026-07-15, Option C (hybrid artifact-typed routing). One registry-visible parent module
/// that fans out internally to per-OS sub-collectors (§5); the registry/CLI/GUI only ever see this
/// single id. See the per-OS collector files for the routing of each sub-artifact.
/// </summary>
public sealed class OsMetricsModule : ICollectorModule
{
    public string Id => "crossplatform.osmetrics";
    public string DisplayName => "OS Artifacts / Operating System Metrics";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("Command Execution");

        // Route to exactly one per-OS sub-collector for the detected host. Each sub-collector
        // is itself defensively OS-gated (never blindly executes a wrong-OS code path) and
        // never throws — a failed sub-artifact is caught internally and logged to Footprint,
        // it never aborts the whole module (mirrors OUTRIDER's "run what we can" UX).
        return context.HostOs switch
        {
            HostOs.Windows => await WindowsOsMetricsCollector.CollectAsync(Id, context, cancellationToken),
            HostOs.MacOS => await MacOsMetricsCollector.CollectAsync(Id, context, cancellationToken),
            HostOs.Linux => await LinuxOsMetricsCollector.CollectAsync(Id, context, cancellationToken),
            _ => Array.Empty<Fact>(),
        };
    }
}
