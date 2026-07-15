using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows sub-collector for the OS Artifacts / Operating System Metrics module. STUB —
/// runtime-OS-gated, returns empty until fleshed out artifact-by-artifact. Per-sub-artifact
/// routing plan (raw-hive reads vs. live CIM vs. elevation-gated `netsh`): see
/// docs/gateways/os-artifacts-metrics.md §5.
/// </summary>
internal static class WindowsOsMetricsCollector
{
    public static Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a Windows-only code path off-host, never throws.
        if (context.HostOs != HostOs.Windows)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        // Not implemented yet — ponytail: smallest working slice is the macOS collector;
        // flesh this out artifact-by-artifact per the plan above when Windows is the target.
        _ = moduleId;
        return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
