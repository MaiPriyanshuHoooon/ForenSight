using ForenSight.Core;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux sub-collector for the OS Artifacts / Operating System Metrics module. STUB —
/// runtime-OS-gated, returns empty until fleshed out artifact-by-artifact. Per-sub-artifact
/// routing plan (direct config/file reads vs. argument-array CLI vs. elevation-gated
/// `.nmconnection` PSK reads): see docs/gateways/os-artifacts-metrics.md §5.
/// </summary>
internal static class LinuxOsMetricsCollector
{
    public static Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a Linux-only code path off-host, never throws.
        if (context.HostOs != HostOs.Linux)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        // Not implemented yet — ponytail: smallest working slice is the macOS collector;
        // flesh this out artifact-by-artifact per the plan above when Linux is the target.
        _ = moduleId;
        return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
