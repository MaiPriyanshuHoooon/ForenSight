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
        // Disclosed for the same reason as the Windows sub-collector: the module is listed and runs,
        // so a silent zero reads as a finding about the target instead of a missing feature.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "OS Artifacts: the LINUX sub-collector is NOT IMPLEMENTED — no installed-package, " +
            "user-account, network-configuration or OS-version fact was collected on this host, and " +
            "none was attempted. This is a missing feature, NOT a finding about the target. The " +
            "macOS sub-collector is the implemented one; Windows and Linux are still stubs.");
        return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
