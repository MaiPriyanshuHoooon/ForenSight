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
        //
        // Say so. The registry still lists and runs this module on Windows, so without a disclosure
        // the scan reports "0 facts" for OS Artifacts and an investigator reads that as "this machine
        // has no installed applications, users or network configuration" — a stub and a genuinely
        // bare host are indistinguishable in the report. Found on the VM, 2026-08-15.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            "OS Artifacts: the WINDOWS sub-collector is NOT IMPLEMENTED — no installed-application, " +
            "user-account, network-configuration or OS-version fact was collected on this host, and " +
            "none was attempted. This is a missing feature, NOT a finding about the target: do not " +
            "read the empty OS Artifacts section as evidence that the machine has none of these. The " +
            "macOS sub-collector is the implemented one; Windows and Linux are still stubs.");
        return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }
}
