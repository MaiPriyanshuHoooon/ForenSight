using ForenSight.Core;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Live System Artifacts &amp; IoC Radar — Gateway Review #6 (docs/gateways/live-ioc.md), USER-
/// APPROVED 2026-07-19, Option C (Q1–Q7 locked in its §6). This is the COLLECTOR half only —
/// facts are strictly neutral (§0.1 layer table): process/socket/ARP/persistence/binary-header
/// state, never a severity verdict. The IoC-scoring analyzer (list matching, path-evasion/magic-
/// mismatch severity, the distinct <c>Critical-IoC</c> class, the <c>ioc/</c> sidecar folder) is a
/// SEPARATE follow-up round — this module does not import or reference it.
///
/// One registry-visible parent module that fans out to a per-OS sub-collector, mirroring
/// OsMetricsModule/EncryptionDetectionModule's shape. §6 Q7 LOCKED: all three OS families ship in
/// v1 — macOS is the ONLY hardware-verified path (dev host); Windows/Linux are fixture-tested real
/// code behind the same runtime OS gate, honestly labeled as such in their own file docs.
///
/// Every fact this module emits is a POINT-IN-TIME snapshot of a running machine (§0 framing) —
/// the parent stamps one snapshot timestamp + non-reproducibility disclosure per run rather than
/// per sub-artifact, since all sub-artifacts here share the same collection pass.
/// </summary>
public sealed class LiveIocModule : ICollectorModule
{
    public string Id => "crossplatform.liveioc";
    public string DisplayName => "Live System & IoC";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("Live System Snapshot");

        // §0 framing: every process/socket/ARP read below is a snapshot of a running machine, not
        // a reproducible disk read — re-collecting a second later legitimately differs. Standard
        // live-response doctrine, disclosed once per run rather than per fact.
        context.Footprint.Record(FootprintKind.Other, Id,
            $"Live/IoC: snapshot timestamp = {DateTimeOffset.UtcNow:O}. Process/socket/ARP/persistence " +
            "state below is a POINT-IN-TIME read of a running system — it is NOT reproducible by design " +
            "(live-response doctrine, docs/gateways/live-ioc.md §0), unlike this tool's on-disk artifact reads.");

        // The Windows branch is deliberately NOT part of the switch below: WindowsLiveIocCollector
        // is [SupportedOSPlatform("windows")]-attributed (see its file doc for why), and
        // `OperatingSystem.IsWindows()` combined with the HostOs check IS the platform-compat
        // analyzer's recognized guard form for a direct (non-lambda-wrapped) call — the switch
        // arm form is not.
        if (context.HostOs == HostOs.Windows && OperatingSystem.IsWindows())
            return await WindowsLiveIocCollector.CollectAsync(Id, context, cancellationToken);

        return context.HostOs switch
        {
            HostOs.MacOS => await MacOsLiveIocCollector.CollectAsync(Id, context, cancellationToken),
            HostOs.Linux => await LinuxLiveIocCollector.CollectAsync(Id, context, cancellationToken),
            _ => Array.Empty<Fact>(),
        };
    }
}
