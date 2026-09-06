using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows Event Logs — Gateway #20 (docs/gateways/windows-event-logs.md), Option C, APPROVED
/// 2026-08-21. Live tier: 8 curated channels (§5.3), curated event-ID set per channel (§5.2), bounded
/// via <see cref="EventLogsCollector.CollectLive"/>. Sibling module <see cref="WindowsEventLogsLabModule"/>
/// is the Lab-tier counterpart (every channel present, every record).
///
/// Split from a single "Event Logs" module into Live/Lab per the user's explicit Q1 decision
/// (2026-08-21) — the gateway's own §3 measurement (143.5MB total across all logs, seconds of work for
/// 8 curated channels) argued the curated Live subset belongs on-scene, unlike Gateway #15's original
/// EVTX deferral to Lab-only.
///
/// Reads via <see cref="WindowsRawVolumeReader"/> first (measured on the VM: <c>Security.evtx</c> is
/// refused by the standard file API while the Event Log service holds it open), <see
/// cref="WindowsHiveAccess"/>'s disclosed standard-API fallback second. Parsing is the hand-rolled
/// <see cref="EvtxParser"/> (Option C — no ServiceStack-encumbered EvtxECmd, no live
/// <c>wevtapi</c>/<c>System.Diagnostics.Eventing.Reader</c> call, no child process — the Gateway #15
/// <c>No_gateway15_module_spawns_a_child_process</c> tripwire stays green unamended).
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1), including 1102 "audit log cleared",
/// which is a neutral fact for the analyzer layer.
/// </summary>
public sealed class WindowsEventLogsModule : ICollectorModule
{
    public string Id => "windows.eventlogs";
    public string DisplayName => "Event Logs";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    /// <summary>The Lab tier reads every channel present and every record in it, so everything this
    /// curated tier finds, it finds too. Measured on the real Windows 11 host
    /// (full-forensic-sweep-20260905T225315Z): with both selected, Logon Events came back 533 and 533,
    /// Process Execution 124 and 124, RDP Sessions 37 and 37, Service Installs 19 and 19 — 721
    /// duplicate facts in one sweep, every event-log row in the report drawn twice.</summary>
    public string? SupersededBy => "windows.eventlogs.lab";

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        context.Progress.SetPhase("Event Logs");

        using var raw = WindowsRawVolumeReader.TryOpen(Id, context);
        var facts = EventLogsCollector.CollectLive(Id, context, raw, cancellationToken);

        return Task.FromResult(facts);
    }
}
