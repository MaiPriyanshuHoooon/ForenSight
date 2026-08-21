using ForenSight.Core;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows Event Logs, Lab tier (DisplayName "Event Lab" — see the naming note below) — Gateway #20
/// (docs/gateways/windows-event-logs.md), Option C, APPROVED 2026-08-21. EVERY <c>*.evtx</c> file
/// actually present under
/// <c>System32\winevt\Logs</c> (not a hardcoded 213-channel list — the exact channel set differs
/// across Windows builds/roles, so enumerating the directory is what "all channels" actually means on
/// a given host), every record, no curated-ID filter, plus a bounded raw-XML field per record (§6 Q3).
/// A SEPARATE registry-visible module from <see cref="WindowsEventLogsModule"/> (Live), mirroring the
/// established Live/Lab split precedent for this module family (<c>windows.artifacts</c> /
/// <c>windows.artifacts.lab</c>).
///
/// This resolves the phase-1c EVTX deferral in docs/gateways/filesystem-system-artifacts.md §7 (table
/// row "1c") and the matching <c>ponytail:</c> comment in <see cref="WindowsArtifactsLabModule"/> —
/// both now point here.
///
/// Naming note: the gateway brief specified "Event Logs Lab" (3 words), but
/// <c>WizardNavigationTests.Every_module_display_name_is_at_most_two_words</c> is a real, tested
/// product invariant (fixed an actual sidebar-overflow bug — "Keyword Hits + Hash Matching" rendering
/// cut off) that caps every module <see cref="DisplayName"/> at 2 words, no exceptions among the 16
/// other registered modules. "Event Lab" is the 2-word substitute; flag for the approver if a
/// different 2-word label is preferred.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1).
/// </summary>
public sealed class WindowsEventLogsLabModule : ICollectorModule
{
    public string Id => "windows.eventlogs.lab";
    public string DisplayName => "Event Lab";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    public bool LabOnly => true;

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Event Lab: skipped — Lab Mode is off. The full every-channel/every-record EVTX " +
                "walk is a Lab-tier deep-parse pass (--lab), never the default triage path.");
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }

        context.Progress.SetPhase("Event Lab");

        using var raw = WindowsRawVolumeReader.TryOpen(Id, context);
        var facts = EventLogsCollector.CollectLab(Id, context, raw, cancellationToken);

        return Task.FromResult(facts);
    }
}
