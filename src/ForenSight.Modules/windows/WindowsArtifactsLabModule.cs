using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows Lab Artifacts — Gateway #15 phase-1c (docs/gateways/filesystem-system-artifacts.md
/// §1.1/§6.5/§6.6), APPROVED 2026-07-30. A SEPARATE registry-visible module from
/// <see cref="WindowsArtifactsModule"/> (Live tier), mirroring the established Live-vs-Lab split
/// precedent (<c>crossplatform.carving</c> split out from <c>crossplatform.deletedfiles</c>'s
/// Live-tier parent — Gateway #11/#12) rather than a Lab-gated tier bolted onto the Live module:
/// this keeps the STANDARD-vs-FULL licence-tier boundary at the module-id level, not behind
/// per-fact tier checks.
///
///  - <see cref="MftTimelineCollector"/> — the full $MFT super-timeline: every allocated FILE
///    record's $STANDARD_INFORMATION and $FILE_NAME MACB times, side by side.
///  - <see cref="UsnJrnlCollector"/> — $Extend\$UsnJrnl:$J change-journal entries (create/delete/
///    rename/close-with-data-change), including for files that no longer exist.
///
/// EVTX was deliberately NOT included in phase-1c (explicit user decision, docs/gateways/
/// filesystem-system-artifacts.md §7 table row "1c") — RESOLVED 2026-08-21 by Gateway #20
/// (docs/gateways/windows-event-logs.md), which scoped and built a hand-rolled bounded EVTX/BinXML
/// parser as its own separately-gated module pair: <see cref="WindowsEventLogsModule"/> (Live, 8
/// curated channels) and <see cref="WindowsEventLogsLabModule"/> (Lab, every channel/every record) —
/// not folded into this class.
///
/// Both sub-artifacts are genuinely FULL-tier (heavy/whole-artifact parses, not the bounded Live
/// subset — §6.6): Lab-Mode-gated the same way <c>CarvingModule</c> is (never runs on a default
/// Live Triage pass). Windows-only; runtime-gated (§4), never throws, returns empty on any other
/// host or when Lab Mode is off.
///
/// W8 (Gateway #15 amendment, docs/gateways/filesystem-system-artifacts-page-hibernation-amendment.md)
/// adds a THIRD, separately opt-in sub-collector:
///
///  - <see cref="PageHibernationExportCollector"/> — raw byte-for-byte export of pagefile.sys/
///    hiberfil.sys/swapfile.sys to <c>--output/memory-artifacts/</c>. Double-gated on Lab Mode AND
///    <see cref="CollectionContext.RecoverMemorySwapFilesOptIn"/> (<c>--recover-memory-swap-files</c>)
///    — never runs from Lab Mode alone, unlike the two timeline parsers above.
///
/// W6 (Gateway #15 amendment, docs/gateways/filesystem-system-artifacts-vss-amendment.md) adds a
/// FOURTH sub-collector, Lab-Mode-gated alongside the first two (no separate opt-in, unlike W8):
///
///  - <see cref="VssEnumerationCollector"/> — Volume Shadow Copy CATALOG enumeration only (Option B):
///    one fact per shadow-copy set found on the target's boot volume. No mount, no content recovery,
///    no child process.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that,
/// e.g. deciding what an $FN-vs-$SI timestamp mismatch MEANS).
/// </summary>
public sealed class WindowsArtifactsLabModule : ICollectorModule
{
    // $MFT timeline walk; the pagefile/hiberfil export also writes GBs into --output.
    public ModuleLoad LoadFor(CollectionContext context) =>
        ModuleLoad.VolumeScan | (context.RecoverMemorySwapFilesOptIn ? ModuleLoad.BulkOutput : ModuleLoad.None);

    public string Id => "windows.artifacts.lab";
    public string DisplayName => "Windows Lab";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    /// <summary>Collects nothing outside Lab Mode — see the guard in CollectAsync.</summary>
    public bool LabOnly => true;

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        // Lab-Mode gate (§6.6, same posture as CarvingModule/ContentExtractionModule): a full $MFT/
        // $UsnJrnl parse is heavy and never runs in the default fast Live Triage pass.
        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Windows Lab Artifacts: skipped — Lab Mode is off. The full $MFT super-timeline and " +
                "$UsnJrnl walk are Lab-tier deep-parse passes (--lab), never the default triage path.");
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }


        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile $MFT or $UsnJrnl must not discard the
        // facts the other sub-collector already produced — the same per-tier isolation
        // WindowsArtifactsModule/DeletedFileRecoveryModule already establish for this codebase.
        // O1: shared helper, see ArtifactTierRunner's doc comment.
        void RunTier(string tier, Func<IEnumerable<Fact>> collect) =>
            ArtifactTierRunner.Run(context, facts, Id, "Windows Lab Artifacts", tier, collect);

        // One raw-volume-reader instance shared read-only across both tiers (§6.2), same sharing
        // rationale as WindowsArtifactsModule: each artifact read still goes through its own
        // per-file disclosed-fallback contract and never throws, so sharing the open handle doesn't
        // undermine the per-tier isolation above.
        using var raw = WindowsRawVolumeReader.TryOpen(Id, context);

        RunTier("$MFT Timeline", () => MftTimelineCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("$UsnJrnl", () => UsnJrnlCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Page & Hibernation Files — Export", () => PageHibernationExportCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Volume Shadow Copies", () => VssEnumerationCollector.Collect(Id, context, raw, cancellationToken));

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }
}
