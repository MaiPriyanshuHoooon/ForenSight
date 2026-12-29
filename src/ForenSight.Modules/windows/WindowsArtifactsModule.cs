using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows Live Artifacts — Gateway #15 phase-1a (docs/decisions/filesystem-system-artifacts.md
/// §6.5, table row "1a"), APPROVED 2026-07-30. One registry-visible parent module fanning out to
/// four Live-tier sub-collectors, mirroring <c>DeletedFileRecoveryModule</c>'s parent/RunTier
/// shape exactly:
///
///  - <see cref="PrefetchCollector"/> — <c>*.pf</c> run count / last-run times / referenced files.
///  - <see cref="AmcacheShimcacheCollector"/> — Amcache.hve (hive) + AppCompatCache (hand-parsed blob).
///  - USB Device History moved to crossplatform.osmetrics (OS Artifacts) so it lives in one module on every OS.
///  - <see cref="RunKeysCollector"/> — SOFTWARE + every NTUSER.DAT's Run/RunOnce.
///
/// Phase-1b (docs/decisions/filesystem-system-artifacts.md §6.5, table row "1b") adds two more:
///
///  - <see cref="LnkJumpListCollector"/> — Recent\*.lnk + AutomaticDestinations/CustomDestinations
///    JumpLists (hand-rolled bounded LNK parser + OpenMcdf for the JumpList CFB container).
///  - <see cref="ScheduledTasksCollector"/> — System32/SysWOW64\Tasks XML (stdlib System.Xml).
///
/// W3 (amend Gateway #15) adds three more:
///
///  - <see cref="UserAssistCollector"/> — NTUSER.DAT UserAssist GUI-execution counts (ROT13 names).
///  - <see cref="BamCollector"/> — SYSTEM hive bam/dam per-SID last-execution records.
///  - <see cref="ShellBagsCollector"/> — NTUSER.DAT/UsrClass.dat BagMRU folder-open history
///    (<see cref="ShellItemParser"/> decodes the raw ITEMIDLIST shell items).
///
/// W8 (Gateway #15 amendment, docs/decisions/filesystem-system-artifacts-page-hibernation-amendment.md)
/// adds one more:
///
///  - <see cref="PageHibernationFilesCollector"/> — presence/size/MACB (no content) for
///    pagefile.sys/hiberfil.sys/swapfile.sys. The Lab-tier raw export lives in
///    <see cref="WindowsArtifactsLabModule"/> (<see cref="PageHibernationExportCollector"/>), opt-in.
///
/// All ten are bounded, no-full-volume-parse reads (Live tier, not the Lab-tier MFT/UsnJrnl/EVTX
/// timeline parsers — those are phase-1c). Windows-only; runtime-gated (§4), never throws, returns
/// empty on any other host.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that).
/// </summary>
public sealed class WindowsArtifactsModule : ICollectorModule
{
    public string Id => "windows.artifacts";
    public string DisplayName => "Windows Artifacts";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile on-disk artifact (e.g. a corrupt
        // Amcache.hve) must not discard the facts sibling sub-collectors already produced — the
        // same per-tier isolation DeletedFileRecoveryModule already established for this codebase.
        // O1: shared across all six Gateway #15 Artifacts parent modules (ArtifactTierRunner).
        //
        // Three lanes run at once, each with its OWN raw-volume reader (a reader shares one stream
        // position, so it is never used from two threads). Run one after another, the tiers summed to
        // ~33 s on a real laptop; in lanes the scan waits only for the longest lane. Lanes are grouped
        // by what they read, so a lane's reader still shares its parsed hives and directory listings:
        // signatures (Amcache warms the cache Shimcache reuses), plain files, then the SYSTEM/NTUSER tiers.
        var lanes = new (string Tier, Func<WindowsRawVolumeReader?, IEnumerable<Fact>> Collect)[][]
        {
            new (string, Func<WindowsRawVolumeReader?, IEnumerable<Fact>>)[]
            {
                // R3-2: the signer filter CLAUDE.md §1 requires on both, applied where the tier's facts are
                // assembled so the rule sees the finished row (signature_status + path together).
                ("Amcache", raw => ExecutionSignerRule.Apply(
                    AmcacheShimcacheCollector.CollectAmcache(Id, context, raw, cancellationToken), context, Id, "Amcache")),
                ("Shimcache", raw => ExecutionSignerRule.Apply(
                    AmcacheShimcacheCollector.CollectShimcache(Id, context, raw, cancellationToken), context, Id, "Shimcache")),
            },
            new (string, Func<WindowsRawVolumeReader?, IEnumerable<Fact>>)[]
            {
                ("Prefetch", raw => PrefetchCollector.Collect(Id, context, raw, cancellationToken)),
                ("LNK/JumpLists", raw => LnkJumpListCollector.Collect(Id, context, raw, cancellationToken)),
                ("Scheduled Tasks", raw => ScheduledTasksCollector.Collect(Id, context, raw, cancellationToken)),
                ("Run Keys", raw => RunKeysCollector.Collect(Id, context, raw, cancellationToken)),
            },
            new (string, Func<WindowsRawVolumeReader?, IEnumerable<Fact>>)[]
            {
                ("BAM/DAM", raw => BamCollector.Collect(Id, context, raw, cancellationToken)),
                ("Page & Hibernation Files", raw => PageHibernationFilesCollector.Collect(Id, context, raw, cancellationToken)),
                ("UserAssist", raw => UserAssistCollector.Collect(Id, context, raw, cancellationToken)),
                (OutgoingRdpCollector.Sub, raw => OutgoingRdpCollector.Collect(Id, context, raw, cancellationToken)),
                ("ShellBags", raw => ShellBagsCollector.Collect(Id, context, raw, cancellationToken)),
            },
        };

        await Task.WhenAll(lanes.Select(lane => Task.Factory.StartNew(() =>
        {
            using var raw = WindowsRawVolumeReader.TryOpen(Id, context);
            foreach (var (tier, collect) in lane)
                ArtifactTierRunner.Run(context, facts, Id, "Windows Live Artifacts", tier, () => collect(raw));
        }, cancellationToken, TaskCreationOptions.LongRunning, TaskScheduler.Default)));

        return facts;
    }
}
