using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Windows;

/// <summary>
/// Windows Live Artifacts — Gateway #15 phase-1a (docs/gateways/filesystem-system-artifacts.md
/// §6.5, table row "1a"), APPROVED 2026-07-30. One registry-visible parent module fanning out to
/// four Live-tier sub-collectors, mirroring <c>DeletedFileRecoveryModule</c>'s parent/RunTier
/// shape exactly:
///
///  - <see cref="PrefetchCollector"/> — <c>*.pf</c> run count / last-run times / referenced files.
///  - <see cref="AmcacheShimcacheCollector"/> — Amcache.hve (hive) + AppCompatCache (hand-parsed blob).
///  - <see cref="UsbRegistryCollector"/> — SYSTEM hive USBSTOR + MountedDevices.
///  - <see cref="RunKeysCollector"/> — SOFTWARE + every NTUSER.DAT's Run/RunOnce.
///
/// Phase-1b (docs/gateways/filesystem-system-artifacts.md §6.5, table row "1b") adds two more:
///
///  - <see cref="LnkJumpListCollector"/> — Recent\*.lnk + AutomaticDestinations/CustomDestinations
///    JumpLists (hand-rolled bounded LNK parser + OpenMcdf for the JumpList CFB container).
///  - <see cref="ScheduledTasksCollector"/> — System32/SysWOW64\Tasks XML (stdlib System.Xml).
///
/// W3 (docs/PRIORITY-BUILD.md, amend Gateway #15) adds three more:
///
///  - <see cref="UserAssistCollector"/> — NTUSER.DAT UserAssist GUI-execution counts (ROT13 names).
///  - <see cref="BamCollector"/> — SYSTEM hive bam/dam per-SID last-execution records.
///  - <see cref="ShellBagsCollector"/> — NTUSER.DAT/UsrClass.dat BagMRU folder-open history
///    (<see cref="ShellItemParser"/> decodes the raw ITEMIDLIST shell items).
///
/// W8 (Gateway #15 amendment, docs/gateways/filesystem-system-artifacts-page-hibernation-amendment.md)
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
    public string DisplayName => "Windows Live";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());


        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile on-disk artifact (e.g. a corrupt
        // Amcache.hve) must not discard the facts sibling sub-collectors already produced — the
        // same per-tier isolation DeletedFileRecoveryModule already established for this codebase.
        // O1: shared across all six Gateway #15 Artifacts parent modules (ArtifactTierRunner) rather
        // than a hand-copied local closure — previously identical logic lived six times over.
        void RunTier(string tier, Func<IEnumerable<Fact>> collect) =>
            ArtifactTierRunner.Run(context, facts, Id, "Windows Live Artifacts", tier, collect);

        // One raw-volume-reader instance shared read-only across all four tiers (§6.2). Sharing the
        // OPEN handle just means the $MFT is parsed once instead of four times — each artifact read
        // still goes through TryReadFile's own per-file disclosed-fallback contract, and TryReadFile
        // itself never throws, so a shared instance does not undermine per-tier isolation above.
        using var raw = WindowsRawVolumeReader.TryOpen(Id, context);

        RunTier("Prefetch", () => PrefetchCollector.Collect(Id, context, raw, cancellationToken));
        // R3-2: the signer filter CLAUDE.md §1 requires on both, applied where the tier's facts are
        // assembled so the rule sees the finished row (signature_status + path together).
        RunTier("Amcache", () => ExecutionSignerRule.Apply(
            AmcacheShimcacheCollector.CollectAmcache(Id, context, raw, cancellationToken), context, Id, "Amcache"));
        RunTier("Shimcache", () => ExecutionSignerRule.Apply(
            AmcacheShimcacheCollector.CollectShimcache(Id, context, raw, cancellationToken), context, Id, "Shimcache"));
        RunTier("USBSTOR/MountedDevices", () => UsbRegistryCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Run Keys", () => RunKeysCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("LNK/JumpLists", () => LnkJumpListCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Scheduled Tasks", () => ScheduledTasksCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("UserAssist", () => UserAssistCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("BAM/DAM", () => BamCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("ShellBags", () => ShellBagsCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Page & Hibernation Files", () => PageHibernationFilesCollector.Collect(Id, context, raw, cancellationToken));

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }
}
