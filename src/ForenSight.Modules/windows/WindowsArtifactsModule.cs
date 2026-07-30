using ForenSight.Core;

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
/// All six are bounded, no-full-volume-parse reads (Live tier, not the Lab-tier MFT/UsnJrnl/EVTX
/// timeline parsers — those are phase-1c). Windows-only; runtime-gated (§4), never throws, returns
/// empty on any other host.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that).
/// </summary>
public sealed class WindowsArtifactsModule : ICollectorModule
{
    public string Id => "windows.artifacts";
    public string DisplayName => "Windows Live Artifacts";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows };

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        context.Progress.SetPhase("Windows Live Artifacts");

        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile on-disk artifact (e.g. a corrupt
        // Amcache.hve) must not discard the facts sibling sub-collectors already produced — the
        // same per-tier isolation DeletedFileRecoveryModule already established for this codebase.
        void RunTier(string tier, Func<IEnumerable<Fact>> collect)
        {
            try { facts.AddRange(collect()); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Windows Live Artifacts: {tier} tier aborted on a malformed/hostile artifact " +
                    $"({ex.GetType().Name}) — isolated; other tiers unaffected.");
            }
        }

        // One raw-volume-reader instance shared read-only across all four tiers (§6.2). Sharing the
        // OPEN handle just means the $MFT is parsed once instead of four times — each artifact read
        // still goes through TryReadFile's own per-file disclosed-fallback contract, and TryReadFile
        // itself never throws, so a shared instance does not undermine per-tier isolation above.
        using var raw = WindowsRawVolumeReader.TryOpen(Id, context);

        RunTier("Prefetch", () => PrefetchCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Amcache", () => AmcacheShimcacheCollector.CollectAmcache(Id, context, raw, cancellationToken));
        RunTier("Shimcache", () => AmcacheShimcacheCollector.CollectShimcache(Id, context, raw, cancellationToken));
        RunTier("USBSTOR/MountedDevices", () => UsbRegistryCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Run Keys", () => RunKeysCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("LNK/JumpLists", () => LnkJumpListCollector.Collect(Id, context, raw, cancellationToken));
        RunTier("Scheduled Tasks", () => ScheduledTasksCollector.Collect(Id, context, raw, cancellationToken));

        context.Progress.ReportItems(facts.Count);
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }
}
