using ForenSight.Core;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Deleted-File Recovery — Gateway Review #11 (docs/gateways/deleted-file-recovery.md), APPROVED
/// 2026-07-27, Option B (Recycle Bin/Trash parser + NTFS $MFT deleted-entry recovery; unallocated-
/// space carving deferred to Gateway #12). One registry-visible parent module fanning out to two
/// sub-collectors — mirrors BrowserArtifactsModule's parent/sub-collector shape:
///
///  - <see cref="RecycleTrashCollector"/> — cross-platform trash/Recycle-Bin metadata (Live-Triage-safe,
///    pure managed parsing, no elevation). Runs on every OS.
///  - <see cref="MftDeletedCollector"/> — Windows NTFS $MFT deleted FILE records (raw \\.\C: read,
///    runtime-gated to Windows + elevation-gated + footprint-disclosed). Returns empty cleanly elsewhere.
///
/// COLLECTOR-type: emits FACTS only (no scoring/severity — the analyzer layer owns that, §6). Both
/// sub-collectors are internally OS-gated and called unconditionally here, same as OsMetricsModule's
/// per-OS routing. Linux also gets <see cref="BtrfsDeletedCollector"/> and <see cref="XfsDeletedCollector"/> (XFS log + AGI unlinked list,
/// amends §6 alongside the ext4 jbd2 tier — docs/gateways/deleted-file-recovery-xfs-btrfs-amendment.md).
/// </summary>
public sealed class DeletedFileRecoveryModule : ICollectorModule
{
    public string Id => "crossplatform.deletedfiles";
    public string DisplayName => "Deleted Files";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();


        // Both tiers are synchronous byte-parsing/filesystem walks — no genuine async work to await,
        // so run them inline and wrap the result (matches the ICollectorModule Task contract without
        // a pointless Task.Run thread hop).
        // Per-OS metadata-recovery tiers are each internally OS-gated (empty set cleanly off-platform),
        // so all are called unconditionally — same routing pattern as OsMetricsModule. On any one host
        // only its OS's raw tier does work; the others return empty + a one-line "wrong OS" disclosure.
        var facts = new List<Fact>();

        // Isolate each tier: a malformed/hostile on-disk structure in one filesystem's parser must not
        // discard the facts the other tiers already recovered. ScanRunner still contains anything above
        // us; this just keeps sibling tiers independent (cancellation still propagates).
        void RunTier(string tier, Func<IEnumerable<Fact>> collect)
        {
            // Named before the work and published after it, so a tier that walks a whole $MFT or an
            // ext4 journal says which one it is and its facts land while it runs — the module used to
            // announce itself once and then go silent for the entire recovery.
            context.Progress.SetActivity(tier);
            try
            {
                var recovered = collect().ToList();
                facts.AddRange(recovered);
                if (recovered.Count > 0)
                {
                    context.PublishFacts(recovered);
                    context.Progress.ReportItems(recovered.Count);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Deleted-file recovery: {tier} tier aborted on a malformed/hostile artifact " +
                    $"({ex.GetType().Name}) — isolated; other tiers unaffected.");
            }
        }

        RunTier("Trash/Recycle Bin", () => RecycleTrashCollector.Collect(Id, context, cancellationToken)); // all OS
        RunTier("NTFS $MFT", () => MftDeletedCollector.Collect(Id, context, cancellationToken));            // Windows
        RunTier("ext4 journal", () => LinuxDeletedCollector.Collect(Id, context, cancellationToken));       // Linux
        RunTier("XFS log", () => XfsDeletedCollector.Collect(Id, context, cancellationToken));               // Linux
        RunTier("btrfs backup roots", () => BtrfsDeletedCollector.Collect(Id, context, cancellationToken)); // Linux

        // APFS tier is genuinely async (diskutil folder-resolve + opt-in mount-and-diff) — same
        // per-tier isolation as RunTier, just with an async try/catch since it truly awaits.
        try
        {
            context.Progress.SetActivity("APFS snapshots");
            var apfs = await MacDeletedCollector.CollectAsync(Id, context, cancellationToken);
            facts.AddRange(apfs);
            if (apfs.Count > 0)
            {
                context.PublishFacts(apfs);
                context.Progress.ReportItems(apfs.Count);
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Deleted-file recovery: APFS snapshots tier aborted on a malformed/hostile artifact ({ex.GetType().Name}) — isolated; other tiers unaffected.");
        }

        return facts;
    }
}
