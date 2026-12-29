using ForenSight.Modules.Common;
using ForenSight.Core;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Deleted-File Recovery — Gateway Review #11 (docs/decisions/deleted-file-recovery.md), APPROVED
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
/// amends §6 alongside the ext4 jbd2 tier — docs/decisions/deleted-file-recovery-xfs-btrfs-amendment.md).
/// </summary>
public sealed class DeletedFileRecoveryModule : ICollectorModule
{
    // Full $MFT / ext4 journal walk.
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.VolumeScan;

    public string Id => "crossplatform.deletedfiles";
    public string DisplayName => "Deleted Files";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
        ReadOnlyOpen.WithFallbackDisclosure(context.Footprint, Id, () => CollectCoreAsync(context, cancellationToken));

    private async Task<IReadOnlyList<Fact>> CollectCoreAsync(CollectionContext context, CancellationToken cancellationToken)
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
        int outOfScope = 0, unknownLocation = 0;
        var hiddenByTier = new List<(string Tier, int Count)>(); // --hide-unknown-deleted, per recovery tier

        // --deleted-scope: drop, before anything is published, a file whose recorded original location lay
        // outside the chosen folders. No recorded location = cannot be shown to be outside, so it is kept
        // here — --hide-unknown-deleted (below) is the separate, operator-chosen way to drop it instead.
        List<Fact> Scoped(string tier, IEnumerable<Fact> recovered)
        {
            var kept = new List<Fact>();
            var hidden = 0;
            foreach (var f in recovered)
            {
                // Coverage rows describe the scan, not a deleted file, so no folder filter applies to them.
                if (IsCoverageRow(f)) { kept.Add(f); continue; }
                bool? scope = null;
                if (context.DeletedScopeRoots.Count > 0)
                {
                    scope = InDeletedScope(f, context.DeletedScopeRoots);
                    if (scope == false) { outOfScope++; continue; }
                }
                if (context.HideUnknownLocationDeleted && !HasRecordedLocation(f))
                {
                    hidden++;
                    continue;
                }
                // Counted only for rows actually kept, so the scope disclosure never counts a hidden row.
                if (context.DeletedScopeRoots.Count > 0 && scope == null) unknownLocation++;
                kept.Add(f);
            }
            if (context.HideUnknownLocationDeleted)
                hiddenByTier.Add((tier, hidden));
            return kept;
        }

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
                var recovered = Scoped(tier, collect());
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
                    $"The {tier} part of deleted-file recovery stopped early. It aborted on a malformed/hostile artifact " +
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
            var apfs = Scoped("APFS snapshots", await MacDeletedCollector.CollectAsync(Id, context, cancellationToken));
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
                $"The APFS snapshots part of deleted-file recovery stopped early. It aborted on a malformed/hostile artifact ({ex.GetType().Name}) — isolated; other tiers unaffected.");
        }

        if (context.DeletedScopeRoots.Count > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Deleted Files results were limited to the folders chosen with --deleted-scope. Filtered to files originally under " +
                $"{string.Join(", ", context.DeletedScopeRoots)}. {outOfScope} recovered deleted file(s) whose original " +
                "location lay elsewhere were not reported — recovery still read the whole volume; this is a reporting " +
                $"filter, and those files exist in the evidence. {unknownLocation} file(s) with no recorded original " +
                "location were kept, since they cannot be shown to be outside the chosen folders.");

        if (context.HideUnknownLocationDeleted)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Deleted records with an unknown folder were hidden ({hiddenByTier.Sum(t => t.Count)}). {hiddenByTier.Sum(t => t.Count)} deleted record(s) whose original folder could not be resolved were hidden " +
                "at the operator's request (--hide-unknown-deleted), per recovery tier: " +
                string.Join(", ", hiddenByTier.Select(t => $"{t.Tier} {t.Count:N0}")) + ". They were recovered and exist " +
                "in the evidence; only their reporting was suppressed, and a tier that aborted is not listed.");

        return facts;
    }

    internal static bool IsCoverageRow(Fact fact) =>
        fact.SubArtifact is BrowserDenials.SubBlocked or RecycleTrashCollector.SubDisclosure;

    /// <summary>Every recorded original-location field this fact carries, across every tier's field
    /// name, normalised to one spelling. Shared by <see cref="InDeletedScope"/> and
    /// <see cref="HasRecordedLocation"/> so both agree on what counts as "recorded".</summary>
    private static List<string> RecordedPaths(Fact fact) =>
        new[] { "original_path", "macos_original_path", "full_path", "path" }
            .Select(k => k == "path" && MftDeletedCollector.IsOrphanPath(fact.Fields.GetValueOrDefault("path")) ? null : fact.Fields.GetValueOrDefault(k))
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => Normalise(p!))
            .ToList();

    /// <summary>True when any recorded original location lies under a chosen folder, false when every
    /// recorded location lies elsewhere, null when no location was recorded at all.</summary>
    internal static bool? InDeletedScope(Fact fact, IReadOnlyList<string> roots)
    {
        var paths = RecordedPaths(fact);
        if (paths.Count == 0)
            return null;
        var normalisedRoots = roots.Select(Normalise).ToList();
        return paths.Any(p => normalisedRoots.Any(r =>
            p.Equals(r, StringComparison.OrdinalIgnoreCase) || p.StartsWith(r + "/", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>--hide-unknown-deleted's predicate: did ANY tier record where this file used to live?
    /// Independent of --deleted-scope — a file can have a known location that still lies outside the
    /// chosen folders (dropped by <see cref="InDeletedScope"/> instead).</summary>
    internal static bool HasRecordedLocation(Fact fact) => RecordedPaths(fact).Count > 0;

    // One spelling for every tier: forward slashes, no trailing slash, and macOS's Data-volume prefix
    // removed so /System/Volumes/Data/Users/x and /Users/x (the same firmlinked folder) compare equal.
    private static string Normalise(string path)
    {
        var p = path.Trim().Replace('\\', '/').TrimEnd('/');
        const string data = "/System/Volumes/Data";
        return p.StartsWith(data + "/", StringComparison.OrdinalIgnoreCase) ? p[data.Length..] : p;
    }
}
