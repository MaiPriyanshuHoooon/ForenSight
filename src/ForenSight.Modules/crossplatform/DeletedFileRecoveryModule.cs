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
/// per-OS routing.
/// </summary>
public sealed class DeletedFileRecoveryModule : ICollectorModule
{
    public string Id => "crossplatform.deletedfiles";
    public string DisplayName => "Deleted-File Recovery";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        context.Progress.SetPhase("Artifact Carving");

        // Both tiers are synchronous byte-parsing/filesystem walks — no genuine async work to await,
        // so run them inline and wrap the result (matches the ICollectorModule Task contract without
        // a pointless Task.Run thread hop).
        // Per-OS metadata-recovery tiers are each internally OS-gated (empty set cleanly off-platform),
        // so all are called unconditionally — same routing pattern as OsMetricsModule. On any one host
        // only its OS's raw tier does work; the others return empty + a one-line "wrong OS" disclosure.
        var facts = new List<Fact>();
        facts.AddRange(RecycleTrashCollector.Collect(Id, context, cancellationToken));   // all OS (Trash)
        facts.AddRange(MftDeletedCollector.Collect(Id, context, cancellationToken));     // Windows ($MFT)
        facts.AddRange(LinuxDeletedCollector.Collect(Id, context, cancellationToken));   // Linux (ext4 journal)
        facts.AddRange(MacDeletedCollector.Collect(Id, context, cancellationToken));     // macOS (APFS snapshots)
        return Task.FromResult<IReadOnlyList<Fact>>(facts);
    }
}
