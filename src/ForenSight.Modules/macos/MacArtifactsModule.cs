using ForenSight.Core;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Live Artifacts — Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2, APPROVED Option B, 2026-07-30). One
/// registry-visible parent module fanning out to six Live-tier sub-collectors, mirroring
/// <c>WindowsArtifactsModule</c>'s exact parent/<c>RunTier</c> fault-isolation shape:
///
///  - <see cref="MacPersistenceCollector"/> — LaunchAgents/LaunchDaemons (user/global/system),
///    login items (reduced-fidelity), cron, emond.
///  - <see cref="MacExecutionUsageCollector"/> — knowledgeC.db (app usage/focus) +
///    QuarantineEventsV2 (download provenance).
///  - <see cref="MacTccCollector"/> — user + system TCC.db privacy grants.
///  - <see cref="MacRecentItemsCollector"/> — per-app Shared File List (*.sfl2, reduced-fidelity).
///  - <see cref="MacShellHistoryCollector"/> — .zsh_history / .bash_history / .python_history.
///  - <see cref="MacInstallLogCollector"/> — install.log (bounded tail) + reduced-scope Gatekeeper.
///
/// All Live tier (no full-volume/FSEvents/Spotlight/Unified-Log parsing — that is phase-2b, Lab
/// tier, separately gated). macOS-only; runtime-gated (§4), never throws, returns empty on any
/// other host.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that).
/// </summary>
public sealed class MacArtifactsModule : ICollectorModule
{
    public string Id => "macos.artifacts";
    public string DisplayName => "macOS Live Artifacts";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.MacOS };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("macOS Live Artifacts");

        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile on-disk artifact (a corrupt plist, a
        // hostile SQLite file) must not discard the facts sibling sub-collectors already produced
        // — the same per-tier isolation WindowsArtifactsModule/DeletedFileRecoveryModule established.
        async Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect)
        {
            try { facts.AddRange(await collect()); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"macOS Live Artifacts: {tier} tier aborted on a malformed/hostile artifact " +
                    $"({ex.GetType().Name}) — isolated; other tiers unaffected.");
            }
        }

        // Scratch dir for the SQLite safe-open copies (knowledgeC.db/QuarantineEventsV2/TCC.db/
        // SystemPolicy) — the same ephemeral-scratch pattern BrowserArtifactsModule established:
        // never the target volume, deleted before this method returns regardless of outcome (§3).
        var scratchDir = Path.Combine(Path.GetTempPath(), "forensight-macartifacts-scratch-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratchDir);
        try
        {
            await RunTier("Persistence", () => Task.FromResult(MacPersistenceCollector.Collect(Id, context)));
            await RunTier("Execution/Usage", () => MacExecutionUsageCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
            await RunTier("TCC Privacy Grants", () => MacTccCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
            await RunTier("Recent/MRU", () => Task.FromResult(MacRecentItemsCollector.Collect(Id, context)));
            await RunTier("Shell History", () => Task.FromResult(MacShellHistoryCollector.Collect(Id, context)));
            await RunTier("Install/Gatekeeper", () => MacInstallLogCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
        }
        finally
        {
            try { Directory.Delete(scratchDir, recursive: true); }
            catch (IOException) { /* best-effort scratch cleanup; nothing here is target data */ }
            catch (UnauthorizedAccessException) { /* same */ }
        }

        context.Progress.ReportItems(facts.Count);
        return facts;
    }
}
