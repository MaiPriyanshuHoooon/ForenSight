using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Live Artifacts — Gateway #15 phase-2a
/// (docs/decisions/filesystem-system-artifacts.md §1.2, APPROVED Option B, 2026-07-30). One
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
///  - <see cref="MacUnifiedLogCollector"/> — Gateway #25: one curated <c>log show</c> pass (user-intent events), run concurrently.
///
/// All Live tier (no full-volume/FSEvents/Spotlight parsing — that is phase-2b, Lab tier, separately gated). macOS-only; runtime-gated (§4), never throws, returns empty on any
/// other host.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that).
/// </summary>
public sealed class MacArtifactsModule : ICollectorModule
{
    public string Id => "macos.artifacts";
    public string DisplayName => "macOS Artifacts";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.MacOS };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();


        // §4.2 honest footprint disclosure: every sub-collector below (Persistence,
        // Execution/Usage, TCC, Recent/MRU, Shell History, Install/Gatekeeper) reads its
        // plists/history files/SQLite databases via a standard file API (FileStream, or
        // BrowserSqliteAcquisition's immutable/scratch-copy SQLite open) — no macOS
        // raw-volume-bypass route exists in this codebase yet (only Windows has
        // WindowsRawVolumeReader so far), the same disclosed-fallback-only posture the Linux
        // tier collectors and macos.artifacts.lab's FsEventsCollector already take. This MAY
        // touch atime on each file read. Disclosed once here for the whole module, rather than
        // per file/collector, since every sub-collector shares this identical fallback posture
        // with no exceptions.
        context.Footprint.Record(FootprintKind.Other, Id,
            "macOS Artifacts: files are read with the standard file API, which may update their access times. " +
"Files read: plists, shell-history files, *.sfl2, and the knowledgeC.db, QuarantineEventsV2, TCC.db and SystemPolicy databases.");

        // M5: Persistence/Execution-Usage/TCC/Recent-Items/Shell-History all resolve
        // SpecialFolder.UserProfile — the CURRENT user's home only. Other local accounts' home
        // directories on this host are NOT enumerated this round. Disclosed rather than silently
        // implying full-host coverage.
        // ponytail: the "right" fix is lifting RunKeysCollector's multi-profile Users-root-walk
        // pattern into a shared home-directory enumerator and looping every sub-collector over it —
        // deliberately scoped down to a disclosure this round given the number of higher-severity
        // findings in the same review pass; upgrade if multi-user coverage becomes evidentially
        // load-bearing on a real multi-account target.
        context.Footprint.Record(FootprintKind.Other, Id,
            "macOS Artifacts: only the current user's home folder was covered. This applies to Persistence, Execution Usage, TCC, Recent Items and Shell History. Other local accounts are not listed, so the output is not full-host coverage.");

        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile on-disk artifact (a corrupt plist, a
        // hostile SQLite file) must not discard the facts sibling sub-collectors already produced
        // — the same per-tier isolation WindowsArtifactsModule/DeletedFileRecoveryModule established.
        // O1: shared helper, see ArtifactTierRunner's doc comment — previously an identical local
        // closure copy-pasted across all six Gateway #15 Artifacts parent modules.
        Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect) =>
            ArtifactTierRunner.RunAsync(context, facts, Id, "macOS Live Artifacts", tier, collect);

        // Scratch dir for the SQLite safe-open copies (knowledgeC.db/QuarantineEventsV2/TCC.db/
        // SystemPolicy) — the same ephemeral-scratch pattern BrowserArtifactsModule established:
        // never the target volume, deleted before this method returns regardless of outcome (§3).
        // O1: shared lifecycle helper (ArtifactTierRunner.RunWithScratchDirAsync) rather than a
        // hand-copied create/try/finally-delete block — previously duplicated verbatim with
        // LinuxArtifactsModule's identical scratch-dir block.
        // Gateway #25 §7: started first, awaited last (in a finally, so it never outlives the module); Publish locks `facts`.
        var logTask = ArtifactTierRunner.RunAsync(context, facts, Id, "macOS Live Artifacts", "Unified Logs",
            () => MacUnifiedLogCollector.CollectAsync(Id, context, cancellationToken));

        try
        {
            await ArtifactTierRunner.RunWithScratchDirAsync(context, Id, "forensight-macartifacts-scratch", async scratchDir =>
            {
                await RunTier("Persistence", () => Task.FromResult(MacPersistenceCollector.Collect(Id, context)));
                await RunTier("Execution/Usage", () => MacExecutionUsageCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
                await RunTier("TCC Privacy Grants", () => MacTccCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
                await RunTier("Recent/MRU", () => Task.FromResult(MacRecentItemsCollector.Collect(Id, context)));
                await RunTier("Shell History", () => Task.FromResult(MacShellHistoryCollector.Collect(Id, context)));
                await RunTier("Install/Gatekeeper", () => MacInstallLogCollector.CollectAsync(Id, scratchDir, context, cancellationToken));
                List<Fact> soFar; lock (facts) soFar = facts.ToList();   // the log pass still adds rows meanwhile
                await RunTier("Application History", () => Task.FromResult(MacAppHistoryCollector.Collect(Id, context, soFar)));
            });
        }
        finally { await logTask; }
        await RunTier("AirDrop History", () => Task.FromResult(MacAirDropHistory.FromLog(Id, facts.ToList())));
        return facts;
    }
}
