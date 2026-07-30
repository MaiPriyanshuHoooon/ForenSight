using ForenSight.Core;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Lab Artifacts — Gateway #15 phase-2b (docs/gateways/filesystem-system-artifacts.md
/// §1.2, APPROVED Option B). A SEPARATE registry-visible module from <see cref="MacArtifactsModule"/>
/// (Live tier), mirroring the established Live-vs-Lab split precedent already used twice in this
/// suite (<c>crossplatform.carving</c> split from <c>crossplatform.deletedfiles</c>, Gateway
/// #11/#12; <c>windows.artifacts.lab</c> split from <c>windows.artifacts</c>, Gateway #15
/// phase-1c) rather than a Lab-gated tier bolted onto the Live module — keeps the
/// STANDARD-vs-FULL licence-tier boundary at the module-id level.
///
///  - <see cref="FsEventsCollector"/> — <c>/.fseventsd/*</c>, a coarse per-volume filesystem
///    change timeline (DLS1/DLS2 page format) that survives file deletion.
///
/// ponytail: Spotlight (<c>.spotlight-V100/store.db</c>) and Unified Logs
/// (<c>/var/db/diagnostics/*.tracev3</c>) are deliberately NOT included this round — same posture
/// as EVTX's deferral in <c>WindowsArtifactsLabModule</c> (phase-1c). Both were investigated
/// (docs/gateways/filesystem-system-artifacts.md §7 "Phase-2b notes") and found to be Apple's own
/// proprietary, largely-unreverse-engineered-in-any-official-spec formats — Spotlight's store
/// format has no public documentation beyond a handful of independent research blogs/tools and is
/// fragile/version-dependent; Unified Logs' <c>tracev3</c> is chunked, LZ4-compressed, AND
/// cross-referenced against separate <c>uuidtext</c>/<c>dsc</c> string-cache files whose own
/// layout changes across macOS versions (e.g. Monterey) — a materially bigger and riskier lift
/// than FSEvents, comparable to or exceeding EVTX's binary-XML complexity. No offline-mirrorable
/// library exists for either (checked <c>/Users/priyanshu/nuget-offline</c> — nothing FSEvents/
/// Spotlight/Unified-Log-related is there, unsurprising since the reference implementations are
/// all Python/Rust DFIR tools, not NuGet packages, and this codebase does not shell out to
/// external interpreters). Upgrade path: a future, SEPARATELY gated Gateway review once either an
/// offline-mirrorable library is found or a hand-rolled parser for one of these is scoped on its
/// own (Unified Logs being the far larger of the two remaining lifts).
///
/// FSEvents is genuinely FULL-tier (a heavy/whole-artifact-directory parse, not the bounded Live
/// subset — §6.6): Lab-Mode-gated the same way <c>WindowsArtifactsLabModule</c>/<c>CarvingModule</c>
/// are (never runs on a default Live Triage pass). macOS-only; runtime-gated (§4), never throws,
/// returns empty on any other host or when Lab Mode is off.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that,
/// e.g. deciding whether a burst of FSEvents "Removed" events for a since-vanished path matters).
/// </summary>
public sealed class MacArtifactsLabModule : ICollectorModule
{
    public string Id => "macos.artifacts.lab";
    public string DisplayName => "macOS Lab Artifacts";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.MacOS };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        // Lab-Mode gate (§6.6, same posture as WindowsArtifactsLabModule/CarvingModule): a full
        // FSEvents directory parse is heavy and never runs in the default fast Live Triage pass.
        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "macOS Lab Artifacts: skipped — Lab Mode is off. The FSEvents directory parse is a " +
                "Lab-tier deep-parse pass (--lab), never the default triage path.");
            return Array.Empty<Fact>();
        }

        context.Progress.SetPhase("macOS Lab Artifacts");

        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile artifact must not discard facts a
        // sibling sub-collector already produced — the same per-tier isolation
        // WindowsArtifactsLabModule/MacArtifactsModule already establish for this codebase.
        // (Only one sub-collector today; kept for the same reason WindowsArtifactsLabModule kept
        // it with two — this is where a future Spotlight/Unified-Logs tier would slot in.)
        async Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect)
        {
            try { facts.AddRange(await collect()); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"macOS Lab Artifacts: {tier} tier aborted on a malformed/hostile artifact " +
                    $"({ex.GetType().Name}) — isolated; other tiers unaffected.");
            }
        }

        await RunTier("FSEvents", () => FsEventsCollector.Collect(Id, context));

        context.Progress.ReportItems(facts.Count);
        return facts;
    }
}
