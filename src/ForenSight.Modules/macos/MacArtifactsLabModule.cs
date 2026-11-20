using ForenSight.Core;
using ForenSight.Modules.Common;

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
///  - <see cref="MacSpotlightCollector"/> — Gateway #22 (docs/gateways/spotlight-store.md):
///    <c>.Spotlight-V100/Store-V2/&lt;uuid&gt;/{store.db,.store.db}</c>, Apple's per-file metadata
///    index (filenames, content types, <c>kMDItemWhereFroms</c> download provenance, dates) — a
///    hand-rolled parser (header/block-walk/LZ4/attribute-and-category-table/record framing), since
///    the format has no official vendor spec. Built and verified against real bytes on this dev
///    host; see the class's own doc comment for exactly what's proven vs. still degraded.
///
/// Unified Logs: a curated user-intent subset is collected by the Live tier of <c>macos.artifacts</c> (Gateway #25,
/// docs/gateways/macos-unified-logs.md); a full tracev3 parse (dead-box images) remains not built here.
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
    // Conservative until measured: treated as a whole-volume walk.
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.VolumeScan;

    public string Id => "macos.artifacts.lab";
    public string DisplayName => "macOS Artefacts (Lab)";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.MacOS };

    /// <summary>Collects nothing outside Lab Mode — see the guard in CollectAsync.</summary>
    public bool LabOnly => true;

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


        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile artifact must not discard facts a
        // sibling sub-collector already produced — the same per-tier isolation
        // WindowsArtifactsLabModule/MacArtifactsModule already establish for this codebase.
        // O1: shared helper, see ArtifactTierRunner's doc comment.
        Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect) =>
            ArtifactTierRunner.RunAsync(context, facts, Id, "macOS Lab Artifacts", tier, collect);

        // Gateway #25 §9: started first, awaited last (in a finally, so it never outlives the module); Publish locks `facts`.
        var logTask = ArtifactTierRunner.RunAsync(context, facts, Id, "macOS Lab Artifacts", "Unified Logs (Lab)",
            () => MacUnifiedLogCollector.CollectLabAsync(Id, context, cancellationToken));

        try
        {
            await RunTier("FSEvents", () => FsEventsCollector.Collect(Id, context));
            await RunTier("Spotlight", () => MacSpotlightCollector.Collect(Id, context));
        }
        finally { await logTask; }
        return facts;
    }
}
