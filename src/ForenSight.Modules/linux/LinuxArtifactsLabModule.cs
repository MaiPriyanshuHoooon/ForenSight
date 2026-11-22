using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Lab Artifacts — Gateway #15 phase-3b (docs/gateways/filesystem-system-artifacts.md §1.3,
/// APPROVED Option B). A SEPARATE registry-visible module from <see cref="LinuxArtifactsModule"/>
/// (Live tier), mirroring the established Live-vs-Lab split precedent used twice already in this
/// suite (<c>windows.artifacts.lab</c> split from <c>windows.artifacts</c>, phase-1c;
/// <c>macos.artifacts.lab</c> split from <c>macos.artifacts</c>, phase-2b) — keeps the
/// STANDARD-vs-FULL licence-tier boundary at the module-id level.
///
///  - <see cref="JournaldCollector"/> — systemd's binary journal (<see cref="JournaldParser"/>
///    decodes the UNCOMPRESSED-object path; see that file's doc comment for the build-partial
///    triage decision).
///  - <see cref="LinuxSyslogCollector"/> — <c>/var/log/syslog</c> / <c>/var/log/messages</c>
///    (plain-text RFC3164/RFC5424 lines).
///  - <see cref="LinuxAuditCollector"/> — <c>/var/log/audit/audit.log</c> (plain-text
///    <c>type=... msg=audit(...): key=val ...</c> lines).
///
/// All three are genuinely FULL-tier (heavy/whole-log parses, not the bounded Live subset — §6.6):
/// Lab-Mode-gated the same way <c>WindowsArtifactsLabModule</c>/<c>MacArtifactsLabModule</c> are
/// (never runs on a default Live Triage pass). Linux-only; runtime-gated (§4), never throws,
/// returns empty on any other host or when Lab Mode is off.
///
/// COLLECTOR-type: emits FACTS only — no scoring/severity (§6.1; the analyzer layer owns that,
/// e.g. correlating multiple audit.log lines that share one event id, or flagging a burst of
/// failed-auth journal entries).
/// </summary>
public sealed class LinuxArtifactsLabModule : ICollectorModule
{
    // Conservative until measured: treated as a whole-volume walk.
    public ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.VolumeScan;

    public string Id => "linux.artifacts.lab";
    public string DisplayName => "Linux Artifacts (Lab)";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Linux };

    /// <summary>Collects nothing outside Lab Mode — see the guard in CollectAsync.</summary>
    public bool LabOnly => true;

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): empty set cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        // Lab-Mode gate (§6.6, same posture as WindowsArtifactsLabModule/MacArtifactsLabModule): a
        // full journald/syslog/audit.log parse is heavy and never runs in the default fast Live
        // Triage pass.
        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Linux Artifacts (Lab) was skipped. Lab Mode is off; the journald, syslog and audit.log parse runs only with --lab.");
            return Array.Empty<Fact>();
        }


        var atimeFallbacksBefore = ReadOnlyOpen.NoAtimeFallbackCount;
        var facts = new List<Fact>();

        // Isolate each sub-collector: a malformed/hostile artifact (a corrupt journal object, a
        // hostile audit.log line) must not discard facts a sibling sub-collector already produced —
        // the same per-tier isolation every other Artifacts(.lab) module in this suite establishes.
        // O1: shared helper, see ArtifactTierRunner's doc comment.
        Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect) =>
            ArtifactTierRunner.RunAsync(context, facts, Id, "Linux Lab Artifacts", tier, collect);

        await RunTier("journald", () => JournaldCollector.Collect(Id, context));
        await RunTier("syslog/messages", () => Task.FromResult(LinuxSyslogCollector.Collect(Id, context)));
        await RunTier("audit.log", () => Task.FromResult(LinuxAuditCollector.Collect(Id, context)));
        ReadOnlyOpen.RecordFallbackDisclosure(context.Footprint, Id, atimeFallbacksBefore);
        return facts;
    }
}
