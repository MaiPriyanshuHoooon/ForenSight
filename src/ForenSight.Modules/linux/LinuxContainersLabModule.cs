using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

// Gateway #21 Lab tier: full podman layer walk (lower + upper), whiteout deletion facts, full
// logs, hashing. Live already emits container identity/upper-layer inventory — not re-emitted here.
public sealed class LinuxContainersLabModule : ICollectorModule
{
    public string Id => "linux.containers.lab";
    public string DisplayName => "Containers Lab";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Linux };

    public bool LabOnly => true;

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Containers Lab: skipped — Lab Mode is off. The full lower+upper layer walk, whiteout " +
                "detection, full log parse and layer/volume hashing are a Lab-tier deep-parse pass (--lab), " +
                "never the default triage path.");
            return Array.Empty<Fact>();
        }

        context.Progress.SetPhase("Containers Lab");

        var facts = new List<Fact>();
        Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect) =>
            ArtifactTierRunner.RunAsync(context, facts, Id, "Containers Lab", tier, collect);

        var dockerRoot = LinuxContainerPaths.ResolveDockerRoot(Id, context);
        if (LinuxDockerCollector.RootExists(dockerRoot))
            await RunTier("Docker (full logs)", () => Task.FromResult(LinuxDockerCollector.CollectLabLogs(Id, dockerRoot, context)));

        var podmanRootfulRoot = LinuxContainerPaths.ResolvePodmanRootfulRoot(Id, context);
        if (LinuxPodmanCollector.RootExists(podmanRootfulRoot))
            await RunTier("Podman (rootful, full layers)", () => LinuxPodmanLabCollector.CollectAsync(Id, podmanRootfulRoot, context, cancellationToken));

        foreach (var home in BrowserHomes.ResolveHomeDirectories(Id, context))
        {
            var root = LinuxContainerPaths.ResolvePodmanRootlessRoot(home, Id, context);
            if (!LinuxPodmanCollector.RootExists(root)) continue;
            await RunTier($"Podman (rootless, {Path.GetFileName(home)}, full layers)",
                () => LinuxPodmanLabCollector.CollectAsync(Id, root, context, cancellationToken));
        }

        context.Progress.ReportItems(facts.Count);
        return facts;
    }
}
