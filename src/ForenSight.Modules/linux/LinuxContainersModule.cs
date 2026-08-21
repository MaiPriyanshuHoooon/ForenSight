using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

// Gateway #21 Live tier: container metadata (Docker + podman rootful/rootless), log tails,
// podman upper-layer inventory (paths+sizes, no content read), volume inventory.
public sealed class LinuxContainersModule : ICollectorModule
{
    public string Id => "linux.containers";
    public string DisplayName => "Containers";

    public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("Containers");

        var facts = new List<Fact>();
        Task RunTier(string tier, Func<Task<IReadOnlyList<Fact>>> collect) =>
            ArtifactTierRunner.RunAsync(context, facts, Id, "Containers", tier, collect);

        var dockerRoot = LinuxContainerPaths.ResolveDockerRoot(Id, context);
        var podmanRootfulRoot = LinuxContainerPaths.ResolvePodmanRootfulRoot(Id, context);
        var homes = BrowserHomes.ResolveHomeDirectories(Id, context);
        var podmanRootlessRoots = homes.Select(h => (Home: h, Root: LinuxContainerPaths.ResolvePodmanRootlessRoot(h, Id, context))).ToList();

        var dockerFound = LinuxDockerCollector.RootExists(dockerRoot);
        var podmanRootfulFound = LinuxPodmanCollector.RootExists(podmanRootfulRoot);
        var podmanRootlessFound = podmanRootlessRoots.Where(r => LinuxPodmanCollector.RootExists(r.Root)).ToList();

        if (!dockerFound && !podmanRootfulFound && podmanRootlessFound.Count == 0)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Containers: no container runtime found — none of the Docker/podman storage roots resolved " +
                $"to an existing directory (checked '{dockerRoot}', '{podmanRootfulRoot}'" +
                (podmanRootlessRoots.Count > 0 ? $", and rootless podman under {podmanRootlessRoots.Count} user home(s)" : "") +
                "). One clean disclosure rather than several silent empties.");
            return Array.Empty<Fact>();
        }

        if (dockerFound)
            await RunTier("Docker", () => Task.FromResult(LinuxDockerCollector.CollectLive(Id, dockerRoot, context)));

        // Podman's db.sql (running/exit-code state) needs a scratch dir for its WAL-mode safe-open copy.
        await ArtifactTierRunner.RunWithScratchDirAsync(context, Id, "forensight-linuxcontainers-scratch", async scratchDir =>
        {
            if (podmanRootfulFound)
                await RunTier("Podman (rootful)",
                    () => LinuxPodmanCollector.CollectLiveAsync(Id, podmanRootfulRoot, rootless: false, scratchDir, context, cancellationToken));

            foreach (var (home, root) in podmanRootlessFound)
                await RunTier($"Podman (rootless, {Path.GetFileName(home)})",
                    () => LinuxPodmanCollector.CollectLiveAsync(Id, root, rootless: true, scratchDir, context, cancellationToken));
        });

        foreach (var home in homes)
        {
            var cred = LinuxDockerCollector.CollectRegistryCreds(Id, home, context);
            if (cred is not null)
                facts.Add(cred);
        }

        context.Progress.ReportItems(facts.Count);
        return facts;
    }
}
