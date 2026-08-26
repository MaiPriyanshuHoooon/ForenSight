using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The File Category module's post-walk intelligence stage. The catalog walk answers "what is
/// installed"; this stage answers "what was done with it" by reading each matched application's
/// own state store — the torrent client's resume data, the cloud client's account config, the
/// container tool's mounted-volume list.
///
/// Layered AFTER the walk exactly like <see cref="EncryptionFileTriage"/> and
/// <see cref="FileHashProvider"/> already are: it consumes the walk's facts, appends new ones,
/// and never mutates them. Each enricher runs inside <see cref="SubArtifactRunner"/>, so a
/// malformed suspect-controlled store can only cost its own sub-artifact, never the walk.
/// </summary>
internal static class CategoryIntelligence
{
    public static async Task<IReadOnlyList<Fact>> RunAsync(
        string moduleId,
        IReadOnlyList<Fact> walkFacts,
        CollectionContext context,
        CancellationToken ct)
    {
        var facts = new List<Fact>();

        // Each enricher resolves its own store locations under the real home directories rather
        // than keying off which catalog rule happened to match: a client whose application bundle
        // was deleted still leaves its resume/config store behind, and that residue is the point.
        await SubArtifactRunner.RunAsync(moduleId, context, facts, TorrentResumeCollector.SubArtifact,
            () => Task.FromResult(TorrentResumeCollector.Collect(moduleId, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, CloudSyncCollector.AccountSubArtifact,
            () => Task.FromResult(CloudSyncCollector.Collect(moduleId, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, AntiForensicsCollector.ContainerHistorySubArtifact,
            () => Task.FromResult(AntiForensicsCollector.Collect(moduleId, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, TorStateCollector.SubArtifact,
            () => Task.FromResult(TorStateCollector.Collect(moduleId, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, VpnConfigCollector.SubArtifact,
            () => Task.FromResult(VpnConfigCollector.Collect(moduleId, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, VirtualMachineCollector.InventorySubArtifact,
            () => Task.FromResult(VirtualMachineCollector.Collect(moduleId, walkFacts, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, GamingAccountCollector.SubArtifact,
            () => Task.FromResult(GamingAccountCollector.Collect(moduleId, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, MessagingStoreCollector.SubArtifact,
            () => Task.FromResult(MessagingStoreCollector.Collect(moduleId, context)), ct);

        return facts;
    }
}
