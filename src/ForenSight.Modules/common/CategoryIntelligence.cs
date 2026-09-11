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

    /// <summary>
    /// The catalog walk and this stage both write into some of the SAME sub-artifact names — the
    /// walk records the Dropbox folder and the iCloud Drive container it found on disk, and this
    /// stage adds the account configured in each client plus a cloud-only file census, all under
    /// "Cloud-Sync". Three genuinely different record shapes in one table means most columns sit
    /// blank on most rows, which is the same complaint the firewall's state-vs-allowed-app table
    /// produced.
    ///
    /// The report splits a sub-artifact into per-shape panels on <c>record_type</c>, and it requires
    /// EVERY fact in that sub-artifact to carry one — one unstamped row collapses the whole
    /// sub-artifact back to a single table. So this stamps the generic walk rows wherever a
    /// sub-artifact ended up mixed, using ANY fact carrying <c>record_type</c> as the signal —
    /// checked against the COMPLETE final fact set (every appended stage, however late) rather than
    /// a snapshot passed in at one call site, so a set appended after this call is still counted.
    /// A sub-artifact no stage ever stamped keeps its facts exactly as the walk emitted them and
    /// gains no constant column (§4C).
    ///
    /// Every fact the input list already contains is still present in the output, at the same
    /// position, either unchanged or replaced with an equivalent clone that carries the stamp —
    /// this never drops or merges a fact.
    ///
    /// KNOWN LIMITATION (pre-existing, not introduced here): a walk fact the engine already
    /// live-published via <c>context.PublishFacts</c> (for the on-screen progress counter, before
    /// this stage ever runs) keeps its original unstamped copy in the run's store alongside this
    /// stamped clone — ScanRunner's live-publish dedup is by object REFERENCE, and a clone is a new
    /// reference. Verified reproducing identically with the already-shipped labelling code, so this
    /// is not a regression from this change; fixing it needs FileCategoryEngine/ScanRunner's
    /// live-publish timing changed, both outside this file's scope.
    /// </summary>
    public static IReadOnlyList<Fact> EnsureConsistentRecordTypePerSubArtifact(IReadOnlyList<Fact> allFacts)
    {
        var mixed = allFacts.Where(f => f.Fields.ContainsKey("record_type")).Select(f => f.SubArtifact)
            .ToHashSet(StringComparer.Ordinal);
        if (mixed.Count == 0)
            return allFacts;

        return allFacts
            .Select(f => !mixed.Contains(f.SubArtifact) || f.Fields.ContainsKey("record_type")
                ? f
                : f with { Fields = new Dictionary<string, string?>(f.Fields) { ["record_type"] = "installed item" } })
            .ToList();
    }
}
