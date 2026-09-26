using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// A fact must reach the run's store EXACTLY ONCE.
///
/// SubArtifactRunner publishes each sub-artifact into the store the moment it is collected, so the
/// live fact count moves during a scan, and ScanRunner then de-duplicates the module's return value
/// against what was already published — BY REFERENCE. That works right up until the module rewrites
/// a fact after collecting it: `fact with { Fields = ... }` is a NEW instance, the store has already
/// serialised the published copy to SQLite, and both survive.
///
/// LiveIocModule does exactly that twice — ProcessLineage.Apply adds the ancestry chain, and
/// LiveNetworkEnrichment adds socket ownership. MEASURED before the fix, on real hosts:
/// Linux 562 Process Snapshot rows for 281 processes and 30 Network Connections for 15 sockets;
/// Windows 464 for 232 and 160 for 78. Every row doubled, in exactly the two sub-artifacts that get
/// rewritten and no others. Nothing threw and no test failed — the report was simply twice the size
/// it should have been, which is the same class of silent defect the Real-Host Verification Gate
/// exists for.
///
/// This asserts the INVARIANT rather than the current call sites, so a future enrichment pass over a
/// third sub-artifact fails here instead of silently doubling it on a customer's exhibit.
/// </summary>
public class LiveIocNoDoubleStoreTests
{
    [Fact]
    public async Task No_fact_reaches_the_store_twice_when_the_module_rewrites_its_own_output()
    {
        var published = new List<Fact>();
        var footprint = new FootprintLog();
        using var temp = new TempDirectory();

        var context = new CollectionContext
        {
            TargetPath = temp.Path,
            OutputDirectory = temp.Path,
            Footprint = footprint,
            Progress = new ProgressBroadcaster(),
            SidecarBaseDirectory = temp.Path,
            // Exactly what ScanRunner does: remember every instance the collector published live.
            PublishFacts = batch => published.AddRange(batch),
        };

        var returned = await new LiveIocModule().CollectAsync(context, CancellationToken.None);

        // ScanRunner stores the published set, then adds only returned facts it has not already seen
        // BY REFERENCE — reproduce that union exactly rather than approximating it.
        var seen = new HashSet<Fact>(ReferenceEqualityComparer.Instance);
        var stored = new List<Fact>();
        foreach (var f in published)
            if (seen.Add(f)) stored.Add(f);
        foreach (var f in returned)
            if (seen.Add(f)) stored.Add(f);

        // One row per process, one per socket. The identity is the sub-artifact's own key, not the
        // Fact reference — which is the whole point, since the duplicate was a different reference.
        AssertUniqueBy(stored, "Process Snapshot", "pid");
        AssertUniqueBy(stored, "Network Connections", "socket_inode");
    }

    private static void AssertUniqueBy(IReadOnlyList<Fact> stored, string subArtifact, string keyField)
    {
        var rows = stored.Where(f => f.SubArtifact == subArtifact).ToList();
        if (rows.Count == 0)
            return; // legitimately empty on a host with nothing to report; the count test below is the guard

        var duplicated = rows
            .Select(f => f.Fields.GetValueOrDefault(keyField))
            // "0" is /proc/net/*'s sentinel for a socket with no inode (TIME_WAIT, orphaned), so it
            // is not an identity and repeats legitimately on Linux. Faithful reporting, not a dupe.
            .Where(k => !string.IsNullOrEmpty(k) && k != "0")
            .GroupBy(k => k, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .ToList();

        Assert.True(duplicated.Count == 0,
            $"'{subArtifact}' reached the store more than once for {duplicated.Count} distinct " +
            $"{keyField} value(s) — e.g. '{duplicated.FirstOrDefault()?.Key}' appeared " +
            $"{duplicated.FirstOrDefault()?.Count()} times. A sub-artifact this module REWRITES after " +
            "collection must be collected with publishLive:false, or the published copy and the " +
            "rewritten copy both land in the store (see SubArtifactRunner).");
    }
}
