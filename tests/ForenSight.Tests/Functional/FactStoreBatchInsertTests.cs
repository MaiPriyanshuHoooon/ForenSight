using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// <see cref="EphemeralFactStore.AddRange"/> wraps inserts in an explicit transaction, and Gateway #17
/// (docs/decisions/gui-live-scan-facts-grid.md §5.2) has the GUI polling the SAME single connection
/// from a DispatcherTimer thread while a scan writes. The transaction is therefore committed in
/// chunks with the gate released between them; these tests hold down that a poll can still get in,
/// and that batching stores exactly the rows a per-fact Add would have.
/// </summary>
public sealed class FactStoreBatchInsertTests
{
    private static Fact MakeFact(int i) => new(
        "windows.artifacts.lab", "File Activity Timeline", FactClassification.SystemContextMetric,
        new Dictionary<string, string?> { ["path"] = $@"C:\x\{i}.dat", ["seq"] = i.ToString() });

    [Fact]
    public void AddRange_stores_the_same_rows_in_the_same_order_as_per_fact_Add()
    {
        var facts = Enumerable.Range(0, 5_000).Select(MakeFact).ToList(); // spans several commit chunks

        using var oneByOne = new EphemeralFactStore();
        foreach (var fact in facts)
            oneByOne.Add(fact);

        using var batched = new EphemeralFactStore();
        batched.AddRange(facts);

        // Compared as serialized JSON, not as records: Fact is a record but Fields is a Dictionary,
        // so record equality falls back to reference equality on the field bag and would never match.
        static string Dump(IReadOnlyList<Fact> f) =>
            JsonSerializer.Serialize(f.ToList(), ForenSightJsonContext.Default.ListFact);

        Assert.Equal(Dump(oneByOne.All()), Dump(batched.All()));
        Assert.Equal(facts.Count, batched.All().Count);
    }

    // Previously this raced a free-running poll thread (Task.Delay(1)) against AddRange and counted
    // how many times it won — failed on ~half of full-suite runs because a saturated parallel xUnit
    // run can starve the poller for the whole ~20ms a 60k-fact AddRange takes, which proves nothing
    // about whether the gate is actually released between chunks. Driven off EphemeralFactStore's
    // AfterChunkCommitted test seam instead: it fires synchronously on the writer's own thread at
    // every chunk boundary, gate already released, so each poll gets a deterministic window on a real
    // second thread (still genuine cross-thread lock contention — Monitor isn't reentrant across
    // threads) rather than a hope the scheduler cooperates in time.
    [Fact]
    public void A_live_poll_is_served_while_AddRange_is_still_writing()
    {
        using var store = new EphemeralFactStore();
        var facts = Enumerable.Range(0, 60_000).Select(MakeFact).ToList();

        var partialCounts = new List<long>();
        var readTimedOut = false;

        store.AfterChunkCommitted = () =>
        {
            // A dedicated thread, not Task.Run: a starved thread pool under the parallel suite can delay a pool work item past 5s without the gate being held at all.
            IReadOnlyList<FactGroupCount>? counts = null;
            var reader = new Thread(() => counts = store.GroupCounts()) { IsBackground = true };
            reader.Start();
            if (reader.Join(TimeSpan.FromSeconds(5)))
                partialCounts.Add(counts!.Count > 0 ? counts[0].Count : 0);
            else
                readTimedOut = true; // gate was still held 5s after the chunk that released it committed
        };

        store.AddRange(facts);

        Assert.False(readTimedOut, "a poll from another thread blocked for 5s at a chunk boundary — the gate was not released.");
        Assert.True(partialCounts.Count > 1, $"AddRange only released the gate {partialCounts.Count} time(s) for a 60k-fact batch — it ran under one lock.");
        Assert.Contains(partialCounts, c => c > 0 && c < facts.Count);
        Assert.Equal(facts.Count, store.All().Count);
    }
}
