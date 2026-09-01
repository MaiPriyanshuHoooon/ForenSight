using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// <see cref="EphemeralFactStore.AddRange"/> wraps inserts in an explicit transaction, and Gateway #17
/// (docs/gateways/gui-live-scan-facts-grid.md §5.2) has the GUI polling the SAME single connection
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

    [Fact]
    public async Task A_live_poll_is_served_while_AddRange_is_still_writing()
    {
        using var store = new EphemeralFactStore();
        var facts = Enumerable.Range(0, 60_000).Select(MakeFact).ToList();

        var polls = 0;
        var sawPartial = false;
        using var stop = new CancellationTokenSource();

        var poller = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                var counts = store.GroupCounts(); // the cheap aggregate the live readout uses
                polls++;
                if (counts.Count > 0 && counts[0].Count < facts.Count)
                    sawPartial = true;
                await Task.Delay(1);
            }
        });

        await Task.Run(() => store.AddRange(facts));
        stop.Cancel();
        await poller;

        Assert.Equal(facts.Count, store.All().Count);
        // The poll thread must have been let in repeatedly rather than blocked until the whole
        // 60k-row batch committed — that is the starvation the chunked transaction exists to avoid.
        Assert.True(polls > 1, $"the live poll ran only {polls} time(s) during a 60k-fact AddRange.");
        Assert.True(sawPartial, "no poll ever observed a partial count — the write was not interleaved at all.");
    }
}
