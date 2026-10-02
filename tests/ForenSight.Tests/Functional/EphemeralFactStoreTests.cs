using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// EphemeralFactStore is the run-scoped, in-memory-only sink every collector writes into
/// (Planning.md §3 "ephemeral state only"). These tests prove the round-trip is lossless
/// and that disposing a store actually destroys its backing ":memory:" database rather than
/// leaking into some accidentally-shared connection.
/// </summary>
public sealed class EphemeralFactStoreTests
{
    private static Fact MakeFact(string subArtifact = "USB Device History", string moduleId = "crossplatform.osmetrics") => new(
        ModuleId: moduleId,
        SubArtifact: subArtifact,
        Classification: FactClassification.SystemContextMetric,
        Fields: new Dictionary<string, string?>
        {
            ["vendor_id"] = "0x05ac",
            ["serial_num"] = "SYNTH-0001",
            ["note"] = null, // null values must round-trip too
        });

    [Fact]
    public void Add_then_All_returns_facts_in_insertion_order_with_fields_intact()
    {
        using var store = new EphemeralFactStore();
        var first = MakeFact("USB Device History");
        var second = MakeFact("Installed Applications");

        store.Add(first);
        store.Add(second);

        var all = store.All();

        Assert.Equal(2, all.Count);
        Assert.Equal(first.SubArtifact, all[0].SubArtifact);
        Assert.Equal(second.SubArtifact, all[1].SubArtifact);
        Assert.Equal(first.ModuleId, all[0].ModuleId);
        Assert.Equal(FactClassification.SystemContextMetric, all[0].Classification);
        Assert.Equal("0x05ac", all[0].Fields["vendor_id"]);
        Assert.Equal("SYNTH-0001", all[0].Fields["serial_num"]);
        Assert.Null(all[0].Fields["note"]);
    }

    [Fact]
    public void All_keeps_insertion_order_and_values_across_parallel_deserialise_chunks()
    {
        using var store = new EphemeralFactStore();
        const int n = 40_000; // spans several 16,384-row chunks plus a partial tail
        store.AddRange(Enumerable.Range(0, n).Select(i => new Fact(
            "m" + (i % 7), "s" + i, i % 5 == 0 ? FactClassification.ThreatAnomaly : FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["i"] = i.ToString(), ["n"] = i % 3 == 0 ? null : "x" },
            i % 5 == 0 ? Severity.High : null)));

        var all = store.All();

        Assert.Equal(n, all.Count);
        for (var i = 0; i < n; i++)
        {
            Assert.Equal("s" + i, all[i].SubArtifact);
            Assert.Equal(i.ToString(), all[i].Fields["i"]);
            Assert.Equal(i % 3 == 0 ? null : "x", all[i].Fields["n"]);
            Assert.Equal(i % 5 == 0 ? Severity.High : null, all[i].Severity);
        }
    }

    [Fact]
    public void All_on_a_fresh_store_is_empty()
    {
        using var store = new EphemeralFactStore();
        Assert.Empty(store.All());
    }

    [Fact]
    public void Disposed_store_cannot_be_queried_or_written_to()
    {
        var store = new EphemeralFactStore();
        store.Add(MakeFact());
        store.Dispose();

        // The in-memory SQLite DB is destroyed the moment the sole connection closes
        // (class doc: "a Data Source=:memory: database exists only while at least one
        // connection is open"). Post-dispose use must fail loudly, not silently succeed
        // against a resurrected/shared database.
        Assert.ThrowsAny<Exception>(() => store.All());
        Assert.ThrowsAny<Exception>(() => store.Add(MakeFact()));
    }

    [Fact]
    public async Task Dispose_racing_a_concurrent_writer_and_reader_never_deadlocks()
    {
        // Gateway #17: LiveScanViewModel.Shutdown() (fired on GUI window close) now cancels the
        // in-flight scan before disposing its caller-supplied store, but that cancellation is
        // cooperative, not immediate — so ScanRunner's background Task can still be calling
        // Add()/All() on this exact instance when Dispose() lands. The single _gate lock rules out
        // corrupting an in-progress statement, but a lock alone doesn't rule out a hang: this proves
        // Dispose() racing live traffic always completes (and the racers fail cleanly) rather than
        // parking a thread forever — a hung scan thread is its own kind of footprint concern (the
        // tool must terminate cleanly, never leave orphaned work running silently).
        var store = new EphemeralFactStore();
        var stop = 0;

        var writer = Task.Run(() =>
        {
            for (var i = 0; i < 5_000 && Volatile.Read(ref stop) == 0; i++)
            {
                try { store.Add(MakeFact("Fact " + i)); }
                catch { Volatile.Write(ref stop, 1); }
            }
        });
        var reader = Task.Run(() =>
        {
            for (var i = 0; i < 5_000 && Volatile.Read(ref stop) == 0; i++)
            {
                try { store.All(); }
                catch { Volatile.Write(ref stop, 1); }
            }
        });

        await Task.Delay(5); // give both racers a head start before the dispose lands mid-flight
        store.Dispose();
        Volatile.Write(ref stop, 1);

        var both = Task.WhenAll(writer, reader);
        var winner = await Task.WhenAny(both, Task.Delay(TimeSpan.FromSeconds(10)));
        Assert.Same(both, winner); // the delay task winning would mean a racer hung instead of failing cleanly
    }

    [Fact]
    public void Disposing_one_store_does_not_leak_facts_into_a_new_store()
    {
        // Guards against the specific bug class of accidentally using a shared-cache
        // connection string (e.g. "Data Source=file::memory:?cache=shared"), which would
        // let facts from one scan run bleed into the next — a real forensic-integrity
        // hazard (cross-case contamination), not just a style nit.
        using (var first = new EphemeralFactStore())
        {
            first.Add(MakeFact());
            Assert.Single(first.All());
        }

        using var second = new EphemeralFactStore();
        Assert.Empty(second.All());
    }

    [Fact]
    public void GroupCounts_on_a_fresh_store_is_empty()
    {
        using var store = new EphemeralFactStore();
        Assert.Empty(store.GroupCounts());
    }

    [Fact]
    public void GroupCounts_returns_correct_counts_per_module_and_subartifact_pair()
    {
        using var store = new EphemeralFactStore();
        store.Add(MakeFact("USB Device History", "crossplatform.osmetrics"));
        store.Add(MakeFact("USB Device History", "crossplatform.osmetrics"));
        store.Add(MakeFact("Installed Applications", "crossplatform.osmetrics"));
        store.Add(MakeFact("Browser History", "crossplatform.browser"));

        var groups = store.GroupCounts().ToDictionary(g => (g.ModuleId, g.SubArtifact), g => g.Count);

        Assert.Equal(3, groups.Count);
        Assert.Equal(2, groups[("crossplatform.osmetrics", "USB Device History")]);
        Assert.Equal(1, groups[("crossplatform.osmetrics", "Installed Applications")]);
        Assert.Equal(1, groups[("crossplatform.browser", "Browser History")]);
    }

    [Fact]
    public void GroupCounts_orders_by_first_appearance_not_by_count()
    {
        // The pair that first appeared earlier must sort first, even though it ends up with
        // fewer facts than a pair that started later — this is what keeps the live "currently
        // scanning X" readout from reshuffling as counts change (class doc on GroupCounts).
        using var store = new EphemeralFactStore();
        store.Add(MakeFact("First Seen", "crossplatform.osmetrics")); // appears first, ends with count 1
        store.Add(MakeFact("Second Seen", "crossplatform.browser"));  // appears second, ends with count 3
        store.Add(MakeFact("Second Seen", "crossplatform.browser"));
        store.Add(MakeFact("Second Seen", "crossplatform.browser"));

        var groups = store.GroupCounts();

        Assert.Equal(2, groups.Count);
        Assert.Equal("First Seen", groups[0].SubArtifact);
        Assert.Equal(1, groups[0].Count);
        Assert.Equal("Second Seen", groups[1].SubArtifact);
        Assert.Equal(3, groups[1].Count);
    }

    [Fact]
    public async Task GroupCounts_is_safe_to_call_while_facts_are_still_being_added()
    {
        // Mirrors Store_survives_concurrent_read_while_write in ScanRunnerStoreHandoffTests, but
        // exercises GroupCounts specifically — the method exists precisely so the GUI can poll it
        // on a timer while ScanRunner's loop is still calling Add() (class doc on GroupCounts).
        using var store = new EphemeralFactStore();
        var writerDone = false;
        var errors = 0;

        var writer = Task.Run(() =>
        {
            for (var i = 0; i < 2_000; i++)
                store.Add(MakeFact("Fact " + (i % 5), "test.writer"));
            Volatile.Write(ref writerDone, true);
        });

        var reader = Task.Run(() =>
        {
            var lastTotal = 0L;
            while (!Volatile.Read(ref writerDone))
            {
                try
                {
                    var total = store.GroupCounts().Sum(g => g.Count);
                    if (total < lastTotal)
                        Interlocked.Increment(ref errors);
                    lastTotal = total;
                }
                catch
                {
                    Interlocked.Increment(ref errors);
                }
            }
        });

        await Task.WhenAll(writer, reader);
        Assert.Equal(0, errors);
        Assert.Equal(2_000, store.GroupCounts().Sum(g => g.Count));
    }
}
