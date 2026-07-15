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
    private static Fact MakeFact(string subArtifact = "USB Device History") => new(
        ModuleId: "crossplatform.osmetrics",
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
}
