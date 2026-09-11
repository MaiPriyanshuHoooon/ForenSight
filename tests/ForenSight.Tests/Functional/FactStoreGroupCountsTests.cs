using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// GroupCounts feeds the live-scan activity list, which polls it every 400ms while a scan is still
/// inserting. It used to be a GROUP BY over the whole table — measured at 1,408ms on 1.5M facts,
/// holding the same gate the collectors insert through — so it is now tallied on the write path.
/// These pin the behaviour that change had to preserve: exact counts, and first-appearance order.
/// </summary>
public sealed class FactStoreGroupCountsTests
{
    private static Fact F(string module, string sub) =>
        new(module, sub, FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["k"] = "v" });

    [Fact]
    public void Counts_every_fact_across_both_insert_paths()
    {
        using var store = new EphemeralFactStore();
        store.Add(F("m1", "A"));
        store.AddRange(new[] { F("m1", "A"), F("m1", "B"), F("m2", "A") });
        store.Add(F("m2", "A"));

        var byKey = store.GroupCounts().ToDictionary(g => (g.ModuleId, g.SubArtifact), g => g.Count);
        Assert.Equal(2, byKey[("m1", "A")]);
        Assert.Equal(1, byKey[("m1", "B")]);
        Assert.Equal(2, byKey[("m2", "A")]);
        Assert.Equal(5, byKey.Values.Sum());
    }

    // The activity list must grow downward as new sub-artifacts appear. If groups reordered every
    // tick the operator's eye would lose the row it was reading.
    [Fact]
    public void Groups_stay_in_first_appearance_order_as_later_groups_outgrow_earlier_ones()
    {
        using var store = new EphemeralFactStore();
        store.Add(F("m1", "First"));
        store.Add(F("m1", "Second"));
        store.AddRange(Enumerable.Range(0, 50).Select(_ => F("m1", "Second")));
        store.Add(F("m1", "Third"));

        Assert.Equal(new[] { "First", "Second", "Third" }, store.GroupCounts().Select(g => g.SubArtifact));
    }

    [Fact]
    public void An_empty_store_reports_no_groups() =>
        Assert.Empty(new EphemeralFactStore().GroupCounts());

    // The counts must agree with what the table actually holds — the whole risk of moving off a
    // GROUP BY is the tally drifting from the rows.
    [Fact]
    public void Counts_agree_with_the_stored_rows()
    {
        using var store = new EphemeralFactStore();
        var rnd = new Random(11);
        var subs = new[] { "A", "B", "C", "D" };
        var expected = new Dictionary<string, long>();
        var batch = new List<Fact>();
        for (var i = 0; i < 5_000; i++)
        {
            var sub = subs[rnd.Next(subs.Length)];
            expected[sub] = expected.GetValueOrDefault(sub) + 1;
            batch.Add(F("m", sub));
        }
        store.AddRange(batch);

        foreach (var g in store.GroupCounts())
            Assert.Equal(expected[g.SubArtifact], g.Count);
        Assert.Equal(store.All().Count, store.GroupCounts().Sum(g => g.Count));
    }
}
