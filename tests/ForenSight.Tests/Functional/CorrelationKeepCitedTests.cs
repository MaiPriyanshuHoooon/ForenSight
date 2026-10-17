using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway correlation-engine §3.8: a row a finding cites survives DropSystemNoise and ReportBudget; an uncited noise row does not.</summary>
public sealed class CorrelationKeepCitedTests
{
    private static readonly DateTime T0 = new(2026, 10, 1, 10, 0, 0, DateTimeKind.Utc);

    private static Fact Uncited(string path) =>
        Stamp(Art("Amcache", ("path", path), ("key_last_write_utc", "2026-10-01T00:00:00Z")));

    [Fact]
    public void A_noise_stamped_row_cited_through_an_identity_link_survives_the_drop_and_an_uncited_one_does_not()
    {
        var chain = AcctChain("svc_backup", 1002, T0);
        chain[1] = Stamp(chain[1]);   // supporting step, stamped as noise
        var stray = Uncited(@"C:\Windows\System32\neutral_stray.dll");
        var after = Run(chain.Append(stray));

        var citedRow = after.Single(f => f.SubArtifact == "Account Changes" && f.Fields["event_id"] == "4732");
        Assert.True(ReportBudget.IsCited(citedRow));
        Assert.False(ReportBudget.IsCited(after.Single(f => f.Fields.GetValueOrDefault("path") == @"C:\Windows\System32\neutral_stray.dll")));

        var kept = ScanRunner.DropSystemNoise(after.ToList(), new FootprintLog());
        Assert.Contains(kept, f => f.SubArtifact == "Account Changes" && f.Fields["event_id"] == "4732");
        Assert.DoesNotContain(kept, f => f.Fields.GetValueOrDefault("path") == @"C:\Windows\System32\neutral_stray.dll");
        Assert.Single(Findings(kept, "COR-ACCTABUSE-01"));
    }

    [Fact]
    public void Dropping_noise_never_removes_a_correlation_fact()
    {
        var kept = ScanRunner.DropSystemNoise(Run(Scenario()).ToList(), new FootprintLog());
        Assert.NotEmpty(Findings(kept));
        Assert.NotEmpty(Activity(kept));
        Assert.NotNull(Coverage(kept));
    }

    [Fact]
    public void The_report_budget_keeps_a_cited_low_row_over_the_cap_and_sheds_uncited_noise_first()
    {
        var plain = Enumerable.Range(0, 6).Select(i => Art("Amcache", ("path", $@"C:\Users\raj\Downloads\plain_{i}.exe"))).ToList();
        var cited = Art("Amcache", ("path", @"C:\Users\raj\Downloads\cited_one.exe"), (ReportBudget.FindingRefsField, "COR-CHAIN-01#1"));
        var noise = Uncited(@"C:\Users\raj\Downloads\noise_one.exe");
        var facts = new List<Fact>(plain) { noise, cited };   // the cited row is last: arrival order must not save it

        var (carried, _) = ReportBudget.Apply(facts, perSubArtifactCap: 3);
        Assert.Equal(3, carried.Count);
        Assert.Contains(carried, f => ReferenceEquals(f, cited));
        Assert.DoesNotContain(carried, f => ReferenceEquals(f, noise));
    }
}
