using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>P1 smoke checks for the correlation engine: Account abuse fires on a SID chain, stays quiet on OOBE, and is order-free.</summary>
public sealed class CorrelationEngineSmokeTests
{
    private const string Dom = "S-1-5-21-111-222-333";

    private static Fact Ev(string sub, string id, string time, params (string K, string V)[] f)
    {
        var d = new Dictionary<string, string?> { ["event_id"] = id, ["time_created_utc"] = time };
        foreach (var (k, v) in f) d[k] = v;
        return new Fact("windows.eventlogs.lab", sub, FactClassification.SystemContextMetric, d);
    }

    private static List<Fact> Chain(string creatorSid) => new()
    {
        Ev("Account Changes", "4720", "2026-10-01T10:00:00Z", ("data_TargetSid", $"{Dom}-1002"), ("data_TargetUserName", "svc_backup"), ("data_SubjectUserSid", creatorSid)),
        Ev("Account Changes", "4732", "2026-10-01T10:01:00Z", ("data_MemberSid", $"{Dom}-1002"), ("data_TargetSid", "S-1-5-32-544"), ("data_SubjectUserSid", creatorSid)),
        Ev("Logon Events", "4624", "2026-10-01T10:05:00Z", ("data_TargetUserSid", $"{Dom}-1002"), ("data_TargetUserName", "svc_backup"), ("data_LogonType", "10")),
    };

    private static List<Fact> Findings(IEnumerable<Fact> facts) =>
        CorrelationEngine.Apply(facts.ToList(), "/nonexistent", new FootprintLog())
            .Where(f => f.SubArtifact == "Correlated Finding" && f.Fields["rule_id"] == "COR-ACCTABUSE-01").ToList();

    [Fact]
    public void Account_abuse_is_high_when_every_link_is_a_sid_and_cites_its_rows()
    {
        var all = CorrelationEngine.Apply(Chain($"{Dom}-1001"), "/nonexistent", new FootprintLog());
        var finding = Assert.Single(all, f => f.SubArtifact == "Correlated Finding" && f.Fields["rule_id"] == "COR-ACCTABUSE-01");
        Assert.Equal(Severity.High, finding.Severity);
        Assert.StartsWith("New Administrator Account — svc_backup", finding.Fields["title"]);
        Assert.Equal(3, all.Count(f => f.Fields.ContainsKey(ReportBudget.FindingRefsField)));
    }

    [Fact]
    public void Windows_setup_creating_the_first_user_is_not_account_abuse() =>
        Assert.Empty(Findings(Chain("S-1-5-18")));

    [Fact]
    public void A_step_out_of_order_does_not_link()
    {
        var c = Chain($"{Dom}-1001");
        c[2] = Ev("Logon Events", "4624", "2026-10-01T09:00:00Z", ("data_TargetUserSid", $"{Dom}-1002"), ("data_TargetUserName", "svc_backup"));
        Assert.Empty(Findings(c));
    }

    [Fact]
    public void A_different_sid_on_a_step_does_not_link()
    {
        var c = Chain($"{Dom}-1001");
        c[2] = Ev("Logon Events", "4624", "2026-10-01T10:05:00Z", ("data_TargetUserSid", $"{Dom}-1003"), ("data_TargetUserName", "other"));
        Assert.Empty(Findings(c));
    }

    [Fact]
    public void Output_does_not_depend_on_input_order()
    {
        var a = CorrelationEngine.Apply(Chain($"{Dom}-1001"), "/nonexistent", new FootprintLog());
        var b = CorrelationEngine.Apply(Chain($"{Dom}-1001").AsEnumerable().Reverse().ToList(), "/nonexistent", new FootprintLog());
        string Dump(IEnumerable<Fact> fs) => string.Join("\n", fs.Where(f => f.ModuleId == "analyzers.correlation")
            .Select(f => f.SubArtifact + "|" + string.Join(",", f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value))));
        Assert.Equal(Dump(a), Dump(b));
    }
}
