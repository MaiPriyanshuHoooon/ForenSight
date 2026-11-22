using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway correlation-engine §3.4 #4 and §6: Account abuse positive case, the OOBE guard, the Hayabusa traps, account-only links, severity.</summary>
public sealed class CorrelationAccountAbuseTests
{
    private static readonly DateTime T0 = new(2026, 10, 1, 10, 0, 0, DateTimeKind.Utc);
    private const string Rule = "COR-ACCTABUSE-01";

    private static List<Fact> Abuse(IEnumerable<Fact> facts) => Findings(Run(facts), Rule);

    [Fact]
    public void Positive_case_is_one_high_finding_citing_all_three_rows_with_identity_links()
    {
        var all = Run(AcctChain("svc_backup", 1002, T0));
        var f = Assert.Single(Findings(all, Rule));
        Assert.Equal(Severity.High, f.Severity);
        Assert.StartsWith("New Administrator Account — svc_backup", f.Fields["title"]);
        Assert.Equal("3 of 4 steps (1 optional)", f.Fields["completeness"]);
        Assert.Equal(3, all.Count(x => x.ModuleId != Corr && !string.IsNullOrEmpty(x.Fields.GetValueOrDefault(ReportBudget.FindingRefsField))));
        Assert.All(all.Where(x => x.ModuleId != Corr && x.Fields.ContainsKey(ReportBudget.FindingRefsField)),
            x => Assert.Equal(new[] { f.Fields["finding_id"] }, x.Fields[ReportBudget.FindingRefsField]!.Split(',').Where(r => !r.StartsWith("TRIAGE-VERDICT-01#")).ToArray()));   // the verdict may also cite the rows
        var steps = System.Text.Json.JsonDocument.Parse(f.Fields["steps"]).RootElement.EnumerateArray().ToList();
        Assert.Equal(3, steps.Count);
        Assert.Equal(new[] { null, "identity", "identity" }, steps.Select(s => s.GetProperty("link_type").GetString()));
        Assert.Equal(new[] { null, "Sid", "Sid" }, steps.Select(s => s.GetProperty("join_key").GetString()));
    }

    [Fact]
    public void Failed_sign_in_burst_before_the_logon_joins_as_an_optional_step_without_dropping_the_finding()
    {
        var facts = AcctChain("svc_backup", 1002, T0);
        for (var i = 0; i < 6; i++)
            facts.Add(Evt("Logon Events", "4625", T0.AddMinutes(1).AddSeconds(i * 10).ToString("yyyy-MM-ddTHH:mm:ssZ"), ("data_TargetUserName", "svc_backup")));
        var f = Assert.Single(Abuse(facts));
        Assert.Equal("4 of 4 steps (1 optional)", f.Fields["completeness"]);
        Assert.Equal(4, System.Text.Json.JsonDocument.Parse(f.Fields["steps"]).RootElement.GetArrayLength());
        Assert.Equal(Severity.High, f.Severity);   // the optional name-and-window burst never lowers an all-identity finding
        Assert.Equal("value", Steps(f)[3].GetProperty("link_type").GetString());
        Assert.NotEqual(Severity.CriticalFde, f.Severity);
        Assert.NotEqual(Severity.CriticalIoc, f.Severity);
    }

    [Theory]
    [InlineData("S-1-5-18")]                        // SYSTEM (setup / OOBE)
    [InlineData("S-1-5-21-111-222-333-499")]        // a well-known RID below 500
    [InlineData("S-1-5-21-111-222-333-501")]        // Guest
    [InlineData("S-1-5-90-0-1")]                    // not a 21- account SID
    [InlineData("-")]                               // no subject recorded
    public void Creator_that_is_not_a_human_account_is_not_account_abuse(string creator)
    {
        Assert.Empty(Abuse(AcctChain("svc_backup", 1002, T0, creatorSid: creator)));
    }

    [Fact]
    public void A_built_in_administrator_creator_counts_as_a_person_and_fires_account_abuse()
    {
        var f = Assert.Single(Abuse(AcctChain("svc_backup", 1002, T0, creatorRid: 500)));
        Assert.Equal(Severity.High, f.Severity);
        Assert.True(ForenSight.Modules.Common.JoinKeys.IsHumanSid($"{Dom}-500"));
        Assert.False(ForenSight.Modules.Common.JoinKeys.IsHumanSid("S-1-5-18"));
        Assert.False(ForenSight.Modules.Common.JoinKeys.IsHumanSid($"{Dom}-501"));
    }

    [Fact]
    public void Creator_equal_to_the_target_is_not_account_abuse() =>
        Assert.Empty(Abuse(AcctChain("svc_backup", 1002, T0, creatorSid: $"{Dom}-1002")));

    [Fact]
    public void A_noise_marked_anchor_never_starts_a_finding()
    {
        var c = AcctChain("svc_backup", 1002, T0);
        c[0] = Stamp(c[0]);
        Assert.Empty(Abuse(c));
    }

    [Fact]
    public void A_noise_marked_step_still_joins_through_its_identity_link_but_a_stale_one_is_excluded_outright()
    {
        var supporting = AcctChain("svc_backup", 1002, T0);
        supporting[1] = Stamp(supporting[1]);
        Assert.Single(Abuse(supporting));

        var stale = AcctChain("svc_backup", 1002, T0);
        stale[1] = Stamp(stale[1], "stale", "outside --since");
        Assert.Empty(Abuse(stale));
    }

    [Fact]
    public void Steps_in_the_wrong_order_do_not_link()
    {
        // admin-add before the creation
        var a = AcctChain("svc_backup", 1002, T0);
        a[1] = Evt("Account Changes", "4732", T0.AddMinutes(-3).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ("data_MemberSid", $"{Dom}-1002"), ("data_TargetSid", "S-1-5-32-544"), ("data_SubjectUserSid", $"{Dom}-1001"));
        Assert.Empty(Abuse(a));

        // sign-in before the admin-add (but after the creation): order is enforced on EVERY step
        var b = AcctChain("svc_backup", 1002, T0);
        b[2] = Evt("Logon Events", "4624", T0.AddSeconds(30).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ("data_TargetUserSid", $"{Dom}-1002"), ("data_TargetUserName", "svc_backup"));
        Assert.Empty(Abuse(b));
    }

    [Fact]
    public void Steps_that_name_different_values_do_not_link()
    {
        // admin-add for another member
        var a = AcctChain("svc_backup", 1002, T0);
        a[1] = Evt("Account Changes", "4732", T0.AddMinutes(1).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ("data_MemberSid", $"{Dom}-1003"), ("data_TargetSid", "S-1-5-32-544"), ("data_SubjectUserSid", $"{Dom}-1001"));
        Assert.Empty(Abuse(a));

        // the group is not an administrative one
        var b = AcctChain("svc_backup", 1002, T0);
        b[1] = Evt("Account Changes", "4732", T0.AddMinutes(1).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ("data_MemberSid", $"{Dom}-1002"), ("data_TargetSid", "S-1-5-32-545"), ("data_SubjectUserSid", $"{Dom}-1001"));
        Assert.Empty(Abuse(b));

        // sign-in by a different SID
        var c = AcctChain("svc_backup", 1002, T0);
        c[2] = Evt("Logon Events", "4624", T0.AddMinutes(5).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ("data_TargetUserSid", $"{Dom}-1003"), ("data_TargetUserName", "other"));
        Assert.Empty(Abuse(c));
    }

    [Fact]
    public void Same_account_name_with_a_different_sid_is_an_account_only_link_and_does_not_form()
    {
        var c = AcctChain("svc_backup", 1002, T0);
        c[2] = Evt("Logon Events", "4624", T0.AddMinutes(5).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ("data_TargetUserSid", $"{Dom}-1099"), ("data_TargetUserName", "svc_backup"));
        Assert.Empty(Abuse(c));
    }

    [Fact]
    public void Two_accounts_do_not_cross_link_their_steps()
    {
        var a = AcctChain("alpha_svc", 1002, T0);
        var b = AcctChain("beta_svc", 1003, T0.AddHours(1));
        var found = Abuse(a.Concat(b));
        Assert.Equal(2, found.Count);
        Assert.All(found, f => Assert.Equal(3, System.Text.Json.JsonDocument.Parse(f.Fields["steps"]).RootElement.GetArrayLength()));
        // admin-add of the first account with the sign-in of the second must not make a third finding
        var cross = Abuse(new[] { a[0], a[1], b[2] });
        Assert.Empty(cross);
    }

    [Fact]
    public void Common_kinds_sharing_only_an_account_form_no_finding()
    {
        // one account runs two unrelated programs and signs in: no identifier ties them
        var facts = new List<Fact>
        {
            Bam($"{Dom}-1001", "2026-10-02T09:00:00Z", @"C:\Program Files\Neutral\one.exe"),
            Bam($"{Dom}-1001", "2026-10-02T09:05:00Z", @"C:\Program Files\Neutral\two.exe"),
            Evt("Logon Events", "4624", "2026-10-02T08:59:00Z", ("data_TargetUserSid", $"{Dom}-1001"), ("data_TargetUserName", "raj")),
        };
        Assert.Empty(Findings(Run(facts)).Where(f => f.Fields["rule_id"] != "COR-UNLINKED-01"));
    }

    [Fact]
    public void No_correlation_finding_is_ever_critical_even_with_a_critical_constituent()
    {
        var facts = DropChain("updater_x.exe");
        facts.Add(Finding("analyzers.liveioc", "Known-Bad Process Image", Severity.CriticalIoc, ("path", @"C:\Users\raj\Downloads\updater_x.exe")));
        facts.AddRange(AcctChain("svc_backup", 1002, T0));
        var all = Run(facts);
        var found = Findings(all);
        Assert.NotEmpty(found);
        Assert.DoesNotContain(found, f => f.Severity is Severity.CriticalFde or Severity.CriticalIoc);
        Assert.Contains(Findings(all, "COR-CHAIN-01"), f => f.Severity == Severity.High);   // High through the already-Critical constituent only
    }

    [Fact]
    public void A_generic_chain_without_a_high_constituent_stays_medium()
    {
        var f = Assert.Single(Findings(Run(DropChain("updater_x.exe")), "COR-CHAIN-01"));
        Assert.Equal(Severity.Medium, f.Severity);
    }

    // ---- ids, duplicates, link strength, claimed names -------------------------------------------

    [Fact]
    public void Finding_ids_come_from_the_tuple_so_an_earlier_finding_never_renumbers_a_later_one()
    {
        var late = AcctChain("alpha_svc", 1002, T0.AddHours(5));
        var alone = Assert.Single(Abuse(late)).Fields["finding_id"];
        Assert.Matches(@"^COR-ACCTABUSE-01#[0-9a-f]{8}$", alone);
        var withEarlier = Abuse(AcctChain("beta_svc", 1003, T0).Concat(late));
        Assert.Equal(2, withEarlier.Count);
        Assert.Contains(alone, withEarlier.Select(f => f.Fields["finding_id"]));
        Assert.Equal(2, withEarlier.Select(f => f.Fields["finding_id"]).Distinct().Count());
    }

    [Fact]
    public void A_duplicated_anchor_row_is_one_finding_not_two()
    {
        var c = AcctChain("svc_backup", 1002, T0);
        c.Insert(0, c[0]);
        Assert.Single(Abuse(c));
    }

    [Fact]
    public void Link_strength_comes_from_the_join_slot_and_account_only_links_join_rare_kinds_only()
    {
        Assert.Equal(LinkType.Identity, CorrelationTable.LinkOf(JoinKind.Sid));
        Assert.Equal(LinkType.Identity, CorrelationTable.LinkOf(JoinKind.Sha1));
        Assert.Equal(LinkType.Record, CorrelationTable.LinkOf(JoinKind.Path));
        Assert.Equal(LinkType.Record, CorrelationTable.LinkOf(JoinKind.Endpoint));
        Assert.Equal(LinkType.Value, CorrelationTable.LinkOf(JoinKind.Name));
        Assert.Equal(LinkType.SideBySide, CorrelationTable.LinkOf(null));
        ActEvent Ev(ActKind k) => new() { Proj = new Projection(k) };
        Assert.True(CorrelationTable.AccountLinkAllowed(Ev(ActKind.LogCleared), Ev(ActKind.AccountCreated)));
        Assert.False(CorrelationTable.AccountLinkAllowed(Ev(ActKind.Executed), Ev(ActKind.LoggedOn)));
        Assert.False(CorrelationTable.AccountLinkAllowed(Ev(ActKind.LogCleared), Ev(ActKind.Executed)));
    }

    [Fact]
    public void A_failed_logon_name_never_folds_into_a_sid_resolved_account()
    {
        var facts = AcctChain("svc_backup", 1002, T0);
        facts.Add(UserAccount($"{Dom}-1002", "Svc_Backup"));
        for (var i = 0; i < 6; i++)
            facts.Add(Evt("Logon Events", "4625", T0.AddMinutes(1).AddSeconds(i * 10).ToString("yyyy-MM-ddTHH:mm:ssZ"), ("data_TargetUserName", "svc_backup")));
        var steps = Steps(Assert.Single(Abuse(facts)));
        Assert.Equal("Svc_Backup", steps[2].GetProperty("account").GetString());   // the SID-resolved sign-in
        Assert.Equal("svc_backup", steps[3].GetProperty("account").GetString());    // the remote party's claim stays as typed
    }
}
