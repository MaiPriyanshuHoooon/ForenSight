using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>B4 fix round: episodes, account ties, stacked sign-ins, endpoint spellings, the cap, tool names.</summary>
public sealed class CorrelationP2B4FixTests
{
    private const string Sid = Dom + "-1001", SidB = Dom + "-1002";
    private static string T(int min) => new DateTime(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ");
    private static Fact Enc(params (string K, string V)[] f) => Mod("crossplatform.filecategory", "Encryption & Anti-Forensics", f);
    private static Fact Fail(int min, string ip = "203.0.113.9") => Evt("Logon Events", "4625", T(min), ("data_TargetUserName", "raj"), ("data_IpAddress", ip));
    private static Fact Ok(int min, string ip = "203.0.113.9", string type = "3", params (string K, string V)[] more) =>
        Evt("Logon Events", "4624", T(min), new[] { ("data_TargetUserName", "raj"), ("data_IpAddress", ip), ("data_LogonType", type) }.Concat(more).ToArray());
    private static List<Fact> Burst(int from, string ip = "203.0.113.9") => Enumerable.Range(from, 6).Select(i => Fail(i, ip)).ToList();
    private static int Count(IEnumerable<Fact> facts, string rule) => Findings(Run(facts), rule).Count;

    [Fact]
    public void Two_clears_ninety_minutes_apart_are_two_findings()
    {
        Fact Clear(int m) => Evt("Log Tampering", "1102", T(m), ("data_SubjectUserSid", Sid), ("data_Channel", "Security"));
        var facts = new[] { Clear(0), Bam(Sid, T(10), @"C:\Users\raj\Downloads\BleachBit.exe"), Clear(300), Bam(Sid, T(310), @"C:\Users\raj\Downloads\sdelete64.exe") };
        Assert.Equal(2, Count(facts, "COR-COVER-01"));
    }

    [Fact]
    public void A_machine_account_clear_does_not_anchor_cover()
    {
        var clear = Evt("Log Tampering", "1102", T(0), ("data_SubjectUserName", "HOST01$"), ("data_Channel", "Security"));
        Assert.Equal(0, Count(new[] { clear, Bam("HOST01$", T(10), @"C:\Users\raj\Downloads\BleachBit.exe") }, "COR-COVER-01"));
    }

    [Fact]
    public void Failures_then_reconnects_are_one_finding_and_two_separate_bursts_are_two()
    {
        var one = Burst(0); one.Add(Ok(8)); one.Add(Ok(12)); one.Add(Ok(14));
        Assert.Equal(1, Count(one, "COR-PWGUESS-01"));
        var two = Burst(0); two.Add(Ok(8)); two.AddRange(Burst(3000)); two.Add(Ok(3008));
        Assert.Equal(2, Count(two, "COR-PWGUESS-01"));
    }

    [Fact]
    public void A_stacked_success_row_is_tried_at_each_listed_time()
    {
        var facts = Burst(195); facts.Add(Ok(0, "203.0.113.9", "3", ("occurrence_times_utc", $"{T(0)}, {T(200)}")));
        Assert.Equal(1, Count(facts, "COR-PWGUESS-01"));
        var plain = Burst(195); plain.Add(Ok(0));
        Assert.Equal(0, Count(plain, "COR-PWGUESS-01"));
    }

    [Theory]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::FFFF:0.0.0.0")]
    [InlineData("0:0:0:0:0:0:0:1")]
    [InlineData("fe80::1%12")]
    [InlineData("LOCAL")]
    public void A_non_routable_spelling_never_anchors_a_guess(string ip)
    {
        var facts = Burst(0, ip); facts.Add(Ok(8, ip));
        Assert.Equal(0, Count(facts, "COR-PWGUESS-01"));
    }

    [Fact]
    public void A_mapped_ipv4_address_equals_the_plain_one_and_cleartext_logon_type_counts()
    {
        var facts = Burst(0, "::ffff:203.0.113.9"); facts.Add(Ok(8, "203.0.113.9", "8"));
        Assert.Equal(1, Count(facts, "COR-PWGUESS-01"));
    }

    [Fact]
    public void Cross_account_container_history_never_ties_to_another_users_tool_run()
    {
        Fact Hist(string user) => Enc(("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", @"D:\v.hc"), ("config_last_written_utc", T(1)), ("config_source", $@"C:\Users\{user}\AppData\Roaming\VeraCrypt\History.xml"));
        var run = new List<Fact> { UserAccount(Sid, "raj"), UserAccount(SidB, "bob"), Bam(Sid, T(0), @"C:\Program Files\VeraCrypt\VeraCrypt.exe") };
        Assert.Equal(0, Count(run.Append(Hist("bob")), "COR-ENCHIDE-01"));
        Assert.Equal(1, Count(run.Append(Hist("raj")), "COR-ENCHIDE-01"));
    }

    [Fact]
    public void Cross_account_wiper_config_does_not_fill_the_cover_wiper_step()
    {
        Fact Wiper(string user) => Enc(("record_type", "anti-forensic tool config"), ("tool", "BleachBit"), ("config_last_written_utc", T(1)), ("config_source", $@"C:\Users\{user}\AppData\Roaming\BleachBit\bleachbit.ini"));
        var run = new List<Fact> { UserAccount(Sid, "raj"), UserAccount(SidB, "bob"), Evt("Log Tampering", "1102", T(0), ("data_SubjectUserSid", Sid), ("data_Channel", "Security")), Bam(Sid, T(10), @"C:\Users\raj\Downloads\BleachBit.exe") };
        Assert.Equal("2 of 3 steps (1 optional)", Findings(Run(run.Append(Wiper("bob"))), "COR-COVER-01").Single().Fields["completeness"]);
        Assert.Equal("3 of 3 steps (1 optional)", Findings(Run(run.Append(Wiper("raj"))), "COR-COVER-01").Single().Fields["completeness"]);
    }

    [Theory]
    [InlineData(@"C:\x\CCleaner64.exe", "ccleaner")]
    [InlineData("sdelete64.exe", "sdelete")]
    [InlineData("tool_x64.exe", "tool")]
    [InlineData("tool-32", "tool")]
    [InlineData("7z64.exe", "7z64")]
    [InlineData("VeraCrypt Format.exe", "veracrypt format")]
    public void Tool_name_drops_a_bitness_suffix_only_when_a_real_name_remains(string input, string want) => Assert.Equal(want, JoinKeys.ToolName(input));

    [Fact]
    public void The_cap_keeps_high_findings_before_medium_ones()
    {
        var facts = new List<Fact>();
        for (var i = 0; i < 55; i++)
        {
            var p = $@"C:\Users\raj\Downloads\t{i:00}.exe";
            facts.Add(Mod("crossplatform.browser", "Downloads", ("target_path", p), ("start_utc", T(i)), ("source_url", "https://example.test/f")));
            facts.Add(Bam(Sid, T(i + 1), p));
            facts.Add(Mod("crossplatform.deletedfiles", "Recycle Bin", ("original_path", p), ("deleted_name", "$R"), ("deletion_time_utc", T(i + 2)), ("user_sid", Sid)));
        }
        facts.Add(Finding("analyzers.keywordhash", "Keyword Hit", Severity.High, ("path", @"C:\Users\raj\Downloads\t54.exe"), ("matchedValue", "x")));
        var found = Findings(Run(facts), "COR-DLDEL-01");
        Assert.Equal(50, found.Count);
        Assert.Contains(found, f => f.Severity == Severity.High);
    }

    [Fact]
    public void Remote_run_and_password_guess_name_their_other_explanations()
    {
        Assert.Contains(CorrelationTable.Playbooks.Single(p => p.Id == "COR-PWGUESS-01").OtherExplanations, x => x.Contains("NAT, VPN gateway, jump host"));
        Assert.Contains(CorrelationTable.Playbooks.Single(p => p.Id == "COR-REMOTERUN-01").OtherExplanations, x => x.Contains("another session open"));
    }
}
