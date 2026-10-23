using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>COR-POSTURE-01 promotion boundary and Off-host edge cases (gateway correlation-engine §4c, §3.6); synthetic facts only.</summary>
public sealed class CorrelationPostureBoundaryTests
{
    private const string Cat = "crossplatform.filecategory", Enc = "crossplatform.encryption";

    private static Fact Tor(Severity? sev = null) => new(Cat, "Dark-Web Apps", FactClassification.SystemContextMetric, Fields(("record_type", "tor configuration"), ("uses_bridges", "True")), sev);   // weight 3
    private static Fact Wiper(Severity? sev = null) => new(Cat, "Encryption & Anti-Forensics", FactClassification.SystemContextMetric, Fields(("record_type", "anti-forensic tool config"), ("tool", "BleachBit"), ("free_space_overwrite_enabled", "True")), sev);   // 3
    private static Fact Wallet(Severity? sev = null) => new(Cat, "Crypto Wallet Files", FactClassification.SystemContextMetric, Fields(("category", "Crypto Wallet Files"), ("app", "Exodus")), sev);   // 2
    private static Fact Vpn(Severity? sev = null) => new(Cat, "VPN Apps", FactClassification.SystemContextMetric, Fields(("record_type", "vpn profile"), ("provider_hint", "p")), sev);   // 1
    private static Fact Container(bool present, Severity? sev = null) => new(Enc, "Encryption & Anti-Forensics", FactClassification.SystemContextMetric,
        Fields(("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", present ? "/home/a/here.hc" : "/Volumes/X/gone.hc"), ("currently_present", present ? "True" : "False")), sev);

    private static Fact One(IEnumerable<Fact> facts) => Findings(Run(facts), "COR-POSTURE-01").Single();

    [Fact]
    public void Score_eight_with_a_High_constituent_stays_Medium_and_score_nine_becomes_High()
    {
        var eight = One(new[] { Tor(Severity.High), Wiper(), Wallet() });   // 3+3+2
        Assert.Equal("8", eight.Fields["posture_score"]);
        Assert.Equal(Severity.Medium, eight.Severity);
        var nine = One(new[] { Tor(Severity.High), Wiper(), Wallet(), Vpn() });   // 3+3+2+1
        Assert.Equal("9", nine.Fields["posture_score"]);
        Assert.Equal(Severity.High, nine.Severity);
    }

    [Fact]
    public void Score_nine_without_a_High_constituent_stays_Medium_and_Medium_severity_does_not_count_as_High()
    {
        Assert.Equal(Severity.Medium, One(new[] { Tor(), Wiper(), Wallet(), Vpn() }).Severity);
        Assert.Equal(Severity.Medium, One(new[] { Tor(Severity.Medium), Wiper(Severity.Medium), Wallet(), Vpn() }).Severity);
    }

    [Fact]
    public void Any_one_High_constituent_among_several_is_enough()
    {
        Assert.Equal(Severity.High, One(new[] { Tor(), Wiper(), Wallet(), Vpn(Severity.High) }).Severity);
    }

    [Fact]
    public void A_High_record_that_only_feeds_a_superseded_signal_does_not_promote()
    {
        // present container (High) is superseded by the off-host one, so only the Medium off-host record is a counted constituent
        var f = One(new[] { Container(true, Severity.High), Container(false), Tor(), Wiper() });
        Assert.Equal("9", f.Fields["posture_score"]);
        Assert.Equal(Severity.Medium, f.Severity);
    }

    [Fact]
    public void Posture_is_never_Critical_and_the_same_input_always_gives_the_same_severity()
    {
        var facts = new[] { Tor(Severity.CriticalFde), Wiper(Severity.CriticalIoc), Wallet(), Vpn() };
        var a = One(facts).Severity;
        Assert.Equal(Severity.High, a);
        Assert.Equal(a, One(facts.Reverse()).Severity);
    }

    [Fact]
    public void Playbooks_off_removes_posture_but_a_gone_container_still_yields_an_off_host_fact()
    {
        var o = Run(new[] { Tor(), Wiper(), Container(false) }, new FootprintLog(), "/nonexistent-sidecar", playbooksOff: true);
        Assert.Empty(Findings(o, "COR-POSTURE-01"));
        var off = Assert.Single(o, f => f.ModuleId == Corr && f.SubArtifact == "Off-host Evidence");
        Assert.Equal("container", off.Fields["item_kind"]);
        Assert.Null(off.Severity);
    }

    [Fact]
    public void Off_host_dedupes_the_same_container_and_orders_by_key_not_input_order()
    {
        var a = Container(false);
        var b = new Fact(Enc, "Encryption & Anti-Forensics", FactClassification.SystemContextMetric,
            Fields(("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", "/Volumes/A/first.hc"), ("currently_present", "False")));
        List<string?> Items(IEnumerable<Fact> x) => Run(x).Where(f => f.SubArtifact == "Off-host Evidence").Select(f => f.Fields["item"]).ToList();
        Assert.Equal(new List<string?> { "first.hc", "gone.hc" }, Items(new[] { a, a, b }));
        Assert.Equal(Items(new[] { a, b }), Items(new[] { b, a, a }));
    }

    [Fact]
    public void Off_host_survives_hostile_field_text_and_missing_paths()
    {
        var weird = new Fact(Enc, "Encryption & Anti-Forensics", FactClassification.SystemContextMetric,
            Fields(("record_type", "container history"), ("volume_path", ""), ("currently_present", "False")));
        var o = Run(new[] { weird, new Fact(Cat, "Cloud-Sync", FactClassification.SystemContextMetric, Fields(("record_type", "cloud-only file census"), ("cloud_root", "/x/y"), ("cloud_only_files", "abc"))) });
        var off = Assert.Single(o, f => f.SubArtifact == "Off-host Evidence");
        Assert.Equal("(not recorded)", off.Fields["item"]);
    }
}
