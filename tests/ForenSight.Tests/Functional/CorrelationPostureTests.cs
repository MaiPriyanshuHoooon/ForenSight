using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>COR-POSTURE-01 and the Off-host Evidence facts (docs/gateways/correlation-engine.md §4c).</summary>
public sealed class CorrelationPostureTests
{
    private const string Cat = "crossplatform.filecategory", Enc = "crossplatform.encryption";

    private static Fact Tor(Severity? sev = null) =>
        new(Cat, "Dark-Web Apps", FactClassification.SystemContextMetric, Fields(("record_type", "tor configuration"), ("uses_bridges", "True"), ("bridge_transports", "obfs4")), sev);
    private static Fact Wiper() => Mod(Cat, "Encryption & Anti-Forensics", ("record_type", "anti-forensic tool config"), ("tool", "BleachBit"), ("free_space_overwrite_enabled", "True"));
    private static Fact Seeding() => Mod(Cat, "P2P Apps", ("record_type", "torrent activity"), ("torrent_name", "x"), ("share_ratio", "5.333"), ("client", "qBittorrent"));
    private static Fact Vpn(string p) => Mod(Cat, "VPN Apps", ("record_type", "vpn profile"), ("vpn_type", "OpenVPN"), ("provider_hint", p));

    private static List<Fact> Posture(IEnumerable<Fact> o) => Findings(o, "COR-POSTURE-01");
    private static List<Fact> OffHost(IEnumerable<Fact> o) => o.Where(f => f.ModuleId == Corr && f.SubArtifact == "Off-host Evidence").ToList();

    private static JsonElement Rule(IEnumerable<Fact> o) =>
        JsonDocument.Parse(Coverage(o).Fields["rules"]).RootElement.EnumerateArray().Single(r => r.GetProperty("rule_id").GetString() == "COR-POSTURE-01");

    [Fact]
    public void Several_signals_fire_one_Medium_finding_in_the_Hiding_group_with_its_fields()
    {
        var f = Assert.Single(Posture(Run(new[] { Tor(), Wiper(), Seeding(), Mod(Cat, "P2P Apps", ("x", "y")) })));
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("Hiding", f.Fields["triage_group"]);
        Assert.Equal("9", f.Fields["posture_score"]);
        Assert.Equal("3", f.Fields["posture_signals"]);
        Assert.Equal(3, Steps(f).Count);
        Assert.All(Steps(f), s => Assert.Equal(Cat, s.GetProperty("module").GetString()));
    }

    [Fact]
    public void High_needs_score_nine_AND_a_High_constituent_and_is_never_Critical()
    {
        var plain = Posture(Run(new[] { Tor(), Wiper(), Seeding() })).Single();
        Assert.Equal(Severity.Medium, plain.Severity);
        var high = Posture(Run(new[] { Tor(Severity.High), Wiper(), Seeding() })).Single();
        Assert.Equal(Severity.High, high.Severity);
        var crit = Posture(Run(new[] { Tor(Severity.CriticalIoc), Wiper(), Seeding() })).Single();
        Assert.Equal(Severity.High, crit.Severity);
        var unlisted = new[] { Mod(Cat, "VPN Apps", ("record_type", "vpn profile"), ("provider_hint", "a")), Mod(Cat, "VPN Apps", ("record_type", "vpn profile"), ("provider_hint", "b")), Mod(Cat, "VPN Apps", ("record_type", "vpn profile"), ("provider_hint", "c")),
            Finding(Cat, "VPN Apps", Severity.High, ("record_type", "vpn profile"), ("provider_hint", "z")), Tor(), Wiper(), Seeding() };   // the High record is past the three listed ones
        Assert.Equal(Severity.High, Posture(Run(unlisted)).Single().Severity);
        var lowScore = Posture(Run(new[] { Tor(Severity.High) })).Single();   // score 3 < 9
        Assert.Equal(Severity.Medium, lowScore.Severity);
    }

    [Fact]
    public void A_weak_and_a_strong_indicator_of_one_artifact_score_once()
    {
        var f = Posture(Run(new[] { Tor() })).Single();
        Assert.Equal("1", f.Fields["posture_signals"]);
        Assert.Equal("3", f.Fields["posture_score"]);
    }

    [Fact]
    public void One_VPN_profile_scores_one_two_profiles_score_two()
    {
        Assert.Equal("1", Posture(Run(new[] { Vpn("a") })).Single().Fields["posture_score"]);
        Assert.Equal("2", Posture(Run(new[] { Vpn("a"), Vpn("b") })).Single().Fields["posture_score"]);
    }

    [Fact]
    public void A_watchlisted_wallet_address_counts_when_a_list_is_loaded()
    {
        var dir = Directory.CreateTempSubdirectory("posture-wl-");
        try
        {
            Directory.CreateDirectory(Path.Combine(dir.FullName, "crypto-addresses"));
            File.WriteAllText(Path.Combine(dir.FullName, "crypto-addresses", "demo.high.txt"), "0x742d35cc6634c0532925a3b844bc454e4438f44e\n");
            var wallet = Mod(Cat, "Crypto Wallet Files", ("category", "Crypto Wallet Files"), ("app", "Exodus"), ("eth_addresses", "0x742d35cc6634c0532925a3b844bc454e4438f44e"));
            var f = Posture(Run(new[] { wallet }, new FootprintLog(), dir.FullName)).Single();
            Assert.Equal("5", f.Fields["posture_score"]);
            Assert.Contains("demo", f.Fields["evidence"]);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void No_signal_gives_no_finding_and_Coverage_says_no_match_or_not_evaluable()
    {
        var quiet = Run(new[] { Mod(Cat, "Cloud-Sync", ("record_type", "cloud account"), ("provider", "Dropbox")), Mod(Enc, "Other", ("a", "b")) });
        Assert.Empty(Posture(quiet));
        Assert.Equal("evaluated, no match", Rule(quiet).GetProperty("status").GetString());
        var blind = Run(new[] { Art("Run Keys", ("name", "x"), ("hive", "HKCU"), ("executable", "C:\\a.exe"), ("command", "C:\\a.exe")) });
        Assert.Empty(Posture(blind));
        Assert.StartsWith("not evaluable: crossplatform.filecategory, crossplatform.encryption did not run", Rule(blind).GetProperty("status").GetString());
    }

    [Fact]
    public void Coverage_lists_the_rule_as_found_and_not_examined_names_the_modules_that_did_not_run()
    {
        var one = Run(new[] { Tor(), Wiper() });
        Assert.Equal(1, Rule(one).GetProperty("found").GetInt32());
        Assert.Contains("not examined: crossplatform.encryption", Rule(one).GetProperty("status").GetString());
        Assert.Equal(Enc, Posture(one).Single().Fields["not_examined"]);
        var both = Run(new[] { Tor(), Wiper(), Mod(Enc, "Other", ("a", "b")) });
        Assert.Equal("", Posture(both).Single().Fields["not_examined"]);
    }

    [Fact]
    public void Contributing_records_carry_the_finding_ref()
    {
        var o = Run(new[] { Tor(), Wiper() });
        Assert.Equal(2, o.Count(f => f.Fields.GetValueOrDefault("finding_refs")?.Split(',').Contains("COR-POSTURE-01#1") == true));
    }

    [Fact]
    public void Playbooks_off_turns_the_rule_off_like_the_other_built_in_rules_but_keeps_off_host_facts()
    {
        var facts = new[] { Tor(), Wiper(), Seeding(), Mod(Cat, "Virtual Machine Apps", ("record_type", "vm inventory"), ("vm_name", "v"), ("config_path", "/Volumes/X/v.vmx"), ("config_present", "False")) };
        var off = Run(facts, new FootprintLog(), "/nonexistent-sidecar", playbooksOff: true);
        Assert.Empty(Posture(off));
        Assert.DoesNotContain(JsonDocument.Parse(Coverage(off).Fields["rules"]).RootElement.EnumerateArray(), r => r.GetProperty("rule_id").GetString() == "COR-POSTURE-01");
        Assert.Single(OffHost(off));
    }

    [Fact]
    public void Off_host_facts_exist_per_kind_with_the_agreed_fields_and_no_severity()
    {
        var o = Run(new[]
        {
            Mod(Cat, "Virtual Machine Apps", ("record_type", "vm inventory"), ("hypervisor", "VMware"), ("vm_name", "Ubuntu"), ("config_path", "/Volumes/EXT/u.vmwarevm/u.vmx"), ("config_present", "False"), ("registry_source", "/Users/a/vmInventory")),
            Mod(Cat, "Encryption & Anti-Forensics", ("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", "/Volumes/USB/a.hc"), ("currently_present", "False"), ("config_source", "/Users/a/History.xml")),
            Mod(Cat, "Encryption & Anti-Forensics", ("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", @"\\10.0.0.1\share\b.hc"), ("remote_path", "True"), ("config_source", "/Users/a/History.xml")),
            Mod(Cat, "Cloud-Sync", ("record_type", "cloud-only file census"), ("cloud_root", "/Users/a/Library/CloudStorage/OneDrive-X"), ("cloud_only_files", "40"), ("files_sampled", "50")),
        });
        var by = OffHost(o).ToDictionary(f => f.Fields["item"]!);
        Assert.Equal(4, by.Count);
        Assert.All(OffHost(o), f =>
        {
            Assert.Null(f.Severity);
            Assert.Equal(FactClassification.SystemContextMetric, f.Classification);
            Assert.Equal(new[] { "item", "item_kind", "location", "reason", "source_module", "source_path", "source_sub_artifact" }, f.Fields.Keys.OrderBy(k => k, StringComparer.Ordinal));
        });
        var vm = by["Ubuntu"];
        Assert.Equal("vm", vm.Fields["item_kind"]); Assert.Equal("/Volumes/EXT", vm.Fields["location"]); Assert.Equal("/Users/a/vmInventory", vm.Fields["source_path"]);
        Assert.Equal(Cat, vm.Fields["source_module"]); Assert.Equal("Virtual Machine Apps", vm.Fields["source_sub_artifact"]);
        Assert.Equal("container", by["a.hc"].Fields["item_kind"]); Assert.Equal("/Volumes/USB", by["a.hc"].Fields["location"]);
        Assert.Equal(@"\\10.0.0.1\share\b.hc", by["b.hc"].Fields["location"]);
        Assert.Equal("cloud", by["OneDrive"].Fields["item_kind"]); Assert.Contains("40 of 50", by["OneDrive"].Fields["reason"]);
    }

    [Fact]
    public void Present_or_empty_evidence_makes_no_off_host_fact_and_off_host_never_scores()
    {
        var o = Run(new[]
        {
            Mod(Cat, "Virtual Machine Apps", ("record_type", "vm inventory"), ("vm_name", "here"), ("config_path", "/home/a/v.vbox"), ("config_present", "True")),
            Mod(Cat, "Encryption & Anti-Forensics", ("record_type", "container history"), ("volume_path", "/home/a/c.hc"), ("currently_present", "True")),
            Mod(Cat, "Cloud-Sync", ("record_type", "cloud-only file census"), ("cloud_root", "/home/a/Dropbox"), ("cloud_only_files", "0"), ("files_sampled", "9")),
            Mod(Cat, "Virtual Machine Disk Files", ("record_type", "virtual disk header"), ("path", "/home/a/d.vdi")),
        });
        Assert.Empty(OffHost(o));
        var away = Run(new[] { Mod(Cat, "Virtual Machine Apps", ("record_type", "vm inventory"), ("vm_name", "gone"), ("config_path", "D:\\v.vmx"), ("config_present", "False")) });
        Assert.Single(OffHost(away));
        Assert.Empty(Posture(away));
    }

    [Fact]
    public void Output_is_identical_for_a_shuffled_input_and_free_of_banned_words()
    {
        var facts = new List<Fact> { Tor(), Wiper(), Seeding(), Vpn("a"), Vpn("b"), Mod(Enc, "Other", ("a", "b")),
            Mod(Cat, "Cloud-Sync", ("record_type", "cloud-only file census"), ("cloud_root", "/Users/a/Dropbox"), ("cloud_only_files", "3"), ("files_sampled", "4")),
            Mod(Cat, "Virtual Machine Apps", ("record_type", "vm inventory"), ("vm_name", "g"), ("config_path", "E:\\g.vmx"), ("config_present", "False")) };
        var a = Dump(Run(facts));
        facts.Reverse();
        Assert.Equal(a, Dump(Run(facts)));
        foreach (var w in new[] { "suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to" })
            Assert.DoesNotContain(w, a, StringComparison.OrdinalIgnoreCase);
    }
}
