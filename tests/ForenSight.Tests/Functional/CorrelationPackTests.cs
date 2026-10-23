using System.Diagnostics;
using System.Security.Cryptography;
using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P7: HQ playbooks from sidecar/correlation/*.json (gateway correlation-engine §4b); synthetic facts and files only.</summary>
public sealed class CorrelationPackTests
{
    private const string Vm = "/home/raj/VirtualBox VMs/vm1/vm1.vbox", Disk = "/home/raj/VirtualBox VMs/vm1/vm1.vdi";

    private static Fact VmInv(string config) => Mod("crossplatform.filecategory", "Virtual Machine Apps", ("record_type", "vm inventory"), ("hypervisor", "VirtualBox"), ("vm_name", "vm1"), ("config_path", config));
    private static Fact VmDisk(string path) => Mod("crossplatform.filecategory", "Virtual Machine Disk Files", ("path", path));
    private static List<Fact> VmFacts() => new() { VmInv(Vm), VmDisk(Disk) };

    private static string Pb(string id = "HQ-HIDDENVM-01", string extra = "", string anchorWhere = """[{"field":"tag","op":"equals","value":"vminv"}]""") =>
        $$"""
        {"id":"{{id}}","name":"Virtual machine with its disk files","group":"Hiding","other_explanations":["Ordinary local virtualization for development or testing."],"note":"the disk must sit inside the folder of the machine's configuration file; whether the disk is on removable or external storage is not part of this link"{{extra}},
         "steps":[{"name":"Virtual machine registered","kinds":["FileSeen"],"where":{{anchorWhere}}},
                  {"name":"Disk file in the machine's folder","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vmdisk"}],"on":"Path","allow_undated":true,"path_rel":"InsidePrev"}]}
        """;
    private static string File1(params string[] playbooks) => "{\"playbooks\":[" + string.Join(",", playbooks) + "]}";
    private static readonly string Good = File1(Pb());

    private static string Write(TempDirectory d, string name, string text)
    {
        Directory.CreateDirectory(Path.Combine(d.Path, "correlation"));
        var p = Path.Combine(d.Path, "correlation", name);
        File.WriteAllText(p, text);
        return p;
    }

    private static (IReadOnlyList<Fact> Out, FootprintLog Fp) Go(TempDirectory d, bool off = false)
    {
        var fp = new FootprintLog();
        return (Run(VmFacts(), fp, d.Path, off), fp);
    }

    private static List<Fact> Hq(IReadOnlyList<Fact> o) => Findings(o).Where(f => f.Fields["rule_id"]!.StartsWith("HQ-", StringComparison.Ordinal)).ToList();
    private static bool Said(FootprintLog fp, string text) => fp.Snapshot().Any(e => e.ModuleId == Corr && e.Detail.Contains(text, StringComparison.Ordinal));

    [Fact]
    public void A_valid_pack_fires_is_sourced_disclosed_and_listed_in_coverage()
    {
        using var d = new TempDirectory();
        var path = Write(d, "hidden.json", Good);
        var (o, fp) = Go(d);
        var f = Assert.Single(Hq(o));
        Assert.Equal(Severity.Medium, f.Severity);
        var sha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();
        Assert.Equal($"hq-pack:hidden.json@{sha[..8]}", f.Fields["rule_source"]);
        Assert.True(Said(fp, "loaded HQ rule pack 'hidden.json'") && Said(fp, sha));
        Assert.Contains("HQ-HIDDENVM-01", Coverage(o).Fields["rules"]);
        Assert.Contains("hq-pack:hidden.json@", Coverage(o).Fields["rules"]);
        Assert.All(Findings(o).Where(x => x != f), x => Assert.False(x.Fields.ContainsKey("rule_source")));
    }

    [Fact]
    public void A_pack_rule_and_the_built_in_it_restates_give_the_same_finding()
    {
        using var d = new TempDirectory();
        Write(d, "hidden.json", Good);
        var (o, _) = Go(d);
        string Body(Fact f) => string.Join("|", f.Fields.Where(k => k.Key is not ("finding_id" or "rule_id" or "rule_source")).OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value)) + "|" + f.Severity;
        Assert.Equal(Body(Assert.Single(Findings(o, "COR-HIDDENVM-01"))), Body(Assert.Single(Hq(o))));
    }

    [Fact]
    public void No_correlation_folder_means_no_pack_and_no_pack_line()
    {
        using var d = new TempDirectory();
        var (o, fp) = Go(d);
        Assert.Empty(Hq(o));
        Assert.False(Said(fp, "HQ rule pack"));
    }

    [Fact]
    public void Non_json_files_in_the_folder_are_ignored()
    {
        using var d = new TempDirectory();
        Write(d, "README.md", "# not a pack");
        Write(d, "hidden.json", Good);
        var (o, fp) = Go(d);
        Assert.Single(Hq(o));
        Assert.False(Said(fp, "REJECTED"));
    }

    [Theory]
    [InlineData("""{"playbooks":[ """ + "{}" + "]}")]
    [InlineData("""{"playbooks":[]}""")]
    [InlineData("""{"playbooks":[{"id":"HQ-A","bogus":1}]}""")]
    [InlineData("not json")]
    [InlineData("""{"playbooks":[],}""")]
    [InlineData("""{"playbooks":[],"extra":1}""")]
    public void Malformed_or_unknown_shapes_reject_the_whole_file(string text)
    {
        using var d = new TempDirectory();
        Write(d, "bad.json", text);
        var (o, fp) = Go(d);
        Assert.Empty(Hq(o));
        Assert.True(Said(fp, "HQ rule pack 'bad.json' REJECTED"));
    }

    public static IEnumerable<object[]> Bad()
    {
        yield return new object[] { "severity field", File1(Pb(extra: ",\"severity\":\"High\"")), "unknown property 'severity'" };
        yield return new object[] { "id prefix", File1(Pb("COR-HIDDENVM-01")), "must start with HQ-" };
        yield return new object[] { "id chars", File1(Pb("HQ-a b")), "must start with HQ-" };
        yield return new object[] { "dup in file", File1(Pb(), Pb()), "duplicate id" };
        yield return new object[] { "unknown field", File1(Pb(anchorWhere: """[{"field":"severity","op":"equals","value":"x"}]""")), "unknown field" };
        yield return new object[] { "unknown op", File1(Pb(anchorWhere: """[{"field":"tag","op":"matches","value":"x"}]""")), "unknown operator" };
        yield return new object[] { "numeric field equals", File1(Pb(anchorWhere: """[{"field":"ticks","op":"equals","value":1}]""")), "supports only gt and lt" };
        yield return new object[] { "traits unknown", File1(Pb(anchorWhere: """[{"field":"traits","op":"contains","value":"Nope"}]""")), "unknown value" };
        yield return new object[] { "unknown condition prop", File1(Pb(anchorWhere: """[{"field":"tag","op":"equals","value":"x","code":"1"}]""")), "unknown property 'code'" };
        yield return new object[] { "lookahead regex", File1(Pb(anchorWhere: """[{"field":"path","op":"regex","value":"a(?=b)"}]""")), "regex not accepted" };
        yield return new object[] { "backreference regex", File1(Pb(anchorWhere: """[{"field":"path","op":"regex","value":"(a)\\1"}]""")), "regex not accepted" };
        yield return new object[] { "bad regex", File1(Pb(anchorWhere: """[{"field":"path","op":"regex","value":"(("}]""")), "regex not accepted" };
        yield return new object[] { "long regex", File1(Pb(anchorWhere: "[{\"field\":\"path\",\"op\":\"regex\",\"value\":\"" + new string('a', 257) + "\"}]")), "regex longer than 256" };
        yield return new object[] { "bad kind", File1(Pb().Replace("\"FileSeen\"", "\"Teleported\"")), "unknown value" };
        yield return new object[] { "numeric kind", File1(Pb().Replace("\"FileSeen\"", "\"1\"")), "unknown value" };
        yield return new object[] { "bad group", File1(Pb().Replace("\"Hiding\"", "\"Urgent\"")), "unknown value" };
        yield return new object[] { "path_rel without Path", File1(Pb().Replace("\"on\":\"Path\"", "\"on\":\"Name\"")), "path_rel needs on = Path" };
        yield return new object[] { "anchor with on", File1(Pb(anchorWhere: "[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vminv\"}],\"on\":\"Path\"")), "unknown property 'on'" };
        yield return new object[] { "one step", File1(Pb().Replace("""{"name":"Disk file in the machine's folder","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vmdisk"}],"on":"Path","allow_undated":true,"path_rel":"InsidePrev"}""", "").Replace("},\n                  ]", "}]")), "" };
        yield return new object[] { "too many steps", File1(Pb().Replace("""{"name":"Disk file""", string.Concat(Enumerable.Repeat("""{"name":"x","kinds":["FileSeen"],"on":"Path"},""", 8)) + """{"name":"Disk file""")), "more than 8 steps" };
        yield return new object[] { "too many playbooks", File1(Enumerable.Range(0, 51).Select(i => Pb($"HQ-N{i}")).ToArray()), "more than 50 playbooks" };
        yield return new object[] { "from forward", File1(Pb().Replace("\"allow_undated\":true", "\"allow_undated\":true,\"from\":3")), "'from' must be" };
        yield return new object[] { "no explanations", File1(Pb().Replace("[\"Ordinary local virtualization for development or testing.\"]", "[]")), "other explanations" };
    }

    [Theory]
    [MemberData(nameof(Bad))]
    public void Each_rejection_path_drops_the_whole_file_and_says_why(string label, string text, string reason)
    {
        _ = label;
        using var d = new TempDirectory();
        Write(d, "bad.json", text);
        var (o, fp) = Go(d);
        Assert.Empty(Hq(o));
        Assert.True(Said(fp, "HQ rule pack 'bad.json' REJECTED"), "no rejection line");
        if (reason.Length > 0) Assert.True(Said(fp, reason), $"reason '{reason}' missing from: {string.Join(" / ", fp.Snapshot().Where(e => e.Detail.Contains("REJECTED")).Select(e => e.Detail))}");
        Assert.NotEmpty(Findings(o, "COR-HIDDENVM-01"));
    }

    [Fact]
    public void A_file_over_the_size_cap_is_rejected_and_one_at_the_cap_loads()
    {
        using var d = new TempDirectory();
        Write(d, "big.json", Good + new string(' ', 256 * 1024));
        var (o, fp) = Go(d);
        Assert.Empty(Hq(o));
        Assert.True(Said(fp, "larger than 256 KB"));
        using var d2 = new TempDirectory();
        Write(d2, "ok.json", Good + new string(' ', 256 * 1024 - Good.Length));
        Assert.Single(Hq(Go(d2).Out));
    }

    [Fact]
    public void The_playbook_and_step_caps_admit_exactly_the_limit()
    {
        using var d = new TempDirectory();
        Write(d, "fifty.json", File1(Enumerable.Range(0, 50).Select(i => Pb($"HQ-N{i:00}")).ToArray()));
        var (o, _) = Go(d);
        Assert.Contains("HQ-N49", Coverage(o).Fields["rules"]);
        using var d2 = new TempDirectory();
        var eight = Pb().Replace("""{"name":"Disk file""", string.Concat(Enumerable.Repeat("""{"name":"x","kinds":["FileSeen"],"on":"Path","optional":true},""", 6)) + """{"name":"Disk file""");
        Write(d2, "eight.json", File1(eight));
        Assert.Contains("HQ-HIDDENVM-01", Coverage(Go(d2).Out).Fields["rules"]);
    }

    [Fact]
    public void Sixty_five_files_load_the_first_sixty_four_and_say_so()
    {
        using var d = new TempDirectory();
        for (var i = 0; i < 65; i++) Write(d, $"p{i:00}.json", File1(Pb($"HQ-F{i:00}")));
        var (o, fp) = Go(d);
        var rules = Coverage(o).Fields["rules"]!;
        Assert.Contains("HQ-F63", rules);
        Assert.DoesNotContain("HQ-F64", rules);
        Assert.True(Said(fp, "holds 65 files; only the first 64"));
    }

    [Fact]
    public void A_duplicate_id_across_files_rejects_the_later_file_only()
    {
        using var d = new TempDirectory();
        Write(d, "a.json", File1(Pb("HQ-DUP")));
        Write(d, "b.json", File1(Pb("HQ-DUP")));
        var (o, fp) = Go(d);
        Assert.Single(Hq(o));
        Assert.StartsWith("hq-pack:a.json@", Hq(o)[0].Fields["rule_source"]);
        Assert.True(Said(fp, "'b.json' REJECTED") && Said(fp, "duplicate id 'HQ-DUP'"));
    }

    [Fact]
    public void A_rejected_file_loads_nothing_from_it_even_when_the_first_playbook_is_fine()
    {
        using var d = new TempDirectory();
        Write(d, "half.json", File1(Pb("HQ-GOOD"), Pb("HQ-BAD", anchorWhere: """[{"field":"nope","op":"equals","value":"x"}]""")));
        var (o, _) = Go(d);
        Assert.Empty(Hq(o));
        Assert.DoesNotContain("HQ-GOOD", Coverage(o).Fields["rules"]);
    }

    [Fact]
    public void Playbooks_off_skips_the_packs_too()
    {
        using var d = new TempDirectory();
        Write(d, "hidden.json", Good);
        var (o, fp) = Go(d, off: true);
        Assert.Empty(Findings(o).Where(f => f.Fields["rule_id"]!.StartsWith("HQ-", StringComparison.Ordinal) || f.Fields["rule_id"]!.StartsWith("COR-HIDDEN", StringComparison.Ordinal)));
        Assert.False(Said(fp, "HQ rule pack"));
    }

    [Fact]
    public void A_hostile_regex_neither_hangs_nor_throws()
    {
        using var d = new TempDirectory();
        Write(d, "rx.json", File1(Pb(anchorWhere: """[{"field":"name","op":"regex","value":"^(a+)+$"},{"field":"tag","op":"equals","value":"vminv"}]""")));
        var facts = VmFacts();
        facts.Add(VmInv("/home/raj/" + new string('a', 200_000) + "!/x.vbox"));
        var sw = Stopwatch.StartNew();
        var o = Run(facts, new FootprintLog(), d.Path);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"took {sw.Elapsed}");
        Assert.NotNull(Coverage(o));
    }

    [Fact]
    public void The_operators_and_fields_select_what_they_say()
    {
        using var d = new TempDirectory();
        string W(string cond) => Pb(anchorWhere: $$"""[{"field":"tag","op":"equals","value":"vminv"},{{cond}}]""");
        int Count(string cond) { Write(d, "w.json", File1(W(cond))); return Hq(Go(d).Out).Count; }
        Assert.Equal(1, Count("""{"field":"path","op":"contains","value":"VIRTUALBOX VMS"}"""));
        Assert.Equal(0, Count("""{"field":"path","op":"contains","value":"vmware"}"""));
        Assert.Equal(1, Count("""{"field":"path","op":"in","values":["/x","/home/raj/virtualbox vms/vm1"]}"""));
        Assert.Equal(1, Count("""{"field":"path","op":"exists"}"""));
        Assert.Equal(0, Count("""{"field":"path","op":"exists","value":false}"""));
        Assert.Equal(1, Count("""{"field":"path","op":"regex","value":"vm[0-9]$"}"""));
        Assert.Equal(1, Count("""{"field":"path_depth","op":"gt","value":3}"""));
        Assert.Equal(0, Count("""{"field":"path_depth","op":"lt","value":3}"""));
        Assert.Equal(0, Count("""{"field":"traits","op":"contains","value":"Removable"}"""));
    }

    [Fact]
    public void The_same_pack_gives_byte_identical_output_run_after_run()
    {
        using var d = new TempDirectory();
        Write(d, "a.json", Good);
        Write(d, "b.json", File1(Pb("HQ-OTHER")));
        var a = Dump(Go(d).Out);
        Assert.Equal(a, Dump(Go(d).Out));
        Assert.Equal(a, Dump(Run(VmFacts().AsEnumerable().Reverse().ToList(), new FootprintLog(), d.Path)));
    }
}
