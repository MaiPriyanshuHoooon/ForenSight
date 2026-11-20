using System.Text;
using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P7 gate-1 gaps: hostile pack inputs, rule_source scope, severity ceiling and sidecar read-only (gateway correlation-engine §4b).</summary>
public sealed class CorrelationPackHardeningTests
{
    private const string Vm = "/home/raj/VirtualBox VMs/vm1/vm1.vbox", Disk = "/home/raj/VirtualBox VMs/vm1/vm1.vdi";

    private static Fact VmInv(Severity? sev = null) => new("crossplatform.filecategory", "Virtual Machine Apps", FactClassification.SystemContextMetric,
        Fields(("record_type", "vm inventory"), ("hypervisor", "VirtualBox"), ("vm_name", "vm1"), ("config_path", Vm)), sev);
    private static Fact VmDisk(Severity? sev = null) => new("crossplatform.filecategory", "Virtual Machine Disk Files", FactClassification.SystemContextMetric, Fields(("path", Disk)), sev);

    private const string Steps = """
        "steps":[{"name":"VM","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vminv"}]},
                 {"name":"Disk","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vmdisk"}],"on":"Path","allow_undated":true,"path_rel":"InsidePrev"}]
        """;
    private static string Pb(string id = "HQ-X-01", string head = "", string? steps = null) =>
        $$"""{"id":"{{id}}","name":"n","group":"Hiding","other_explanations":["e"]{{head}},{{steps ?? Steps}}}""";
    private static string File1(string pb) => "{\"playbooks\":[" + pb + "]}";

    private static string Write(TempDirectory d, string name, byte[] bytes)
    {
        Directory.CreateDirectory(Path.Combine(d.Path, "correlation"));
        var p = Path.Combine(d.Path, "correlation", name);
        File.WriteAllBytes(p, bytes);
        return p;
    }
    private static string Write(TempDirectory d, string name, string text) => Write(d, name, Encoding.UTF8.GetBytes(text));

    private static (IReadOnlyList<Fact> Out, FootprintLog Fp) Go(TempDirectory d, params Fact[] facts)
    {
        var fp = new FootprintLog();
        return (Run(facts.Length == 0 ? new[] { VmInv(), VmDisk() } : facts, fp, d.Path), fp);
    }
    private static List<Fact> Hq(IEnumerable<Fact> o) => Findings(o).Where(f => f.Fields["rule_id"]!.StartsWith("HQ-", StringComparison.Ordinal)).ToList();
    private static string Rejections(FootprintLog fp) => string.Join(" / ", fp.Snapshot().Where(e => e.Detail.Contains("was rejected")).Select(e => e.Detail));

    public static IEnumerable<object[]> Hostile()
    {
        yield return new object[] { "empty file", Array.Empty<byte>() };
        yield return new object[] { "binary garbage", new byte[] { 0xFF, 0xFE, 0x00, 0x01, 0x80, 0x90 } };
        yield return new object[] { "array root", Encoding.UTF8.GetBytes("[]") };
        yield return new object[] { "null root", Encoding.UTF8.GetBytes("null") };
        yield return new object[] { "string root", Encoding.UTF8.GetBytes("\"playbooks\"") };
        yield return new object[] { "playbooks not array", Encoding.UTF8.GetBytes("""{"playbooks":{}}""") };
        yield return new object[] { "deep nesting", Encoding.UTF8.GetBytes("{\"playbooks\":" + new string('[', 5000) + new string(']', 5000) + "}") };
        yield return new object[] { "repeated property", Encoding.UTF8.GetBytes("{\"playbooks\":[],\"playbooks\":[]}") };
        yield return new object[] { "playbook is a string", Encoding.UTF8.GetBytes("""{"playbooks":["HQ-X"]}""") };
        yield return new object[] { "trailing garbage", Encoding.UTF8.GetBytes(File1(Pb()) + "}}") };
    }

    [Theory]
    [MemberData(nameof(Hostile))]
    public void Hostile_file_bodies_are_rejected_without_throwing_and_load_nothing(string label, byte[] bytes)
    {
        _ = label;
        using var d = new TempDirectory();
        Write(d, "evil.json", bytes);
        var (o, fp) = Go(d);
        Assert.Empty(Hq(o));
        Assert.Contains("'evil.json' was rejected", Rejections(fp));
        Assert.NotEmpty(Findings(o, "COR-HIDDENVM-01"));
    }

    public static IEnumerable<object[]> BadLimits()
    {
        yield return new object[] { File1(Pb("HQ-" + new string('a', 62))), false };   // 65 chars: over the id cap
        yield return new object[] { File1(Pb("HQ-" + new string('a', 61))), true };    // 64 chars: at the cap
        yield return new object[] { File1(Pb("HQ-")), false };
        yield return new object[] { File1(Pb(head: ",\"min_steps\":3")), false };
        yield return new object[] { File1(Pb(head: ",\"min_steps\":2")), true };
        yield return new object[] { File1(Pb(head: ",\"min_steps\":-1")), false };
        yield return new object[] { File1(Pb(head: ",\"note\":\"" + new string('n', 1001) + "\"")), false };
        yield return new object[] { File1(Pb(head: ",\"episodic\":\"yes\"")), false };
        yield return new object[] { File1(Pb(head: ",\"shared_key\":\"Nope\"")), false };
        yield return new object[] { File1(Pb().Replace("\"name\":\"n\"", "\"name\":\"" + new string('n', 121) + "\"")), false };
        yield return new object[] { File1(Pb().Replace("\"allow_undated\":true", "\"window_minutes\":-5")), false };
        yield return new object[] { File1(Pb().Replace("\"allow_undated\":true", "\"burst_ref\":1")), false };   // refers to itself
        yield return new object[] { File1(Pb().Replace("\"allow_undated\":true", "\"burst_min\":1001")), false };
        yield return new object[] { File1(Pb().Replace("\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vmdisk\"}]", "\"kinds\":[\"FileSeen\"],\"where\":[]"))  , false };
        yield return new object[] { File1(Pb().Replace("\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vmdisk\"}]", "\"kinds\":[],\"where\":null")), false };
        yield return new object[] { File1(Pb().Replace("\"value\":\"vmdisk\"", "\"value\":\"" + new string('v', 513) + "\"")), false };
        yield return new object[] { File1(Pb().Replace("\"value\":\"vmdisk\"", "\"value\":5")), false };
        yield return new object[] { File1(Pb().Replace("\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vmdisk\"}]", "\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"in\",\"values\":[" + string.Join(",", Enumerable.Range(0, 65).Select(i => $"\"v{i}\"")) + "]}]")), false };
        yield return new object[] { File1(Pb().Replace("\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vmdisk\"}]", "\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"in\",\"values\":[1]}]")), false };
        yield return new object[] { File1(Pb().Replace("\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vmdisk\"}]", "\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"ticks\",\"op\":\"gt\",\"value\":\"7\"}]")), false };
        yield return new object[] { File1(Pb().Replace("\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"equals\",\"value\":\"vmdisk\"}]", "\"kinds\":[\"FileSeen\"],\"where\":[{\"field\":\"tag\",\"op\":\"exists\",\"value\":\"maybe\"}]")), false };
    }

    [Theory]
    [MemberData(nameof(BadLimits))]
    public void Boundary_values_load_exactly_when_inside_the_limit(string text, bool loads)
    {
        using var d = new TempDirectory();
        Write(d, "b.json", text);
        var (_, fp) = Go(d);
        Assert.Equal(loads, !Rejections(fp).Contains("'b.json' was rejected"));
    }

    [Fact]
    public void Control_characters_and_long_names_from_the_file_never_reach_the_footprint_raw()
    {
        using var d = new TempDirectory();
        Write(d, "esc.json", "{\"playbooks\":[{\"bad\\u001b[31m\\nINJECT" + new string('x', 500) + "\":1}]}");
        var (_, fp) = Go(d);
        var line = Rejections(fp);
        Assert.Contains("was rejected", line);
        Assert.DoesNotContain('\u001b', line);
        Assert.DoesNotContain('\n', line);
        Assert.True(line.Length < 400, $"line is {line.Length} chars");
    }

    [Fact]
    public void A_folder_named_like_a_pack_and_a_file_whose_name_is_hostile_do_not_break_the_load()
    {
        using var d = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(d.Path, "correlation", "dir.json"));
        Write(d, "ok.json", File1(Pb()));
        // Windows forbids a newline in a file name; the RTL override alone is still hostile there.
        Write(d, OperatingSystem.IsWindows() ? "we‮ird.json" : "we‮ird\n.json", File1(Pb("HQ-Y-01")));
        var (o, _) = Go(d);
        Assert.Equal(2, Hq(o).Count);
    }

    [Fact]
    public void A_utf8_BOM_file_is_rejected_or_loaded_but_never_throws_and_never_half_loads()
    {
        using var d = new TempDirectory();
        Write(d, "bom.json", new byte[] { 0xEF, 0xBB, 0xBF }.Concat(Encoding.UTF8.GetBytes(File1(Pb()))).ToArray());
        var (o, fp) = Go(d);
        Assert.True(Hq(o).Count == 1 ^ Rejections(fp).Contains("was rejected"));
    }

    [Fact]
    public void An_unreadable_file_is_rejected_by_type_only_and_the_rest_still_load()
    {
        if (OperatingSystem.IsWindows()) return;
        using var d = new TempDirectory();
        var bad = Write(d, "a-locked.json", File1(Pb("HQ-LOCK")));
        Write(d, "b-ok.json", File1(Pb()));
        File.SetUnixFileMode(bad, UnixFileMode.None);
        try
        {
            var (o, fp) = Go(d);
            if (Environment.UserName != "root") Assert.Contains("'a-locked.json' was rejected", Rejections(fp));
            Assert.Contains(Hq(o), f => f.Fields["rule_id"] == "HQ-X-01");
            Assert.DoesNotContain("HQ-LOCK", Rejections(fp));
        }
        finally { File.SetUnixFileMode(bad, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
    }

    [Fact]
    public void A_huge_file_is_refused_on_its_size_without_being_parsed()
    {
        using var d = new TempDirectory();
        var p = Write(d, "huge.json", new byte[0]);
        using (var fs = new FileStream(p, FileMode.Open)) fs.SetLength(64L * 1024 * 1024);   // sparse
        var (o, fp) = Go(d);
        Assert.Empty(Hq(o));
        Assert.Contains("larger than 256 KB", Rejections(fp));
    }

    [Fact]
    public void A_pack_finding_is_never_above_High_even_when_every_input_is_Critical()
    {
        using var d = new TempDirectory();
        Write(d, "p.json", File1(Pb()));
        var (o, _) = Go(d, VmInv(Severity.CriticalIoc), VmDisk(Severity.CriticalFde));
        var f = Assert.Single(Hq(o));
        Assert.True(f.Severity is Severity.Medium or Severity.High, $"got {f.Severity}");
    }

    [Fact]
    public void Rule_source_is_on_pack_findings_only_and_on_no_other_fact()
    {
        using var d = new TempDirectory();
        Write(d, "p.json", File1(Pb()));
        var (o, _) = Go(d);
        var withSource = o.Where(f => f.Fields.ContainsKey("rule_source")).ToList();
        var only = Assert.Single(withSource);
        Assert.Equal(Hq(o)[0], only);
        Assert.StartsWith("hq-pack:p.json@", only.Fields["rule_source"]);
        Assert.Equal(8, only.Fields["rule_source"]!.Split('@')[1].Length);
    }

    [Fact]
    public void An_HQ_rule_that_does_not_fire_stamps_nothing_and_a_changed_byte_changes_the_source()
    {
        using var d = new TempDirectory();
        Write(d, "p.json", File1(Pb(steps: Steps.Replace("vminv", "nomatch"))));
        var (o, _) = Go(d);
        Assert.Empty(Hq(o));
        Assert.DoesNotContain(o, f => f.Fields.ContainsKey("rule_source"));
        using var a = new TempDirectory();
        using var b = new TempDirectory();
        Write(a, "p.json", File1(Pb()));
        Write(b, "p.json", File1(Pb()) + " ");
        Assert.NotEqual(Hq(Go(a).Out)[0].Fields["rule_source"], Hq(Go(b).Out)[0].Fields["rule_source"]);
    }

    [Fact]
    public void Two_valid_files_stamp_each_finding_with_its_own_file()
    {
        using var d = new TempDirectory();
        Write(d, "a.json", File1(Pb("HQ-A-01")));
        Write(d, "b.json", File1(Pb("HQ-B-01")));
        var (o, _) = Go(d);
        var by = Hq(o).ToDictionary(f => f.Fields["rule_id"]!, f => f.Fields["rule_source"]!);
        Assert.StartsWith("hq-pack:a.json@", by["HQ-A-01"]);
        Assert.StartsWith("hq-pack:b.json@", by["HQ-B-01"]);
    }

    [Fact]
    public void Loading_a_pack_changes_nothing_in_the_sidecar_folder()
    {
        using var d = new TempDirectory();
        Write(d, "a.json", File1(Pb("HQ-A-01")));
        Write(d, "bad.json", "nope");
        Write(d, "README.md", "x");
        string Snap() => string.Join("\n", Directory.EnumerateFileSystemEntries(d.Path, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.Ordinal)
            .Select(p => $"{p}|{(File.Exists(p) ? new FileInfo(p).Length : -1)}|{File.GetLastWriteTimeUtc(p).Ticks}|{File.GetCreationTimeUtc(p).Ticks}|{(File.Exists(p) ? Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(p))) : "")}"));
        var before = Snap();
        Go(d);
        Go(d);
        Assert.Equal(before, Snap());
    }

    [Fact]
    public void A_missing_sidecar_folder_and_a_path_that_is_a_file_load_nothing_and_throw_nothing()
    {
        var (o, fp) = (Run(new[] { VmInv(), VmDisk() }, new FootprintLog(), "/nonexistent-sidecar-x"), new FootprintLog());
        Assert.Empty(Hq(o));
        using var d = new TempDirectory();
        File.WriteAllText(Path.Combine(d.Path, "correlation"), "i am a file");
        Assert.Empty(Hq(Go(d).Out));
        _ = fp;
    }
}
