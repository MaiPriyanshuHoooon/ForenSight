using System.Diagnostics;
using System.Text;
using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Item 11 fix round: macOS owner fold, Gatekeeper tool-vs-target, pack file/enum/text hardening, Off-host determinism; synthetic facts only.</summary>
public sealed class CorrelationItem11FixTests
{
    private static string Corr => "analyzers.correlation";
    private static readonly DateTime T0 = new(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc);
    private static string L(int min) => T0.AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ss.fffffffzzz");

    // ---- 1: macOS owner path folds like the image path ----
    [Fact]
    public void Mac_c2_owner_command_under_private_tmp_matches_the_folded_image()
    {
        const string img = "/private/tmp/agent";
        var c2 = Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.CriticalIoc, ("remote_address", "203.0.113.50:443"), ("pid", "4321"), ("established", "true"), ("owner_command", img));
        var snap = Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "4321"), ("image", img), ("cmdline", ""));
        var mac = Mod("macos.artifacts", "App Usage", ("app", "Foo"), ("start_utc", L(0)));
        var dl = Mod("crossplatform.browser", "Downloads", ("target_path", img), ("start_utc", L(-5)), ("source_url", "https://example.test/f"));
        Assert.Single(Findings(Run(new[] { c2, snap, dl, mac }), "COR-C2ORIGIN-01"));
    }

    // ---- 2: Gatekeeper tests the target, not the tool ----
    [Theory]
    [InlineData("/usr/bin/xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app")]
    [InlineData("sudo /usr/bin/xattr -dr com.apple.quarantine /Users/raj/Downloads/Foo.app")]
    public void Gatekeeper_an_absolute_xattr_still_anchors(string cmd)
    {
        var h = Mod("linux.artifacts", "Shell Command History", ("shell", "zsh"), ("sequence", "1"), ("command", cmd), ("timestamp_utc", L(0)), ("source_file", "/Users/raj/.zsh_history"));
        var u = Mod("macos.artifacts", "App Usage", ("bundle_id", "com.acme.Foo"), ("start_utc", L(5)));
        Assert.Single(Findings(Run(new[] { h, u }), "COR-GATEKEEPER-01"));
    }

    // ---- pack helpers ----
    private const string Steps = """
        "steps":[{"name":"VM","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vminv"}]},
                 {"name":"Disk","kinds":["FileSeen"],"where":[{"field":"tag","op":"equals","value":"vmdisk"}],"on":"Path","allow_undated":true,"path_rel":"InsidePrev"}]
        """;
    private static string Pack(string group = "Hiding", string head = "", string others = "\"e\"") =>
        "{\"playbooks\":[{\"id\":\"HQ-X-01\",\"name\":\"n\",\"group\":\"" + group + "\",\"other_explanations\":[" + others + "]" + head + "," + Steps + "}]}";
    private static Fact Vm() => Mod("crossplatform.filecategory", "Virtual Machine Apps", ("record_type", "vm inventory"), ("hypervisor", "VirtualBox"), ("vm_name", "vm1"), ("config_path", "/home/raj/vms/vm1/vm1.vbox"));
    private static Fact Disk() => Mod("crossplatform.filecategory", "Virtual Machine Disk Files", ("path", "/home/raj/vms/vm1/vm1.vdi"));
    private static string Dir(TempDirectory d) => Directory.CreateDirectory(Path.Combine(d.Path, "correlation")).FullName;
    private static (IReadOnlyList<Fact> Out, string Log) Go(TempDirectory d)
    {
        var fp = new FootprintLog();
        var o = Run(new[] { Vm(), Disk() }, fp, d.Path);
        return (o, string.Join(" / ", fp.Snapshot().Select(e => e.Detail)));
    }
    private static bool HasHq(IEnumerable<Fact> o) => Findings(o).Any(f => f.Fields["rule_id"]!.StartsWith("HQ-", StringComparison.Ordinal));

    // ---- 3: enums take one defined name ----
    [Theory]
    [InlineData("Hiding,Accounts")]
    [InlineData("7")]
    [InlineData("99")]
    public void Pack_enum_comma_lists_and_numbers_are_rejected(string group)
    {
        using var d = new TempDirectory();
        File.WriteAllText(Path.Combine(Dir(d), "p.json"), Pack(group));
        var (o, log) = Go(d);
        Assert.False(HasHq(o));
        Assert.Contains("was rejected", log);
    }

    [Fact]
    public void Pack_a_plain_enum_name_still_loads()
    {
        using var d = new TempDirectory();
        File.WriteAllText(Path.Combine(Dir(d), "p.json"), Pack("Hiding"));
        Assert.True(HasHq(Go(d).Out));
    }

    // ---- 4: links, FIFOs and oversize ----
    [Fact]
    public void Pack_a_symlink_to_a_valid_pack_is_rejected_not_followed()
    {
        using var d = new TempDirectory();
        var real = Path.Combine(d.Path, "real.json");
        File.WriteAllText(real, Pack());
        File.CreateSymbolicLink(Path.Combine(Dir(d), "link.json"), real);
        var (o, log) = Go(d);
        Assert.False(HasHq(o));
        Assert.Contains("'link.json' was rejected", log);
        Assert.Contains("symbolic link", log);
    }

    [Fact]
    public void Pack_a_symlink_to_an_oversize_file_is_rejected_without_reading_it()
    {
        using var d = new TempDirectory();
        var big = Path.Combine(d.Path, "big.bin");
        File.WriteAllBytes(big, new byte[CorrelationPackSize + 10]);
        File.CreateSymbolicLink(Path.Combine(Dir(d), "big.json"), big);
        Assert.Contains("'big.json' was rejected", Go(d).Log);
    }
    private const int CorrelationPackSize = 256 * 1024;

    [Fact]
    public void Pack_an_oversize_regular_file_is_rejected_after_a_bounded_read()
    {
        using var d = new TempDirectory();
        File.WriteAllBytes(Path.Combine(Dir(d), "big.json"), new byte[CorrelationPackSize + 1]);
        Assert.Contains("larger than 256 KB", Go(d).Log);
    }

    [Fact]
    public void Pack_a_fifo_is_rejected_and_never_hangs_the_scan()
    {
        if (OperatingSystem.IsWindows()) return;
        using var d = new TempDirectory();
        var fifo = Path.Combine(Dir(d), "x.json");
        using (var mk = Process.Start(new ProcessStartInfo("mkfifo") { ArgumentList = { fifo } })!) mk.WaitForExit();
        var run = Task.Run(() => Go(d));
        Assert.True(run.Wait(TimeSpan.FromSeconds(20)), "a FIFO pack hung the loader");
        Assert.Contains("'x.json' was rejected", run.Result.Log);
        Assert.Contains("not a regular file", run.Result.Log);
    }

    // ---- 5: free text without control or bidi characters ----
    [Theory]
    [InlineData(",\"note\":\"a\\nb\"", "\"e\"")]
    [InlineData(",\"note\":\"a\\u202eb\"", "\"e\"")]
    [InlineData("", "\"one\\ntwo\"")]
    public void Pack_free_text_with_control_or_bidi_characters_is_rejected(string head, string others)
    {
        using var d = new TempDirectory();
        File.WriteAllText(Path.Combine(Dir(d), "p.json"), Pack(head: head, others: others));
        var (o, log) = Go(d);
        Assert.False(HasHq(o));
        Assert.Contains("was rejected", log);
    }

    // ---- 6: the file name is cleaned in every line ----
    [Fact]
    public void Pack_file_name_with_a_bidi_override_is_cleaned_in_the_footprint_and_rule_source()
    {
        using var d = new TempDirectory();
        File.WriteAllText(Path.Combine(Dir(d), "ev‮il.json"), Pack());
        var (o, log) = Go(d);
        Assert.DoesNotContain('\u202e', log);
        var f = Assert.Single(Findings(o), x => x.Fields["rule_id"]!.StartsWith("HQ-", StringComparison.Ordinal));
        Assert.DoesNotContain('\u202e', f.Fields["rule_source"]!);
    }

    // ---- 7-9: Off-host determinism, volume label, provider by folder ----
    private static Fact Cont(string module, string path) => new(module, "Encryption & Anti-Forensics", FactClassification.SystemContextMetric,
        Fields(("record_type", "container history"), ("tool", "VeraCrypt"), ("volume_path", path), ("currently_present", "False")));
    private static List<Fact> Off(IEnumerable<Fact> o) => o.Where(f => f.ModuleId == Corr && f.SubArtifact == "Off-host Evidence").ToList();

    [Fact]
    public void Off_host_source_is_the_ordinal_minimum_whatever_the_input_order()
    {
        var a = Cont("zzz.module", "/Volumes/A/x.hc");
        var b = Cont("aaa.module", "/Volumes/A/x.hc");
        Assert.Equal("aaa.module", Assert.Single(Off(Run(new[] { a, b }))).Fields["source_module"]);
        Assert.Equal("aaa.module", Assert.Single(Off(Run(new[] { b, a }))).Fields["source_module"]);
    }

    [Theory]
    [InlineData("/media/raj/USBKEY/a.hc", "/media/raj/USBKEY")]
    [InlineData("/run/media/raj/USBKEY/a.hc", "/run/media/raj/USBKEY")]
    [InlineData("/Volumes/USBKEY/a.hc", "/Volumes/USBKEY")]
    public void Off_host_volume_is_the_label_segment(string path, string volume) =>
        Assert.Equal(volume, Assert.Single(Off(Run(new[] { Cont("crossplatform.encryption", path) }))).Fields["location"]);

    private static Fact Census(string root) => Mod("crossplatform.filecategory", "Cloud-Sync", ("record_type", "cloud-only file census"), ("cloud_root", root), ("cloud_only_files", "5"), ("files_sampled", "9"));

    [Fact]
    public void Off_host_cloud_provider_matches_a_folder_name_not_a_substring()
    {
        Assert.Equal("/Users/megan/Documents/x", Assert.Single(Off(Run(new[] { Census("/Users/megan/Documents/x") }))).Fields["location"]);
        Assert.StartsWith("MEGA (", Assert.Single(Off(Run(new[] { Census("/Users/megan/MEGA") }))).Fields["location"]);
        Assert.StartsWith("OneDrive (", Assert.Single(Off(Run(new[] { Census("/Users/raj/Library/CloudStorage/OneDrive-Contoso") }))).Fields["location"]);
    }

    // ---- 10: one watchlist disclosure line ----
    [Fact]
    public void Crypto_watchlist_is_disclosed_once_whether_or_not_the_keyword_analyzer_already_did()
    {
        using var d = new TempDirectory();
        var wl = Directory.CreateDirectory(Path.Combine(d.Path, "crypto-addresses")).FullName;
        File.WriteAllText(Path.Combine(wl, "known.txt"), "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq\n");
        int Lines(FootprintLog fp) => fp.Snapshot().Count(e => e.Detail.Contains("crypto address watchlist", StringComparison.Ordinal));
        var alone = new FootprintLog();
        Run(new[] { Vm() }, alone, d.Path);
        Assert.Equal(1, Lines(alone));
        var seeded = new FootprintLog();
        seeded.Record(FootprintKind.Other, "analyzers.keywordhash", "Keyword/Hash: loaded crypto address watchlist 'known.txt'");
        Run(new[] { Vm() }, seeded, d.Path);
        Assert.Equal(1, Lines(seeded));
    }
}
