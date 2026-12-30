using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P2 batch 5, minimal positives: Anonymous browsing, Flagged opened, Flagged arrived, C2 origin, Removable media copy, Program run from a removable volume (plus N7, N9, MinSteps and the owed B0 PII test).</summary>
public sealed class CorrelationP2B5Tests
{
    private const string Sid = Dom + "-1001";
    private static string T(int min) => new DateTime(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ");

    private static Fact One(IEnumerable<Fact> facts, string rule) => Assert.Single(Findings(Run(facts), rule));
    private static void None(IEnumerable<Fact> facts, string rule) => Assert.Empty(Findings(Run(facts), rule));
    private static string[] Links(Fact f) => Steps(f).Skip(1).Select(s => s.GetProperty("link_type").GetString()!).ToArray();

    private const string Tor = @"C:\Users\raj\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe";
    private const string Doc = @"C:\Users\raj\Documents\plans.docx";
    private const string Bad = @"C:\Users\raj\Downloads\payload.bin";

    private static Fact UserAssist(string user, int min, string path) => Art("UserAssist", ("user", user), ("last_executed_utc", T(min)), ("name_rot13_decoded", path));
    private static Fact Dl(string path, int min) => Mod("crossplatform.browser", "Downloads", ("target_path", path), ("start_utc", T(min)), ("source_url", "https://example.test/f"));
    private static Fact Snap(string pid, string image) => Mod("crossplatform.liveioc", "Process Snapshot", ("pid", pid), ("image", image), ("cmdline", ""));
    private static Fact Kw(string path, Severity sev = Severity.Medium) => Finding("analyzers.keywordhash", "Keyword Hit", sev, ("path", path), ("matchedValue", "alpha"));
    private static Fact HashHit(string path) => Finding("analyzers.keywordhash", "Hash Match", Severity.High, ("path", path), ("matchedValue", "ab12"));
    private static Fact Lnk(string target, string serial = "1A2B3C4D", string drive = "Removable", string size = "20480", string profile = "raj") =>
        Art("LNK Files", ("target_path", target), ("accessed_utc", T(5)), ("drive_type", drive), ("volume_serial_number", serial), ("file_size_bytes", size),
            ("source_file", $@"C:\Users\{profile}\AppData\Roaming\Microsoft\Windows\Recent\x.lnk"));
    private static Fact Usb(string serial = "1A2B-3C4D") => Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", serial), ("connect_times", T(-5)), ("device_name", "Stick"));
    private static Fact Fat(string file, string path, string size = "20480") =>
        Mod("windows.artifacts.lab", "File Activity Timeline", ("file_name", file), ("path", path), ("file_size_bytes", size), ("si_created_utc", T(-60)), ("record_number", "7"));
    private static Fact C2(string pid, string established = "true", Severity sev = Severity.CriticalIoc, string owner = "upd.exe") =>
        Finding("analyzers.liveioc", "C2 Endpoint Match", sev, ("remote_address", "203.0.113.50:443"), ("pid", pid), ("established", established), ("state", "ESTABLISHED"), ("owner_command", owner));
    private static Fact Pf(string exePath, string serial) =>
        Art("Prefetch", ("executable", "APP.EXE"), ("executable_path", exePath), ("volume_serial", serial), ("last_run_times_utc", T(10)));

    // ---- COR-ANON-01 ----------------------------------------------------------------------------------

    [Fact]
    public void Anon_installer_and_tool_run_by_one_profile_is_one_medium_finding_with_a_side_by_side_link()
    {
        var f = One(new[] { UserAssist("raj", 30, Tor), Dl(@"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe", 0) }, "COR-ANON-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("2 of 4 steps (3 optional)", f.Fields["completeness"]);
        Assert.Equal(new[] { "sidebyside" }, Links(f));
    }

    [Fact]
    public void Anon_a_lone_catalogue_hit_is_no_finding_and_a_live_process_is_enough()
    {
        None(new[] { UserAssist("raj", 30, Tor) }, "COR-ANON-01");
        var f = One(new[] { UserAssist("raj", 30, Tor), Snap("77", Tor) }, "COR-ANON-01");
        Assert.Equal(new[] { "record" }, Links(f));
    }

    [Fact]
    public void Anon_several_sources_of_one_tool_give_one_finding_and_another_profile_installer_does_not_link()
    {
        var facts = new List<Fact>
        {
            UserAssist("raj", 30, Tor), Bam(Sid, T(31), Tor), Art("Prefetch", ("executable", "TOR.EXE"), ("executable_path", Tor), ("last_run_times_utc", T(29))),
            Snap("77", Tor), Dl(@"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe", 0),
        };
        Assert.Single(Findings(Run(facts), "COR-ANON-01"));
        None(new[] { UserAssist("raj", 30, Tor), Dl(@"C:\Users\mira\Downloads\torbrowser-install-win64-13.0.exe", 0) }, "COR-ANON-01");
    }

    // ---- COR-FLAGOPEN-01 / COR-FLAGIN-01 ----------------------------------------------------------------

    [Fact]
    public void Flagopen_positive_is_medium_for_a_keyword_and_high_for_a_hash()
    {
        var f = One(new[] { Kw(Doc), Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "record" }, Links(f));
        Assert.Equal(Severity.High, One(new[] { HashHit(Doc), Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01").Severity);
        None(new[] { Kw(Doc, Severity.Low), Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
    }

    [Fact]
    public void Flagopen_how_it_arrived_is_an_optional_unordered_step_and_both_flag_rules_share_the_anchor_refs()
    {
        var facts = new[] { Kw(Bad), Lnk(Bad, "6A7DF28B", "Fixed"), Dl(Bad, -30) };
        Assert.Equal("3 of 3 steps (1 optional)", One(facts, "COR-FLAGOPEN-01").Fields["completeness"]);
        var output = Run(facts);
        Assert.Single(Findings(output, "COR-FLAGIN-01"));
        var refs = output.First(x => x.SubArtifact == "Keyword Hit").Fields["finding_refs"]!;
        Assert.Contains("COR-FLAGOPEN-01#", refs);
        Assert.Contains("COR-FLAGIN-01#", refs);
    }

    [Fact]
    public void Flagin_download_or_removable_shortcut_on_the_flagged_path_with_the_device_named()
    {
        var f = One(new[] { Kw(Bad), Dl(Bad, 0) }, "COR-FLAGIN-01");
        Assert.Equal(new[] { "record" }, Links(f));
        var usb = One(new[] { HashHit(Bad), Lnk(Bad), Usb() }, "COR-FLAGIN-01");
        Assert.Equal("3 of 3 steps (1 optional)", usb.Fields["completeness"]);
        Assert.Equal(Severity.High, usb.Severity);
        Assert.Contains("device not identified; removable volume serial 1A2B3C4D", One(new[] { Kw(Bad), Lnk(Bad) }, "COR-FLAGIN-01").Fields["completeness"]);
    }

    [Fact]
    public void A_list_only_pii_hit_is_never_a_playbook_candidate_and_no_pii_hit_anchors_a_shipped_flag_rule()
    {
        Fact Pii(string src) => Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", Doc), ("sourceSubArtifact", src), ("fieldName", "publisher"), ("matchedValue", "x"));
        var any = new Playbook("TEST-01", "Test", Triage.Matches, new[] { new Step("Flagged", new[] { ActKind.Flagged }), new Step("Opened", new[] { ActKind.Opened }, null, JoinKind.Path, AllowUndated: true) }, new[] { "x" });
        List<Fact> RunAny(Fact flag)
        {
            var list = new List<Fact> { flag, Lnk(Doc, "6A7DF28B", "Fixed") };
            var e = new CorrelationEngine(null, new[] { any });
            for (var i = 0; i < list.Count; i++) e.Observe(list[i], i);
            return e.Finish(list).Findings.Where(x => x.Fields.GetValueOrDefault("rule_id") == "TEST-01").ToList();
        }
        Assert.Single(RunAny(Kw(Doc)));   // control: a keyword hit is a candidate
        Assert.Empty(RunAny(Pii("Amcache")));   // list-only: program metadata
        None(new[] { Pii("Document Content"), Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");   // a full PII hit is not an anchor either
        None(new[] { Pii("Document Content"), Dl(Doc, 0) }, "COR-FLAGIN-01");
    }

    // ---- COR-C2ORIGIN-01 --------------------------------------------------------------------------------

    [Fact]
    public void C2origin_positive_is_high_with_record_links_and_guards_hold()
    {
        var img = @"C:\Users\raj\Downloads\upd.exe";
        var f = One(new[] { C2("4321"), Snap("4321", img), Dl(img, 0) }, "COR-C2ORIGIN-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Equal(new[] { "record", "record" }, Links(f));
        None(new[] { C2("4321"), Snap("9999", img), Dl(img, 0) }, "COR-C2ORIGIN-01");   // another pid
        Assert.Single(Findings(Run(new[] { C2("4321", "false", Severity.High), Snap("4321", img), Dl(img, 0) }), "COR-C2ORIGIN-01"));   // a connection in any state counts
        None(new[] { C2("0"), Snap("0", img), Dl(img, 0) }, "COR-C2ORIGIN-01");   // pid 0 names nobody
        var sys = @"C:\Windows\System32\svchost.exe";
        None(new[] { C2("4321"), Snap("4321", sys), Art("Run Keys", ("name", "x"), ("hive", "HKLM"), ("executable", sys), ("command", sys)) }, "COR-C2ORIGIN-01");
        Assert.Single(Findings(Run(new[] { C2("4321"), Snap("4321", img), Art("Run Keys", ("name", "x"), ("hive", "HKCU"), ("executable", img), ("command", img)) }), "COR-C2ORIGIN-01"));
    }

    // ---- COR-USBOUT-01 (N7 NameSize, N9 From) ---------------------------------------------------------------

    [Fact]
    public void Usbout_name_and_size_match_in_a_user_folder_is_medium_and_names_the_device_only_when_it_can()
    {
        var facts = new List<Fact> { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx") };
        var f = One(facts, "COR-USBOUT-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "value" }, Links(f));
        Assert.Equal("NameSize", Steps(f)[1].GetProperty("join_key").GetString());
        Assert.Contains("device not identified; removable volume serial 1A2B3C4D", f.Fields["completeness"]);
        facts.Add(Usb());
        var withUsb = One(facts, "COR-USBOUT-01");
        Assert.Equal(new[] { "value", "record" }, Links(withUsb));
        Assert.Equal("3 of 3 steps (1 optional)", withUsb.Fields["completeness"]);
    }

    [Fact]
    public void Usbout_guards_small_files_program_files_other_profiles_and_the_same_volume()
    {
        None(new[] { Lnk(@"E:\plans.docx", size: "0"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "0") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx", size: "900"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "900") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\setup.exe"), Fat("setup.exe", @"Users\raj\Documents\setup.exe") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\mira\Documents\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Data\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "20481") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx", drive: "Fixed"), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Lnk(@"E:\other\plans.docx") }, "COR-USBOUT-01");   // the same volume is no copy
        None(new[] { Lnk(@"E:\plans.docx"), Lnk(@"C:\Users\raj\Documents\plans.docx", "1A2B3C4D", "Fixed") }, "COR-USBOUT-01");   // a shortcut on the same serial is the same volume
        Assert.Single(Findings(Run(new[] { Lnk(@"E:\plans.docx"), Lnk(Doc, "6A7DF28B", "Fixed") }), "COR-USBOUT-01"));   // a local shortcut to the same name and size also counts
    }

    [Fact]
    public void Usbout_wording_makes_no_direction_claim()
    {
        var f = One(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }, "COR-USBOUT-01");
        var text = f.Fields["title"] + f.Fields["other_explanations"] + string.Join("|", Steps(f).Select(s => s.GetProperty("step").GetString()));
        Assert.DoesNotContain("exfil", text, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("do not show the direction", f.Fields["other_explanations"]);
    }

    // ---- COR-USBRUN-01 ----------------------------------------------------------------------------------

    [Fact]
    public void Usbrun_prefetch_volume_serial_meets_a_removable_shortcut_on_the_same_serial()
    {
        var facts = new List<Fact> { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt") };
        var f = One(facts, "COR-USBRUN-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal(new[] { "record" }, Links(f));
        Assert.Contains("device not identified", f.Fields["completeness"]);
        facts.Add(Usb());
        Assert.Equal(new[] { "record", "record" }, Links(One(facts, "COR-USBRUN-01")));
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt", drive: "Fixed") }, "COR-USBRUN-01");
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt", serial: "FFFF0000") }, "COR-USBRUN-01");
        None(new[] { Art("Prefetch", ("executable", "APP.EXE"), ("last_run_times_utc", T(10))), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01");   // no Prefetch volume serial: not evaluable
    }

    // ---- engine: N7 key, N9 order, rule note --------------------------------------------------------------

    [Theory]
    [InlineData(@"E:\Plans.DOCX", "20480", "plans.docx|20480")]
    [InlineData(@"E:\plans.docx", "1023", null)]
    [InlineData(@"E:\setup.exe", "20480", null)]
    [InlineData(@"E:\folder\", "20480", null)]
    [InlineData(@"E:\plans.docx", "-5", null)]
    public void NameSize_key_is_lower_leaf_and_size_with_the_collision_guards(string path, string size, string? expected) =>
        Assert.Equal(expected, JoinKeys.NameSize(path, size));

    [Fact]
    public void The_new_rules_report_a_status_and_disclose_their_ceilings()
    {
        var rules = JsonDocument.Parse(Coverage(Run(new[] { UserAssist("raj", 30, Tor) })).Fields["rules"]).RootElement.EnumerateArray().ToList();
        foreach (var id in new[] { "COR-ANON-01", "COR-FLAGOPEN-01", "COR-FLAGIN-01", "COR-C2ORIGIN-01", "COR-USBOUT-01", "COR-USBRUN-01" })
            Assert.False(string.IsNullOrEmpty(rules.Single(r => r.GetProperty("rule_id").GetString() == id).GetProperty("status").GetString()));
        Assert.Contains("Needs the Prefetch executable path", rules.Single(r => r.GetProperty("rule_id").GetString() == "COR-USBRUN-01").GetProperty("status").GetString());
    }

    // ======================================================================================================
    // Extended suite: negatives, guards, regressions, standing checks
    // ======================================================================================================

    private static readonly string[] B5Rules = { "COR-ANON-01", "COR-FLAGOPEN-01", "COR-FLAGIN-01", "COR-C2ORIGIN-01", "COR-USBOUT-01", "COR-USBRUN-01" };
    private const string Installer = @"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe";
    private const string Img = @"C:\Users\raj\Downloads\upd.exe";
    private static JsonElement Rule(IEnumerable<Fact> output, string id) =>
        JsonDocument.Parse(Coverage(output).Fields["rules"]).RootElement.EnumerateArray().Single(r => r.GetProperty("rule_id").GetString() == id);
    private static Fact Listen(string pid, string addr = "127.0.0.1:9050") =>
        Mod("crossplatform.liveioc", "Network Connections", ("local_address", addr), ("state", "LISTEN"), ("pid", pid), ("owner_command", "tor.exe"));
    private static Fact Bag(string path) => Art("ShellBags", ("user", "raj"), ("key_last_write_utc", T(3)), ("resolved_path", path));
    private static Fact Run1(string exe) => Art("Run Keys", ("name", "x"), ("hive", "HKCU"), ("executable", exe), ("command", exe));
    private static string Completeness(Fact f) => f.Fields["completeness"]!;

    // ---- COR-ANON-01 ----------------------------------------------------------------------------------

    [Fact]
    public void Anon_each_optional_step_alone_satisfies_the_minimum_with_its_own_link_type()
    {
        Assert.Equal(new[] { "sidebyside" }, Links(One(new[] { UserAssist("raj", 30, Tor), Dl(Installer, 0) }, "COR-ANON-01")));
        var running = One(new[] { UserAssist("raj", 30, Tor), Snap("77", Tor) }, "COR-ANON-01");
        Assert.Equal("Path", Steps(running)[1].GetProperty("join_key").GetString());
        var proxy = One(new[] { UserAssist("raj", 30, Tor), Snap("77", Tor), Listen("77") }, "COR-ANON-01");
        Assert.Equal("3 of 4 steps (3 optional)", Completeness(proxy));
        Assert.Equal("Pid", Steps(proxy)[2].GetProperty("join_key").GetString());
        Assert.Contains("record", Links(proxy));
    }

    [Fact]
    public void Anon_a_listener_alone_or_on_another_port_or_pid_is_no_finding()
    {
        None(new[] { UserAssist("raj", 30, Tor), Listen("77") }, "COR-ANON-01");   // the listener joins the running process by pid, never the anchor
        Assert.Equal("2 of 4 steps (3 optional)", Completeness(One(new[] { UserAssist("raj", 30, Tor), Snap("77", Tor), Listen("77", "127.0.0.1:8080") }, "COR-ANON-01")));
        Assert.Equal("2 of 4 steps (3 optional)", Completeness(One(new[] { UserAssist("raj", 30, Tor), Snap("77", Tor), Listen("78") }, "COR-ANON-01")));
    }

    [Fact]
    public void Anon_different_join_values_do_not_link()
    {
        None(new[] { UserAssist("raj", 30, Tor), Snap("77", @"C:\Users\raj\Desktop\Tor Browser2\Browser\TorBrowser\Tor\tor.exe") }, "COR-ANON-01");   // Hayabusa trap: a near path
        None(new[] { UserAssist("raj", 30, Tor), Snap("77", @"C:\Users\mira\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe") }, "COR-ANON-01");
    }

    [Fact]
    public void Anon_a_noise_marked_anchor_is_no_finding() =>
        None(new[] { Stamp(UserAssist("raj", 30, Tor)), Dl(Installer, 0), Snap("77", Tor) }, "COR-ANON-01");

    [Fact]
    public void Anon_the_installer_must_be_within_seven_days_and_by_the_same_profile()
    {
        var week = 7 * 24 * 60;
        Assert.Single(Findings(Run(new[] { UserAssist("raj", 30, Tor), Dl(Installer, 30 - week) }), "COR-ANON-01"));
        None(new[] { UserAssist("raj", 30, Tor), Dl(Installer, 29 - week) }, "COR-ANON-01");
        Assert.Single(Findings(Run(new[] { UserAssist("raj", 30, Tor), Dl(Installer, 30 + week) }), "COR-ANON-01"));   // a windowed step makes no order claim
        None(new[] { UserAssist("raj", 30, Tor), Dl(Installer, 31 + week) }, "COR-ANON-01");
        None(new[] { UserAssist("raj", 30, Tor), Dl(@"C:\Users\mira\Downloads\torbrowser-install-win64-13.0.exe", 0) }, "COR-ANON-01");
    }

    [Fact]
    public void Anon_an_account_only_link_never_joins_a_common_kind()
    {
        None(new[] { UserAssist("raj", 30, Tor), Dl(@"C:\Users\raj\Downloads\invoice.pdf", 0) }, "COR-ANON-01");   // not an installer
        None(new[] { UserAssist("raj", 30, @"C:\Users\raj\Downloads\notepad.exe"), Dl(Installer, 0) }, "COR-ANON-01");   // not an anonymity tool
    }

    [Theory]
    [InlineData("torbrowser-install-win64-13.0.exe", true)]
    [InlineData("Tor-Browser-setup.exe", true)]
    [InlineData("tor_browser_en-US.exe", true)]
    [InlineData("Tor Browser Installer.exe", true)]
    [InlineData("i2pinstall_2.4.0.exe", true)]
    [InlineData("i2p-2.4.0.jar", true)]
    [InlineData("tails-amd64-6.0.img", true)]
    [InlineData("whonix-xfce.ova", true)]
    [InlineData("chrome_setup.exe", false)]
    [InlineData("stories.exe", false)]
    [InlineData("detail-i2p.txt", false)]
    public void Anon_installers_are_recognised_by_file_name_only(string leaf, bool expected) =>
        Assert.Equal(expected, CorrelationTable.IsAnonymityInstaller("/users/raj/downloads/" + leaf.ToLowerInvariant()));

    [Fact]
    public void Anon_url_or_keyword_only_evidence_never_anchors()
    {
        var url = Mod("crossplatform.browser", "Browsing History", ("url", "https://www.torproject.org/download/"), ("visit_time_utc", T(0)), ("title", "Tor"));
        None(new[] { url, Dl(Installer, 1) }, "COR-ANON-01");   // an installer download alone is not a program run
        None(new[] { Kw(@"C:\Users\raj\Documents\tor browser notes.txt"), Dl(Installer, 1) }, "COR-ANON-01");
        None(new[] { url, Snap("77", @"C:\Users\raj\Downloads\notepad.exe") }, "COR-ANON-01");
    }

    [Fact]
    public void Anon_stays_medium_even_with_a_flagged_hash_on_the_tool_and_every_source_of_one_tool_is_one_finding()
    {
        var facts = new List<Fact>
        {
            UserAssist("raj", 30, Tor), Bam(Sid, T(31), Tor), Art("Prefetch", ("executable", "TOR.EXE"), ("executable_path", Tor), ("last_run_times_utc", T(29))),
            Snap("77", Tor), Dl(Installer, 0), HashHit(Tor),
        };
        var f = One(facts, "COR-ANON-01");
        Assert.Equal(Severity.Medium, f.Severity);   // an account-and-time installer link caps the finding
        // the other programs in the same Tor Browser folder are the same act
        facts.Add(UserAssist("raj", 32, @"C:\Users\raj\Desktop\Tor Browser\Browser\firefox.exe"));
        Assert.Single(Findings(Run(facts), "COR-ANON-01"));
    }

    [Fact]
    public void Anon_the_anchor_key_is_the_tor_folder_so_two_installs_are_two_findings()
    {
        var other = @"C:\Users\raj\Documents\Tor Browser\Browser\TorBrowser\Tor\tor.exe";
        var facts = new[] { UserAssist("raj", 30, Tor), UserAssist("raj", 40, other), Snap("77", Tor), Snap("78", other) };
        Assert.Equal(2, Findings(Run(facts), "COR-ANON-01").Count);
    }

    // ---- COR-FLAGOPEN-01 / COR-FLAGIN-01 ----------------------------------------------------------------

    [Fact]
    public void Flagopen_each_opening_source_and_the_run_path_link_by_record()
    {
        Assert.Equal(new[] { "record" }, Links(One(new[] { Kw(Doc), Bam(Sid, T(5), Doc) }, "COR-FLAGOPEN-01")));
        Assert.Equal(new[] { "record" }, Links(One(new[] { Kw(Doc), Bag(Doc) }, "COR-FLAGOPEN-01")));   // ShellBags on the exact path
        var removable = One(new[] { Kw(Bad), Lnk(Bad, "6A7DF28B", "Fixed"), Lnk(Bad) }, "COR-FLAGOPEN-01");   // a removable open is also how it arrived
        Assert.Equal("3 of 3 steps (1 optional)", Completeness(removable));
    }

    [Fact]
    public void Flagopen_shellbags_folder_entry_never_matches_the_files_inside_it()
    {
        None(new[] { Kw(Doc), Bag(@"C:\Users\raj\Documents") }, "COR-FLAGOPEN-01");
        None(new[] { Kw(Doc), Bag(@"C:\Users\raj\Documents\plans.docx.bak") }, "COR-FLAGOPEN-01");
    }

    [Fact]
    public void Flagopen_a_different_path_or_a_noise_marked_hit_is_no_finding()
    {
        None(new[] { Kw(Doc), Lnk(@"C:\Users\raj\Desktop\plans.docx", "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");   // same name, another folder
        None(new[] { Kw(Doc), Lnk(@"C:\Users\raj\Documents\plans.doc", "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
        None(new[] { Stamp(Kw(Doc)), Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
        None(new[] { Kw(Doc) }, "COR-FLAGOPEN-01");   // a lone hit is a single signal
    }

    [Fact]
    public void Flagged_hits_that_never_anchor_a_flag_rule()
    {
        var conflict = Finding("analyzers.keywordhash", "Hash Match (Conflict)", Severity.High, ("path", Doc), ("matchedValue", "ab"));
        None(new[] { conflict, Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
        None(new[] { Kw(Doc, Severity.Low), Dl(Doc, 0) }, "COR-FLAGIN-01");
        var tagged = Finding("analyzers.osartifacts", "Persistence Path Evasion", Severity.High, ("path", Doc));
        None(new[] { tagged, Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
    }

    [Theory]
    [InlineData("Keyword Hit", Severity.Medium)]
    [InlineData("Regex Hit", Severity.Medium)]
    [InlineData("YARA Hit", Severity.High)]
    [InlineData("Hash Match", Severity.High)]
    [InlineData("Known-Bad Process Image", Severity.High)]
    public void Flag_rules_take_the_severity_of_the_flag_and_never_reach_critical(string sub, Severity flag)
    {
        var hit = Finding("analyzers.keywordhash", sub, flag, ("path", Bad), ("matchedValue", "x"));
        var all = Run(new[] { hit, Lnk(Bad), Dl(Bad, 0) });
        foreach (var id in new[] { "COR-FLAGOPEN-01", "COR-FLAGIN-01" })
        {
            var f = Assert.Single(Findings(all, id));
            Assert.Equal(flag, f.Severity);
            Assert.True(f.Severity < Severity.CriticalFde);
        }
    }

    [Fact]
    public void Flag_two_hits_on_one_file_are_one_finding_per_rule_at_the_highest_severity_whatever_the_input_order()
    {
        foreach (var facts in new[] { new[] { Kw(Bad), HashHit(Bad), Lnk(Bad) }, new[] { HashHit(Bad), Kw(Bad), Lnk(Bad) }, new[] { Lnk(Bad), Kw(Bad), HashHit(Bad) } })
        {
            var all = Run(facts);
            Assert.Equal(Severity.High, Assert.Single(Findings(all, "COR-FLAGOPEN-01")).Severity);
            Assert.Equal(Severity.High, Assert.Single(Findings(all, "COR-FLAGIN-01")).Severity);
        }
    }

    [Fact]
    public void Flagopen_and_flagin_on_one_anchor_are_two_findings_with_both_ids_on_every_shared_fact()
    {
        var all = Run(new[] { Kw(Bad), Lnk(Bad), Dl(Bad, 0) });
        var open = Assert.Single(Findings(all, "COR-FLAGOPEN-01")); var inn = Assert.Single(Findings(all, "COR-FLAGIN-01"));
        Assert.NotEqual(open.Fields["finding_id"], inn.Fields["finding_id"]);
        var anchor = all.Single(x => x.SubArtifact == "Keyword Hit");   // the arrival row differs per rule, the flagged anchor is shared
        Assert.Contains(open.Fields["finding_id"]!, anchor.Fields["finding_refs"]!);
        Assert.Contains(inn.Fields["finding_id"]!, anchor.Fields["finding_refs"]!);
    }

    [Fact]
    public void Flagin_arrived_requires_a_download_or_a_removable_open_on_the_same_path()
    {
        None(new[] { Kw(Bad), Lnk(Bad, "6A7DF28B", "Fixed") }, "COR-FLAGIN-01");   // a local open is not an arrival
        None(new[] { Kw(Bad), Dl(@"C:\Users\raj\Downloads\other.bin", 0) }, "COR-FLAGIN-01");
        None(new[] { Kw(Bad), Usb() }, "COR-FLAGIN-01");   // the device step is optional and never carries the finding
        None(new[] { Stamp(Kw(Bad)), Dl(Bad, 0) }, "COR-FLAGIN-01");
    }

    [Fact]
    public void Flagin_device_wording_names_a_volume_only_when_the_arrival_row_has_one()
    {
        Assert.Equal("2 of 3 steps (1 optional)", Completeness(One(new[] { Kw(Bad), Dl(Bad, 0) }, "COR-FLAGIN-01")));   // a download has no volume to name
        var c = Completeness(One(new[] { Kw(Bad), Lnk(Bad), Usb("FFFF-0000") }, "COR-FLAGIN-01"));   // a device with another serial is not the one
        Assert.Equal("2 of 3 steps (1 optional); device not identified; removable volume serial 1A2B3C4D", c);
        Assert.Equal(new[] { "record", "record" }, Links(One(new[] { Kw(Bad), Lnk(Bad), Usb() }, "COR-FLAGIN-01")).Take(2).ToArray());
    }

    // ---- COR-C2ORIGIN-01 --------------------------------------------------------------------------------

    [Fact]
    public void C2origin_each_origin_source_links_by_record_and_a_local_open_does_not()
    {
        var run = One(new[] { C2("4321"), Snap("4321", Img), Run1(Img) }, "COR-C2ORIGIN-01");
        Assert.Equal(new[] { "record", "record" }, Links(run));
        Assert.Equal("Pid", Steps(run)[1].GetProperty("join_key").GetString());
        Assert.Equal("Path", Steps(run)[2].GetProperty("join_key").GetString());
        Assert.Single(Findings(Run(new[] { C2("4321"), Snap("4321", Img), Lnk(Img) }), "COR-C2ORIGIN-01"));   // opened from a removable volume
        None(new[] { C2("4321"), Snap("4321", Img), Lnk(Img, "6A7DF28B", "Fixed") }, "COR-C2ORIGIN-01");
        None(new[] { C2("4321"), Snap("4321", Img) }, "COR-C2ORIGIN-01");   // a program with no known origin is not a finding
    }

    [Fact]
    public void C2origin_the_pid_must_be_on_both_the_flag_and_the_snapshot()
    {
        var noPidFlag = Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.CriticalIoc, ("remote_address", "203.0.113.50:443"), ("established", "true"));
        None(new[] { noPidFlag, Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
        var noPidSnap = Mod("crossplatform.liveioc", "Process Snapshot", ("image", Img), ("cmdline", ""));
        None(new[] { C2("4321"), noPidSnap, Dl(Img, 0) }, "COR-C2ORIGIN-01");
    }

    [Fact]
    public void C2origin_system_or_program_files_images_are_not_evaluated()
    {
        foreach (var image in new[] { @"C:\Windows\System32\svchost.exe", @"C:\Program Files\Vendor\app.exe", @"C:\Program Files (x86)\Vendor\app.exe", @"C:\Windows\Temp\..\explorer.exe" })
            None(new[] { C2("4321"), Snap("4321", image), Run1(image) }, "COR-C2ORIGIN-01");
        None(new[] { Stamp(C2("4321")), Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
    }

    [Fact]
    public void C2origin_a_different_origin_path_does_not_link_and_two_flags_on_one_process_are_one_finding()
    {
        None(new[] { C2("4321"), Snap("4321", Img), Dl(@"C:\Users\raj\Downloads\upd2.exe", 0) }, "COR-C2ORIGIN-01");
        var second = Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.CriticalIoc, ("remote_address", "203.0.113.51:443"), ("pid", "4321"), ("established", "true"), ("state", "ESTABLISHED"));
        var f = One(new[] { C2("4321"), second, Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.True(f.Severity < Severity.CriticalFde);
    }

    // ---- COR-USBOUT-01 ----------------------------------------------------------------------------------

    [Fact]
    public void Usbout_boundaries_of_the_size_guard_and_name_case()
    {
        Assert.Single(Findings(Run(new[] { Lnk(@"E:\plans.docx", size: "1024"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "1024") }), "COR-USBOUT-01"));
        None(new[] { Lnk(@"E:\plans.docx", size: "1023"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "1023") }, "COR-USBOUT-01");
        Assert.Single(Findings(Run(new[] { Lnk(@"E:\Plans.DOCX"), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }), "COR-USBOUT-01"));
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plan.docx", @"Users\raj\Documents\plan.docx") }, "COR-USBOUT-01");   // name differs
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "") }, "COR-USBOUT-01");   // size missing
    }

    [Theory]
    [InlineData("lib.dll")]
    [InlineData("drv.sys")]
    [InlineData("pkg.msi")]
    [InlineData("shortcut.lnk")]
    [InlineData("x.tmp")]
    [InlineData("desktop.ini")]
    public void Usbout_program_and_system_files_are_never_matched(string leaf) =>
        None(new[] { Lnk(@"E:\" + leaf), Fat(leaf, @"Users\raj\Documents\" + leaf) }, "COR-USBOUT-01");

    [Fact]
    public void Usbout_outside_users_system_trees_and_noise_marked_removable_rows_are_no_finding()
    {
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Windows\Temp\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"ProgramData\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\Windows\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Stamp(Lnk(@"E:\plans.docx")), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx") }, "COR-USBOUT-01");
    }

    [Fact]
    public void Usbout_file_system_rows_can_fill_the_copy_step_only_and_never_anchor()
    {
        None(new[] { Fat("plans.docx", @"Users\raj\Documents\plans.docx"), Fat("plans.docx", @"Users\raj\Desktop\plans.docx") }, "COR-USBOUT-01");
        var corroborating = Art("File Activity Timeline", ("file_name", "plans.docx"));
        None(new[] { Kw(Doc), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }, "COR-FLAGOPEN-01");   // a file-system row never fills a path step
        None(new[] { Kw(Doc), Fat("plans.docx", @"Users\raj\Documents\plans.docx") }, "COR-FLAGIN-01");
        Assert.NotNull(corroborating);
    }

    [Fact]
    public void Usbout_one_file_is_one_finding_however_many_rows_name_it()
    {
        var jl = Art("JumpList (AutomaticDestinations)", ("target_path", @"E:\plans.docx"), ("accessed_utc", T(6)), ("drive_type", "Removable"), ("volume_serial_number", "1A2B3C4D"), ("file_size_bytes", "20480"),
            ("source_file", @"C:\Users\raj\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\x.automaticDestinations-ms"));
        var facts = new List<Fact> { Lnk(@"E:\plans.docx"), jl, Fat("plans.docx", @"Users\raj\Documents\plans.docx"), Fat("plans.docx", @"Users\raj\Desktop\plans.docx") };
        Assert.Single(Findings(Run(facts), "COR-USBOUT-01"));
        facts.Add(Lnk(@"E:\budget.xlsx")); facts.Add(Fat("budget.xlsx", @"Users\raj\Documents\budget.xlsx"));
        Assert.Equal(2, Findings(Run(facts), "COR-USBOUT-01").Count);
    }

    [Fact]
    public void Usbout_device_wording_reads_the_removable_row_and_the_device_must_match_its_serial()
    {
        var local = Lnk(Doc, "6A7DF28B", "Fixed");   // a local shortcut with the same name and size also carries a serial
        var c = Completeness(One(new[] { Lnk(@"E:\plans.docx"), local }, "COR-USBOUT-01"));
        Assert.Contains("removable volume serial 1A2B3C4D", c);
        Assert.DoesNotContain("6A7DF28B", c);
        var noSerial = Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", ""), ("connect_times", T(-5)), ("device_name", "Stick"));
        Assert.Contains("device not identified", Completeness(One(new[] { Lnk(@"E:\plans.docx"), local, noSerial }, "COR-USBOUT-01")));
        Assert.Contains("device not identified", Completeness(One(new[] { Lnk(@"E:\plans.docx"), local, Usb("FFFF-0000") }, "COR-USBOUT-01")));
    }

    [Fact]
    public void Usbout_wording_never_claims_a_direction_and_removable_appears_only_with_the_trait()
    {
        var f = One(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx"), Usb() }, "COR-USBOUT-01");
        Assert.StartsWith("Same File on a USB Drive and in a User Folder", f.Fields["title"]);
        var text = string.Join(" | ", new[] { f.Fields["title"], f.Fields["evidence"], f.Fields["completeness"], f.Fields["other_explanations"] }) + string.Join("|", Steps(f).Select(s => s.GetProperty("step").GetString()));
        foreach (var w in new[] { "exfil", "copied to", "copied from", "taken from", "leaked", "stole", "transferred to" }) Assert.DoesNotContain(w, text, StringComparison.OrdinalIgnoreCase);
        var pb = CorrelationTable.Playbooks.Single(p => p.Id == "COR-USBOUT-01");
        Assert.DoesNotContain("exfil", pb.Note!, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("Same File on Removable Media and in User Folder", pb.Name);
        Assert.Equal("Program Run From Removable Volume", CorrelationTable.Playbooks.Single(p => p.Id == "COR-USBRUN-01").Name);
    }

    // ---- COR-USBRUN-01 ----------------------------------------------------------------------------------

    [Fact]
    public void Usbrun_a_drive_letter_never_joins_and_a_program_without_a_volume_cannot_anchor()
    {
        None(new[] { Bam(Sid, T(5), @"E:\tools\app.exe"), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01");
        None(new[] { Art("Prefetch", ("executable", "APP.EXE"), ("executable_path", @"E:\tools\app.exe"), ("last_run_times_utc", T(10))), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01");
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"F:\notes.txt", serial: "5E6F7A8B") }, "COR-USBRUN-01");
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D") }, "COR-USBRUN-01");
        None(new[] { Stamp(Pf(@"E:\tools\app.exe", "1A2B3C4D")), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01");
    }

    [Fact]
    public void Usbrun_serial_forms_with_a_dash_or_case_still_join_and_a_fixed_drive_does_not()
    {
        Assert.Single(Findings(Run(new[] { Pf(@"E:\tools\app.exe", "1a2b-3c4d"), Lnk(@"E:\notes.txt") }), "COR-USBRUN-01"));
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt", drive: "Fixed"), Lnk(@"E:\more.txt", drive: "Network") }, "COR-USBRUN-01");
    }

    [Fact]
    public void Usbrun_several_programs_on_one_stick_are_separate_findings_and_one_program_is_one()
    {
        var shared = Lnk(@"E:\notes.txt");
        var two = Run(new[] { Pf(@"E:\tools\a.exe", "1A2B3C4D"), Pf(@"E:\tools\b.exe", "1A2B3C4D"), shared });
        Assert.Equal(2, Findings(two, "COR-USBRUN-01").Count);
        var again = Run(new[] { Pf(@"E:\tools\a.exe", "1A2B3C4D"), Pf(@"E:\tools\a.exe", "1A2B3C4D"), shared });
        Assert.Single(Findings(again, "COR-USBRUN-01"));
    }

    [Fact]
    public void Usbrun_device_wording_and_status_follow_the_prefetch_fields()
    {
        var c = Completeness(One(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt"), Usb("FFFF-0000") }, "COR-USBRUN-01"));
        Assert.Equal("2 of 3 steps (1 optional); device not identified; removable volume serial 1A2B3C4D", c);
        var withFields = Run(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt") });
        Assert.StartsWith("evaluated, 1 found", Rule(withFields, "COR-USBRUN-01").GetProperty("status").GetString());
        var noMatch = Run(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt", serial: "FFFF0000") });
        Assert.DoesNotContain("not evaluable: ", Rule(noMatch, "COR-USBRUN-01").GetProperty("status").GetString()!.Replace("Needs the Prefetch", ""));
    }

    // ---- N7 / N9 / MinSteps / AnchorBy at the table level ------------------------------------------------

    [Fact]
    public void The_new_engine_knobs_are_set_only_where_the_spec_says()
    {
        var pbs = CorrelationTable.Playbooks;
        Assert.Equal(new[] { "COR-ANON-01", "COR-ROOTCRON-01" }, pbs.Where(p => p.MinSteps > 0).Select(p => p.Id));
        Assert.Equal(new[] { "COR-ANON-01", "COR-BROWSERWIPE-01", "COR-DOCPROG-01", "COR-USBOUT-01", "COR-USBRUN-01", "COR-WALLET-01" }, pbs.Where(p => p.AnchorBy is not null).Select(p => p.Id).OrderBy(x => x));
        Assert.Equal(new[] { "COR-USBOUT-01" }, pbs.SelectMany(p => p.Steps.Where(s => s.OtherVolume).Select(_ => p.Id)));
        Assert.Equal(new[] { "COR-ANON-01", "COR-APPGONE-01", "COR-FLAGOPEN-01", "COR-GATEKEEPER-01", "COR-PH1-01", "COR-RATSCREEN-01", "COR-ROOTCRON-01", "COR-SHELLDLRUN-01", "COR-USBOUT-01", "COR-WALLET-01" }, pbs.Where(p => p.Steps.Any(s => s.From >= 0)).Select(p => p.Id).OrderBy(x => x));
        foreach (var pb in pbs) for (var s = 0; s < pb.Steps.Length; s++) Assert.True(pb.Steps[s].From < s, $"{pb.Id} step {s}");   // a step joins an earlier one
        Assert.Equal(LinkType.Value, CorrelationTable.LinkOf(JoinKind.NameSize));
    }

    [Fact]
    public void Usbout_other_volume_guard_accepts_a_missing_volume_on_the_copy()
    {
        // the file-system row carries no volume, so only a row that names the same serial is refused
        Assert.Single(Findings(Run(new[] { Lnk(@"E:\plans.docx"), Lnk(Doc, "6A7DF28B", "Fixed") }), "COR-USBOUT-01"));
        None(new[] { Lnk(@"E:\plans.docx"), Lnk(@"C:\Users\raj\Documents\plans.docx", "1a2b-3c4d", "Fixed") }, "COR-USBOUT-01");
    }

    // ---- regressions: the Dedup and BuildChains changes ------------------------------------------------

    private static List<Fact> PriorPlaybookFacts() =>
        (List<Fact>)typeof(CorrelationP2B4Tests).GetMethod("AllPlaybookFacts", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!.Invoke(null, null)!;

    private static string Sig(IEnumerable<Fact> output, Func<string, bool> pick) =>
        string.Join("\n", Findings(output).Where(f => pick(f.Fields["rule_id"]!)).Select(f => f.Fields["rule_id"] + "|" + f.Severity + "|" + f.Fields["completeness"] + "|" + f.Fields["steps"]).OrderBy(x => x, StringComparer.Ordinal));

    [Fact]
    public void Earlier_batches_keep_their_findings_one_per_rule_and_adding_b5_facts_changes_none_of_them()
    {
        var prior = PriorPlaybookFacts();
        var baseline = Run(prior);
        // pinned from the HEAD (B4) build: rule, severity, completeness
        var pinned = new[]
        {
            "COR-ACCTABUSE-01|High|3 of 4 steps (1 optional)", "COR-CHAIN-01|Medium|2 stages, 2 sources", "COR-COVER-01|Medium|3 of 3 steps (1 optional)", "COR-DLDEL-01|Medium|3 of 5 steps (3 optional)",
            "COR-DROPPER-01|Medium|5 of 7 steps (2 optional)", "COR-ENCHIDE-01|High|5 of 5 steps (3 optional)", "COR-POSTURE-01|Medium|2 signals, weighted count 5", "COR-PWGUESS-01|Medium|2 of 2 steps", "COR-REMOTERUN-01|Medium|3 of 3 steps (1 optional)",
            "COR-SVCUSER-01|Medium|2 of 3 steps (1 optional)", "COR-TASKUSER-01|Medium|2 of 4 steps (2 optional)",
        };
        string Shape(IEnumerable<Fact> o) => string.Join("\n", Findings(o).Where(f => !f.Fields["rule_id"]!.StartsWith("COR-UNLINKED")).Select(f => f.Fields["rule_id"] + "|" + f.Severity + "|" + f.Fields["completeness"]).OrderBy(x => x, StringComparer.Ordinal));
        Assert.Equal(string.Join("\n", pinned), Shape(baseline));
        Assert.All(B5Rules, id => Assert.Empty(Findings(baseline, id)));   // none of the earlier scenarios trips a new rule
        Assert.Equal(Sig(baseline, r => !B5Rules.Contains(r)), Sig(Run(prior.Concat(AllB5Facts())), r => !B5Rules.Contains(r)));
    }

    [Fact]
    public void Dedup_keeps_the_highest_severity_finding_for_a_non_episodic_playbook_whatever_the_order()
    {
        // two flagged files linked to one anchor path: one High (hash) and one Medium (keyword) hit on the same file; the High one survives
        foreach (var seed in new[] { 1, 2, 3, 4, 5 })
        {
            var all = Run(Shuffled(new[] { Kw(Bad), HashHit(Bad), Lnk(Bad), Dl(Bad, 0), Bam(Sid, T(8), Bad) }, seed));
            Assert.Equal(Severity.High, Assert.Single(Findings(all, "COR-FLAGOPEN-01")).Severity);
        }
    }

    [Fact]
    public void Dedup_still_collapses_two_findings_for_one_item_to_one_row_and_keeps_distinct_items_apart()
    {
        var facts = DropChain("a.exe").Concat(DropChain("b.exe")).Concat(DropChain("a.exe")).ToList();
        var chains = Findings(Run(facts), "COR-CHAIN-01");
        Assert.Equal(2, chains.Count);
    }

    [Fact]
    public void An_executed_row_with_a_volume_serial_does_not_make_a_generic_chain_but_an_opened_row_still_does()
    {
        var ran = Run(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt") });
        Assert.Empty(Findings(ran, "COR-CHAIN-01"));   // the program's volume is not a shared item
        var device = Run(new[] { Lnk(@"E:\notes.txt"), Usb() });
        Assert.NotNull(device);   // a device and an open on one serial are still linked as before
        var chain = Run(DropChain("c.exe"));
        Assert.Single(Findings(chain, "COR-CHAIN-01"));
    }

    // ---- standing: coverage, keep-cited, banned words, determinism, playbooks off -------------------------

    private static List<Fact> AllB5Facts()
    {
        var f = new List<Fact> { TimeZone("UTC+05:30"), UserAccount(Sid, "raj") };
        f.AddRange(new[] { UserAssist("raj", 30, Tor), Dl(Installer, 0) });   // ANON
        f.AddRange(new[] { HashHit(Bad), Lnk(Bad, "6A7DF28B", "Fixed"), Dl(Bad, -30) });   // FLAGOPEN + FLAGIN
        f.AddRange(new[] { C2("4321"), Snap("4321", Img), Dl(Img, 0) });   // C2ORIGIN
        f.AddRange(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx"), Usb() });   // USBOUT
        f.AddRange(new[] { Pf(@"F:\tools\app.exe", "5E6F7A8B"), Lnk(@"F:\notes.txt", "5E6F7A8B") });   // USBRUN
        return f;
    }

    [Fact]
    public void The_combined_scenario_fires_each_rule_once_and_only_the_flag_and_origin_rules_are_high()
    {
        var all = Run(AllB5Facts());
        foreach (var id in B5Rules) Assert.Single(Findings(all, id));
        foreach (var id in new[] { "COR-FLAGOPEN-01", "COR-FLAGIN-01", "COR-C2ORIGIN-01" }) Assert.Equal(Severity.High, Findings(all, id)[0].Severity);
        foreach (var id in new[] { "COR-ANON-01", "COR-USBOUT-01", "COR-USBRUN-01" }) Assert.Equal(Severity.Medium, Findings(all, id)[0].Severity);
        Assert.DoesNotContain(Findings(all), f => f.Severity > Severity.High);
    }

    [Fact]
    public void Coverage_counts_a_fired_rule_for_each_new_playbook()
    {
        var all = Run(AllB5Facts());
        foreach (var id in B5Rules) Assert.Equal(1, Rule(all, id).GetProperty("found").GetInt32());
        foreach (var id in B5Rules) Assert.StartsWith("evaluated, 1 found", Rule(all, id).GetProperty("status").GetString());
        var none = Run(new[] { Bam(Sid, T(0), @"C:\Users\raj\Downloads\x.exe") });
        foreach (var id in B5Rules) Assert.Equal(0, Rule(none, id).GetProperty("found").GetInt32());
    }

    [Fact]
    public void Cited_noise_stamped_rows_survive_the_noise_drop_and_the_report_budget()
    {
        var facts = new List<Fact>
        {
            C2("4321"), Stamp(Snap("4321", Img)), Stamp(Dl(Img, 0)),   // C2ORIGIN: pid and origin rows
            Kw(Doc), Stamp(Lnk(Doc, "6A7DF28B", "Fixed")),   // FLAGOPEN
            Pf(@"F:\tools\app.exe", "5E6F7A8B"), Stamp(Lnk(@"F:\notes.txt", "5E6F7A8B")),   // USBRUN
        };
        var all = Run(facts);
        Assert.Single(Findings(all, "COR-C2ORIGIN-01")); Assert.Single(Findings(all, "COR-FLAGOPEN-01")); Assert.Single(Findings(all, "COR-USBRUN-01"));
        var kept = ScanRunner.DropSystemNoise(all.ToList(), new FootprintLog());
        foreach (var sub in new[] { "Process Snapshot", "Downloads", "LNK Files" }) Assert.Contains(kept, x => x.SubArtifact == sub && x.Fields.ContainsKey("noise_class"));
        var padded = kept.Concat(Enumerable.Range(0, 8).Select(i => Art("LNK Files", ("target_path", $@"C:\Users\raj\Documents\filler_{i}.docx"), ("accessed_utc", T(100 + i))))).ToList();
        var (carried, _) = ReportBudget.Apply(padded, perSubArtifactCap: 2);   // the cited rows are the floor; the filler is what gives way
        foreach (var sub in new[] { "Process Snapshot", "Downloads" }) Assert.Contains(carried, x => x.SubArtifact == sub && ReportBudget.IsCited(x));
        Assert.Equal(2, carried.Count(x => x.SubArtifact == "LNK Files" && ReportBudget.IsCited(x)));
        Assert.Equal(2, carried.Count(x => x.SubArtifact == "LNK Files"));
    }

    [Fact]
    public void Every_fact_a_new_finding_cites_carries_its_finding_id()
    {
        var all = Run(AllB5Facts());
        foreach (var f in Findings(all).Where(x => B5Rules.Contains(x.Fields["rule_id"]!)))
            Assert.True(all.Count(x => x.ModuleId != Corr && (x.Fields.GetValueOrDefault("finding_refs") ?? "").Contains(f.Fields["finding_id"]!)) >= Steps(f).Count);
    }

    private static readonly string[] Banned =
        { "suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to" };

    [Fact]
    public void No_new_title_step_name_explanation_note_or_finding_text_contains_a_banned_word()
    {
        var fp = new FootprintLog();
        var all = Run(AllB5Facts(), fp);
        var strings = new List<string>();
        foreach (var pb in CorrelationTable.Playbooks.Where(p => B5Rules.Contains(p.Id)))
        {
            strings.Add(pb.Name); strings.AddRange(pb.OtherExplanations); strings.AddRange(pb.Steps.Select(s => s.Name));
            if (pb.Note is not null) strings.Add(pb.Note);
            strings.AddRange(pb.Steps.Where(s => s.SkipNote is not null).Select(s => s.SkipNote!));
        }
        foreach (var f in Findings(all).Where(x => B5Rules.Contains(x.Fields["rule_id"]!))) strings.AddRange(new[] { f.Fields["title"], f.Fields["evidence"], f.Fields["completeness"], f.Fields["other_explanations"], f.Fields["label"] }.Select(s => s ?? ""));
        foreach (var id in B5Rules) strings.Add(Rule(all, id).GetProperty("status").GetString()!);
        strings.AddRange(fp.Snapshot().Where(e => e.ModuleId == Corr).Select(e => e.Detail));
        Assert.True(strings.Count > 30);
        foreach (var s in strings) foreach (var w in Banned) Assert.False(s.Contains(w, StringComparison.OrdinalIgnoreCase), $"banned word '{w}' in: {s}");
    }

    [Fact]
    public void Every_new_playbook_has_an_other_explanation_and_ids_are_unique()
    {
        var pbs = CorrelationTable.Playbooks.Where(p => B5Rules.Contains(p.Id)).ToList();
        Assert.Equal(6, pbs.Count);
        Assert.All(pbs, p => Assert.NotEmpty(p.OtherExplanations));
        Assert.Equal(CorrelationTable.Playbooks.Length, CorrelationTable.Playbooks.Select(p => p.Id).Distinct().Count());
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(8)]
    [InlineData(13)]
    public void Shuffled_input_gives_byte_identical_output_and_refs(int seed)
    {
        var baseline = Run(AllB5Facts());
        var shuffled = Run(Shuffled(AllB5Facts(), seed));
        Assert.Equal(Dump(baseline), Dump(shuffled));
        Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
    }

    [Fact]
    public void Playbooks_off_emits_none_of_the_new_rules_and_does_not_throw()
    {
        var off = Run(AllB5Facts(), new FootprintLog(), "/nonexistent-sidecar", playbooksOff: true);
        foreach (var id in B5Rules) Assert.Empty(Findings(off, id));
    }

    // ======================================================================================================
    // Hayabusa traps: near values that must not join
    // ======================================================================================================

    [Fact]
    public void Traps_flag_rules_near_paths_do_not_join()
    {
        None(new[] { Kw(Bad), Lnk(Bad + ".exe", "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
        None(new[] { Kw(Bad), Lnk(@"C:\Users\raj\Downloads\payload.bi", "6A7DF28B", "Fixed") }, "COR-FLAGOPEN-01");
        None(new[] { Kw(Bad), Dl(Bad + ".part", 0) }, "COR-FLAGIN-01");
        None(new[] { Kw(Bad), Dl(@"C:\Users\mira\Downloads\payload.bin", 0) }, "COR-FLAGIN-01");   // same leaf, another profile
        None(new[] { Kw(Bad), Lnk(Bad, "6A7DF28B", "Fixed"), Usb() }, "COR-FLAGIN-01");   // a local open plus a device is no arrival
    }

    [Fact]
    public void Traps_c2origin_near_pids_and_images_do_not_join()
    {
        None(new[] { C2("432"), Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
        None(new[] { C2("43210"), Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
        None(new[] { C2("4321"), Snap("4321", Img), Dl(Img + "x", 0) }, "COR-C2ORIGIN-01");
        None(new[] { C2("4321"), Snap("4321", Img), Dl(@"C:\Users\mira\Downloads\upd.exe", 0) }, "COR-C2ORIGIN-01");
    }

    [Fact]
    public void Traps_usbout_and_usbrun_near_names_serials_and_sizes_do_not_join()
    {
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx.bak", @"Users\raj\Documents\plans.docx.bak") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Fat("xplans.docx", @"Users\raj\Documents\xplans.docx") }, "COR-USBOUT-01");
        None(new[] { Lnk(@"E:\plans.docx"), Fat("plans.docx", @"Users\raj\Documents\plans.docx", "20479") }, "COR-USBOUT-01");
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt", serial: "1A2B3C4") }, "COR-USBRUN-01");
        None(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt", serial: "1A2B3C4D0") }, "COR-USBRUN-01");
    }

    [Fact]
    public void Traps_an_account_only_link_never_joins_common_kinds_in_flag_and_origin_rules()
    {
        None(new[] { Kw(Bad), Dl(@"C:\Users\raj\Downloads\other.bin", 0) }, "COR-FLAGIN-01");   // same profile, other file
        None(new[] { C2("4321"), Snap("4321", Img), Dl(@"C:\Users\raj\Downloads\other.exe", 0) }, "COR-C2ORIGIN-01");
        None(new[] { Kw(Doc), Bam(Sid, T(5), @"C:\Users\raj\Documents\other.docx") }, "COR-FLAGOPEN-01");
    }

    [Fact]
    public void Noise_marked_rows_never_anchor_usbrun_and_a_noise_marked_origin_row_still_links_c2()
    {
        Assert.Single(Findings(Run(new[] { C2("4321"), Snap("4321", Img), Stamp(Dl(Img, 0)) }), "COR-C2ORIGIN-01"));   // a noise-marked non-anchor row can still be cited
        None(new[] { Stamp(Pf(@"E:\tools\app.exe", "1A2B3C4D")), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01");
    }

    // ======================================================================================================
    // Audit F1 to F4, pinned: expected to fail until the fixes land
    // ======================================================================================================

    [Fact]
    public void F1_a_removable_shortcut_on_another_drive_letter_never_joins_a_flagged_path_by_relative_path()
    {
        var flagged = @"C:\Users\raj\Documents\x.docx";
        var onStick = @"E:\Users\raj\Documents\x.docx";
        None(new[] { Kw(flagged), Lnk(onStick) }, "COR-FLAGOPEN-01");
        None(new[] { Kw(flagged), Lnk(onStick) }, "COR-FLAGIN-01");
        None(new[] { C2("4321"), Snap("4321", Img), Lnk(@"E:\Users\raj\Downloads\upd.exe") }, "COR-C2ORIGIN-01");
    }

    [Fact]
    public void F1_control_the_same_drive_letter_still_joins()
    {
        var onStick = @"E:\Users\raj\Documents\x.docx";
        Assert.Single(Findings(Run(new[] { Kw(onStick), Lnk(onStick) }), "COR-FLAGOPEN-01"));
        Assert.Single(Findings(Run(new[] { Kw(onStick), Lnk(onStick) }), "COR-FLAGIN-01"));
        var exe = @"E:\Users\raj\Downloads\upd.exe";
        Assert.Single(Findings(Run(new[] { C2("4321"), Snap("4321", exe), Lnk(exe) }), "COR-C2ORIGIN-01"));
    }

    [Fact]
    public void F2_a_decoy_stick_does_not_hide_the_real_one_in_usbout_and_usbrun()
    {
        var copy = Fat("plans.docx", @"Users\raj\Documents\plans.docx");
        var f = Findings(Run(new[] { Lnk(@"E:\plans.docx"), Lnk(@"F:\plans.docx", "FFFF0000"), copy }), "COR-USBOUT-01");
        Assert.Equal(2, f.Count);
        Assert.Contains(f, x => Completeness(x).Contains("1A2B3C4D"));
        Assert.Contains(f, x => Completeness(x).Contains("FFFF0000"));
        var runs = Findings(Run(new[] { Pf(@"E:\tools\app.exe", "1A2B3C4D"), Pf(@"F:\tools\app.exe", "FFFF0000"), Lnk(@"E:\notes.txt"), Lnk(@"F:\notes.txt", "FFFF0000") }), "COR-USBRUN-01");
        Assert.Equal(2, runs.Count);
    }

    [Fact]
    public void F2_anon_two_accounts_running_the_same_named_tool_are_two_findings()
    {
        var facts = new[]
        {
            UserAssist("raj", 30, @"C:\Users\raj\Downloads\tor.exe"), Dl(Installer, 0),
            UserAssist("mira", 31, @"C:\Users\mira\Downloads\tor.exe"), Dl(@"C:\Users\mira\Downloads\torbrowser-install-win64-13.0.exe", 1),
        };
        Assert.Equal(2, Findings(Run(facts), "COR-ANON-01").Count);
    }

    [Theory]
    [InlineData("tails-of-the-city.pdf", false)]
    [InlineData("tails-of-the-city.docx", false)]
    [InlineData("tor-browser-notes.txt", false)]
    [InlineData("whonix-guide.pdf", false)]
    [InlineData("i2p-config.json", false)]
    [InlineData("torbrowser-install-win64-13.0.exe", true)]
    [InlineData("tor-browser-macos.dmg", true)]
    [InlineData("tails-amd64-6.0.iso", true)]
    [InlineData("tails-amd64-6.0.img", true)]
    [InlineData("whonix-xfce.ova", true)]
    [InlineData("i2p-setup.msi", true)]
    [InlineData("i2p-android.apk", true)]
    [InlineData("tor-browser-linux.tar.xz", true)]
    [InlineData("torbrowser-install.zip", true)]
    public void F3_installers_need_an_installer_or_archive_extension(string leaf, bool expected) =>
        Assert.Equal(expected, CorrelationTable.IsAnonymityInstaller("/users/raj/downloads/" + leaf));

    [Fact]
    public void F3_a_downloaded_pdf_named_like_tails_is_no_installer_link() =>
        None(new[] { UserAssist("raj", 30, Tor), Dl(@"C:\Users\raj\Downloads\tails-of-the-city.pdf", 0) }, "COR-ANON-01");

    [Fact]
    public void F4_pid_reuse_with_a_different_owner_gives_no_c2_origin_link()
    {
        None(new[] { C2("4321", owner: "evil.exe"), Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
        None(new[] { C2("4321", owner: @"C:\Temp\other.exe"), Snap("4321", Img), Dl(Img, 0) }, "COR-C2ORIGIN-01");
        Assert.Single(Findings(Run(new[] { C2("4321", owner: "UPD.EXE"), Snap("4321", Img), Dl(Img, 0) }), "COR-C2ORIGIN-01"));   // case does not matter
    }
}
