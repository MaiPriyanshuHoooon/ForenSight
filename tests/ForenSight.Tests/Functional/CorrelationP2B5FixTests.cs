using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>B5 security-audit fixes F1-F4 plus the USBOUT note and the USBRUN system-tree guard.</summary>
public sealed class CorrelationP2B5FixTests
{
    private static string T(int min) => new DateTime(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ");
    private static IEnumerable<Fact> Of(IEnumerable<Fact> facts, string rule) => Findings(Run(facts), rule);

    private const string Tor = @"C:\Users\raj\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe";
    private const string Doc = @"C:\Users\raj\Documents\plans.docx";

    private static Fact Kw(string path) => Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", path), ("matchedValue", "alpha"));
    private static Fact Lnk(string target, string serial = "1A2B3C4D", string drive = "Removable", string size = "20480") =>
        Art("LNK Files", ("target_path", target), ("accessed_utc", T(5)), ("drive_type", drive), ("volume_serial_number", serial), ("file_size_bytes", size),
            ("source_file", @"C:\Users\raj\AppData\Roaming\Microsoft\Windows\Recent\x.lnk"));
    private static Fact Fat(string path) => Mod("windows.artifacts.lab", "File Activity Timeline", ("file_name", "plans.docx"), ("path", path), ("file_size_bytes", "20480"), ("si_created_utc", T(-60)), ("record_number", "7"));
    private static Fact Ua(string path) => Art("UserAssist", ("user", "raj"), ("last_executed_utc", T(30)), ("name_rot13_decoded", path));
    private static Fact Dl(string path) => Mod("crossplatform.browser", "Downloads", ("target_path", path), ("start_utc", T(0)), ("source_url", "https://example.test/f"));
    private static Fact Snap(string pid, string image) => Mod("crossplatform.liveioc", "Process Snapshot", ("pid", pid), ("image", image), ("cmdline", ""));
    private static Fact C2(string pid, string? owner) =>
        Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.CriticalIoc, ("remote_address", "203.0.113.50:443"), ("pid", pid), ("established", "true"), ("owner_command", owner));
    private static Fact Pf(string exePath) => Art("Prefetch", ("executable", "APP.EXE"), ("executable_path", exePath), ("volume_serial", "1A2B3C4D"), ("last_run_times_utc", T(10)));

    [Fact]
    public void F1_a_removable_shortcut_on_another_drive_letter_is_not_the_flagged_file_but_the_same_letter_is()
    {
        Assert.Empty(Of(new[] { Kw(Doc), Lnk(@"E:\Users\raj\Documents\plans.docx") }, "COR-FLAGOPEN-01"));
        Assert.Empty(Of(new[] { Kw(Doc), Lnk(@"E:\Users\raj\Documents\plans.docx") }, "COR-FLAGIN-01"));
        Assert.Single(Of(new[] { Kw(Doc), Lnk(Doc) }, "COR-FLAGOPEN-01"));   // control: same letter, still removable-flagged
    }

    [Fact]
    public void F2_a_decoy_stick_cannot_hide_the_real_one()
    {
        var copy = Fat(@"Users\raj\Documents\plans.docx");
        Assert.Equal(2, Of(new[] { Lnk(@"E:\plans.docx", "1A2B3C4D"), Lnk(@"F:\plans.docx", "9F8E7D6C"), copy }, "COR-USBOUT-01").Count());
    }

    [Fact]
    public void F2_two_profiles_running_the_same_tool_give_two_anonymity_findings()
    {
        Fact Run2(string user) => Art("UserAssist", ("user", user), ("last_executed_utc", T(30)), ("name_rot13_decoded", Tor.Replace("raj", user)));
        var facts = new[] { Run2("raj"), Run2("mira"), Dl(@"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe"), Dl(@"C:\Users\mira\Downloads\torbrowser-install-win64-13.0.exe") };
        Assert.Equal(2, Of(facts, "COR-ANON-01").Count());
    }

    [Fact]
    public void F2_several_sources_of_one_tool_and_person_stay_one_anonymity_finding()
    {
        var sid = Dom + "-1001";
        var facts = new List<Fact>
        {
            UserAccount(sid, "raj"), Ua(Tor), Bam(sid, T(31), Tor), Art("Prefetch", ("executable", "TOR.EXE"), ("executable_path", Tor), ("last_run_times_utc", T(29))),
            Snap("77", Tor), Dl(@"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe"),
        };
        Assert.Single(Of(facts, "COR-ANON-01"));
    }

    [Fact]
    public void F2_two_programs_on_one_stick_stay_two_findings_and_one_program_on_two_volumes_stays_two()
    {
        Fact P(string exe, string serial) => Art("Prefetch", ("executable", exe.ToUpperInvariant()), ("executable_path", @"E:\tools\" + exe), ("volume_serial", serial), ("last_run_times_utc", T(10)));
        Assert.Equal(2, Of(new[] { P("a.exe", "1A2B3C4D"), P("b.exe", "1A2B3C4D"), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01").Count());
    }

    [Theory]
    [InlineData("tails-of-the-city.pdf", false)]
    [InlineData("torbrowser-notes.txt", false)]
    [InlineData("tails-amd64-5.0.iso", true)]
    [InlineData("i2p-2.4.0.jar", true)]
    [InlineData("torbrowser-install-win64-13.0.exe", true)]
    [InlineData("tor-browser-linux64.tar.xz", true)]
    public void F3_an_anonymity_installer_needs_an_installer_or_archive_extension(string leaf, bool installer) =>
        Assert.Equal(installer, CorrelationTable.IsAnonymityInstaller("/users/raj/downloads/" + leaf));

    [Fact]
    public void F3_a_pdf_named_like_tails_does_not_link_to_a_tor_run()
    {
        Assert.Empty(Of(new[] { Ua(Tor), Dl(@"C:\Users\raj\Downloads\tails-of-the-city.pdf") }, "COR-ANON-01"));
        Assert.Single(Of(new[] { Ua(Tor), Dl(@"C:\Users\raj\Downloads\tails-amd64-5.0.iso") }, "COR-ANON-01"));
    }

    [Fact]
    public void F4_a_reused_pid_owned_by_another_program_is_not_the_connection_owner()
    {
        var img = @"C:\Users\raj\Downloads\upd.exe";
        Assert.Single(Of(new[] { C2("4321", "upd.exe"), Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));
        Assert.Empty(Of(new[] { C2("4321", "chrome.exe"), Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));
        Assert.Empty(Of(new[] { C2("4321", null), Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));
    }

    [Fact]
    public void F1_letters_never_veto_the_name_and_size_join_of_usbout()
    {
        Assert.Single(Of(new[] { Lnk(@"E:\plans.docx"), Lnk(Doc, "6A7DF28B", "Fixed") }, "COR-USBOUT-01"));   // E: vs C: is the point of that rule
    }

    [Fact]
    public void F4_two_programs_of_one_name_in_different_folders_are_told_apart_by_full_path()
    {
        var img = @"C:\Users\raj\Downloads\upd.exe";
        Assert.Single(Of(new[] { C2("4321", img), Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));
        Assert.Empty(Of(new[] { C2("4321", @"C:\Users\raj\Desktop\upd.exe"), Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));
        Assert.Single(Of(new[] { C2("4321", "upd.exe"), Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));   // a bare name falls back to the tool name
    }

    [Fact]
    public async Task F4_the_c2_finding_carries_the_owner_command()
    {
        using var sidecar = new TempDirectory();
        var dir = System.IO.Path.Combine(sidecar.Path, "ioc", "c2-ips");
        Directory.CreateDirectory(dir);
        File.WriteAllText(System.IO.Path.Combine(dir, "c2.txt"), "203.0.113.50");
        var src = Mod("crossplatform.liveioc", "Network Connections", ("protocol", "TCP"), ("local_address", "10.0.0.5:5000"), ("remote_address", "203.0.113.50:443"), ("state", "ESTABLISHED"), ("pid", "4321"), ("owner_command", "upd.exe"));
        var ctx = new AnalysisContext { Facts = new List<Fact> { src }, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar.Path };
        var found = await new LiveIocAnalyzer().AnalyzeAsync(ctx, CancellationToken.None);
        Assert.Equal("upd.exe", Assert.Single(found, f => f.SubArtifact == "C2 Endpoint Match").Fields["owner_command"]);
    }

    [Fact]
    public void Usbout_note_names_every_excluded_extension()
    {
        var status = JsonDocument.Parse(Coverage(Run(new[] { Ua(Tor) })).Fields["rules"]).RootElement.EnumerateArray()
            .Single(r => r.GetProperty("rule_id").GetString() == "COR-USBOUT-01").GetProperty("status").GetString()!;
        foreach (var ext in new[] { ".exe", ".dll", ".sys", ".msi", ".msp", ".drv", ".ocx", ".cpl", ".scr", ".lnk", ".tmp", ".ini", ".inf", ".cat", ".mui" })
            Assert.Contains(ext, status);
    }

    [Fact]
    public void Usbrun_ignores_a_program_in_the_windows_tree_even_with_a_matching_serial()
    {
        Assert.Empty(Of(new[] { Pf(@"C:\Windows\System32\app.exe"), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01"));
        Assert.Single(Of(new[] { Pf(@"E:\tools\app.exe"), Lnk(@"E:\notes.txt") }, "COR-USBRUN-01"));   // control
    }

    private static string TD(int day, int min = 0) => new DateTime(2026, 10, 1, 9, 0, 0, DateTimeKind.Utc).AddDays(day).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ");

    [Fact]
    public void R1_a_non_catalogue_program_inside_a_tor_browser_folder_pairs_with_its_installer_download()
    {
        var ff = @"C:\Users\raj\Desktop\Tor Browser\Browser\firefox.exe";
        var f = Assert.Single(Of(new[] { Ua(ff), Dl(@"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe") }, "COR-ANON-01"));
        Assert.Equal("2 of 4 steps (3 optional)", f.Fields["completeness"]);
    }

    [Fact]
    public void R2_a_file_over_4_gib_matches_its_shortcut_whose_header_size_wrapped()
    {
        var row = Mod("windows.artifacts.lab", "File Activity Timeline", ("file_name", "plans.docx"), ("path", @"Users\raj\Documents\plans.docx"), ("file_size_bytes", "5368709120"), ("si_created_utc", T(-60)), ("record_number", "7"));
        Assert.Single(Of(new[] { Lnk(@"E:\plans.docx", size: "1073741824"), row }, "COR-USBOUT-01"));
        Assert.Null(ForenSight.Modules.Common.JoinKeys.NameSize(@"E:\a.docx", "900"));   // the 1 KB floor is on the raw size
    }

    [Fact]
    public void R3_a_c2_match_in_any_state_with_an_owner_pid_has_an_origin_and_pid_0_has_none()
    {
        var img = @"C:\Users\raj\Downloads\upd.exe";
        var syn = Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.High, ("remote_address", "203.0.113.50:443"), ("pid", "4321"), ("established", "false"), ("state", "SYN_SENT"), ("owner_command", "upd.exe"));
        Assert.Single(Of(new[] { syn, Snap("4321", img), Dl(img) }, "COR-C2ORIGIN-01"));
        var zero = Finding("analyzers.liveioc", "C2 Endpoint Match", Severity.High, ("remote_address", "203.0.113.50:443"), ("pid", "0"), ("established", "false"), ("owner_command", "upd.exe"));
        Assert.Empty(Of(new[] { zero, Snap("0", img), Dl(img) }, "COR-C2ORIGIN-01"));
    }

    [Fact]
    public void R4_the_usbout_and_c2origin_notes_carry_the_new_disclosures()
    {
        var rules = JsonDocument.Parse(Coverage(Run(new[] { Ua(Tor) })).Fields["rules"]).RootElement.EnumerateArray().ToList();
        string St(string id) => rules.Single(r => r.GetProperty("rule_id").GetString() == id).GetProperty("status").GetString()!;
        Assert.Contains("--target is the removable volume itself", St("COR-USBOUT-01"));
        Assert.Contains("no owner_command (no origin link)", St("COR-C2ORIGIN-01"));
        Assert.Contains("carry no account", St("COR-ANON-01"));
    }

    [Fact]
    public void R5_two_runs_of_one_tool_dedup_to_the_later_one_when_it_has_more_steps_and_the_id_is_stable()
    {
        var facts = new List<Fact>
        {
            Art("UserAssist", ("user", "raj"), ("last_executed_utc", TD(0)), ("name_rot13_decoded", Tor)), Art("UserAssist", ("user", "raj"), ("last_executed_utc", TD(12)), ("name_rot13_decoded", Tor)),
            Mod("crossplatform.browser", "Downloads", ("source_url", "https://example.test/f"), ("target_path", @"C:\Users\raj\Downloads\torbrowser-install-win64-13.0.exe"), ("start_utc", TD(10))), Snap("77", Tor),
        };
        string[] Ids(IEnumerable<Fact> fs) => Of(fs, "COR-ANON-01").Select(f => f.Fields["finding_id"]).ToArray();
        var ids = Ids(facts);
        Assert.Single(ids);
        var f = Assert.Single(Of(facts, "COR-ANON-01"));
        Assert.StartsWith("3 of 4 steps", f.Fields["completeness"]);   // the later run reached the installer; the earlier one did not
        Assert.Equal(ids, Ids(Enumerable.Reverse(facts).ToList()));
    }
}
