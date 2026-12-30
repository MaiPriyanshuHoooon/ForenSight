using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P2 batch 4: Covering tracks, Hidden encrypted data, Downloaded then deleted, Failed sign-ins then success, Remote session (positives, negatives, guards, N2/N3/N4/N8, Admissible change, coverage, keep-cited, determinism).</summary>
public sealed class CorrelationP2B4Tests
{
    private const string Sid = Dom + "-1001", Sid2 = Dom + "-1002";
    private static string T(int min) => new DateTime(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc).AddMinutes(min).ToString("yyyy-MM-ddTHH:mm:ssZ");
    private static string Ts(int sec) => new DateTime(2026, 10, 2, 9, 0, 0, DateTimeKind.Utc).AddSeconds(sec).ToString("yyyy-MM-ddTHH:mm:ssZ");
    private static Fact Enc(params (string K, string V)[] f) => Mod("crossplatform.filecategory", "Encryption & Anti-Forensics", f);

    private static readonly string[] B4Rules = { "COR-COVER-01", "COR-ENCHIDE-01", "COR-DLDEL-01", "COR-PWGUESS-01", "COR-REMOTERUN-01" };
    private static Fact One(IEnumerable<Fact> facts, string rule) => Assert.Single(Findings(Run(facts), rule));
    private static void None(IEnumerable<Fact> facts, string rule) => Assert.Empty(Findings(Run(facts), rule));
    private static string[] Links(Fact f) => Steps(f).Skip(1).Select(s => s.GetProperty("link_type").GetString()!).ToArray();
    private static string[] StepNames(Fact f) => Steps(f).Select(s => s.GetProperty("step").GetString()!).ToArray();
    private static JsonElement Rule(IEnumerable<Fact> output, string id) =>
        JsonDocument.Parse(Coverage(output).Fields["rules"]).RootElement.EnumerateArray().Single(r => r.GetProperty("rule_id").GetString() == id);

    // ---- builders -------------------------------------------------------------------------------------

    private const string Cleaner = @"C:\Users\raj\Downloads\BleachBit.exe";
    private const string Vc = @"C:\Program Files\VeraCrypt\VeraCrypt.exe";
    private const string Vault = @"D:\vault.hc";
    private const string Dest = @"C:\Users\raj\Downloads\tool.exe";

    private static Fact Clear(int min, string sid = Sid) => Evt("Log Tampering", "1102", T(min), ("data_SubjectUserSid", sid), ("data_Channel", "Security"));
    private static Fact ClearBy(string name, int min) => Evt("Log Tampering", "1102", T(min), ("data_SubjectUserName", name), ("data_Channel", "Security"));
    private static Fact Wipe(string tool = "BleachBit", string? when = null) =>
        Enc(("record_type", "anti-forensic tool config"), ("tool", tool), ("config_last_written_utc", when ?? T(0)), ("free_space_overwrite_enabled", "True"));
    private static Fact Hist(string tool = "VeraCrypt", string path = Vault, params (string, string)[] more) =>
        Enc(new[] { ("record_type", "container history"), ("tool", tool), ("volume_path", path), ("config_last_written_utc", T(1)) }.Concat(more).ToArray());
    private static Fact Lnk(string target, string serial = "1A2B3C4D", string drive = "Removable") =>
        Art("LNK Files", ("target_path", target), ("accessed_utc", T(2)), ("drive_type", drive), ("volume_serial_number", serial), ("source_file", @"C:\Users\raj\AppData\Roaming\Microsoft\Windows\Recent\v.lnk"));
    private static Fact Usb(string serial = "1A2B-3C4D") => Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", serial), ("connect_times", T(-5)), ("device_name", "Stick"));
    private static Fact UserAssist(string user, int min, string path) => Art("UserAssist", ("user", user), ("last_executed_utc", T(min)), ("name_rot13_decoded", path));
    private static Fact Pf(string exe, int min, string? path = null) =>
        path is null ? Art("Prefetch", ("executable", exe), ("last_run_times_utc", T(min))) : Art("Prefetch", ("executable", exe), ("executable_path", path), ("last_run_times_utc", T(min)));
    private static Fact Proc4688(string path, int min) => Evt("Process Execution", "4688", T(min), ("data_NewProcessName", path), ("data_SubjectUserSid", Sid), ("data_CommandLine", path));
    private static Fact Snap(string pid, string image) => Mod("crossplatform.liveioc", "Process Snapshot", ("pid", pid), ("image", image), ("cmdline", ""));
    private static Fact Dl(string path, int min) => Mod("crossplatform.browser", "Downloads", ("target_path", path), ("start_utc", T(min)), ("source_url", "https://example.test/f"));
    private static Fact Bin(string path, int min, string sid = Sid) => Mod("crossplatform.deletedfiles", "Recycle Bin", ("original_path", path), ("deleted_name", "$R1.exe"), ("deletion_time_utc", T(min)), ("user_sid", sid));
    private static Fact Kw(string path, Severity sev) => Finding("analyzers.keywordhash", "Keyword Hit", sev, ("path", path), ("matchedValue", "alpha"));
    private static Fact Fail(int min, string name, string ip) => Evt("Logon Events", "4625", T(min), ("data_TargetUserName", name), ("data_IpAddress", ip));
    private static Fact Ok(int min, string name = "raj", string ip = "203.0.113.9", string type = "3") =>
        Evt("Logon Events", "4624", T(min), ("data_TargetUserName", name), ("data_IpAddress", ip), ("data_LogonType", type));
    private static List<Fact> Fails(int n, string name = "raj", string ip = "203.0.113.9", int start = 0) => Enumerable.Range(start, n).Select(i => Fail(i, name, ip)).ToList();
    private static Fact Rdp(string acct = "raj", string addr = "203.0.113.9", int from = 0, int to = 60, string sub = "RDP Sessions") =>
        Mod("windows.eventlogs.lab", sub, ("user_account", acct), ("data_Address", addr), ("first_event_utc", T(from)), ("last_event_utc", T(to)));
    private static Fact RunKey(string exe) => Art("Run Keys", ("name", "Updater"), ("hive", "HKCU"), ("executable", exe), ("command", exe));

    // ---- COR-COVER-01 ---------------------------------------------------------------------------------

    [Fact]
    public void Cover_positive_checks_rule_severity_completeness_and_each_link_type()
    {
        var f = One(new[] { Clear(0), Bam(Sid, T(30), Cleaner), Wipe() }, "COR-COVER-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("3 of 3 steps (1 optional)", f.Fields["completeness"]);
        Assert.Equal(new[] { "sidebyside", "value" }, Links(f));
        Assert.Equal("Name", Steps(f)[2].GetProperty("join_key").GetString());
        Assert.Equal("bleachbit", Steps(f)[2].GetProperty("join_value").GetString());
    }

    [Fact]
    public void Cover_without_the_wiper_config_still_fires_and_says_two_of_three()
    {
        var f = One(new[] { Clear(0), Bam(Sid, T(30), Cleaner) }, "COR-COVER-01");
        Assert.Equal("2 of 3 steps (1 optional)", f.Fields["completeness"]);
        Assert.Equal(Severity.Medium, f.Severity);
    }

    [Fact]
    public void Cover_wiper_of_another_tool_or_a_noise_marked_one_is_not_a_step()
    {
        Assert.Equal("2 of 3 steps (1 optional)", One(new[] { Clear(0), Bam(Sid, T(30), Cleaner), Wipe("SDelete") }, "COR-COVER-01").Fields["completeness"]);
        Assert.Equal("2 of 3 steps (1 optional)", One(new[] { Clear(0), Bam(Sid, T(30), Cleaner), Stamp(Wipe()) }, "COR-COVER-01").Fields["completeness"]);
    }

    [Fact]
    public void Cover_wiper_config_with_no_write_time_still_links_by_name()
    {
        var undated = Enc(("record_type", "anti-forensic tool config"), ("tool", "BleachBit"));
        Assert.Equal("3 of 3 steps (1 optional)", One(new[] { Clear(0), Bam(Sid, T(30), Cleaner), undated }, "COR-COVER-01").Fields["completeness"]);
    }

    [Theory]
    [InlineData(120, true)]
    [InlineData(-120, true)]
    [InlineData(121, false)]
    [InlineData(-121, false)]
    [InlineData(-30, true)]   // a windowed side-by-side step makes no order claim
    public void Cover_cleaner_must_be_within_120_minutes_either_side(int delta, bool fires)
    {
        var facts = new[] { Clear(200), Bam(Sid, T(200 + delta), Cleaner) };
        Assert.Equal(fires, Findings(Run(facts), "COR-COVER-01").Count == 1);
    }

    [Theory]
    [InlineData("S-1-5-18")]
    [InlineData("S-1-5-19")]
    [InlineData("S-1-5-20")]
    public void Cover_builtin_service_sids_never_anchor(string sid) =>
        None(new[] { Clear(0, sid), Bam(sid, T(30), Cleaner), Wipe() }, "COR-COVER-01");

    [Theory]
    [InlineData("SYSTEM")]
    [InlineData(@"NT AUTHORITY\SYSTEM")]
    [InlineData("LOCAL SERVICE")]
    [InlineData(@"NT AUTHORITY\NETWORK SERVICE")]
    [InlineData("Network Service")]
    public void Cover_name_form_service_accounts_never_anchor(string who)
    {
        None(new[] { ClearBy(who, 0), UserAssist(who, 30, Cleaner) }, "COR-COVER-01");
        Assert.Single(Findings(Run(new[] { ClearBy("raj", 0), UserAssist("raj", 30, Cleaner) }), "COR-COVER-01"));   // control: a person's name does anchor
    }

    [Fact]
    public void Cover_sid_form_clear_and_name_form_cleaner_meet_on_the_canonical_account()
    {
        var facts = new[] { UserAccount(Sid, "raj"), Clear(0), UserAssist("raj", 30, Cleaner) };
        Assert.Single(Findings(Run(facts), "COR-COVER-01"));
        var other = new[] { UserAccount(Sid, "raj"), UserAccount(Sid2, "ops"), Clear(0), UserAssist("ops", 30, Cleaner) };
        Assert.Empty(Findings(Run(other), "COR-COVER-01"));
    }

    [Fact]
    public void Cover_cleaner_run_by_another_account_is_no_finding() =>
        None(new[] { Clear(0), Bam(Sid2, T(30), Cleaner) }, "COR-COVER-01");

    [Fact]
    public void Cover_account_only_link_never_joins_a_common_kind()
    {
        None(new[] { Clear(0), Bam(Sid, T(30), @"C:\Users\raj\Downloads\notepad.exe") }, "COR-COVER-01");
        None(new[] { Clear(0), Bam(Sid, T(30), @"C:\Program Files\Neutral\tool.exe"), Art("Prefetch", ("executable", "TOOL.EXE"), ("last_run_times_utc", T(31))) }, "COR-COVER-01");
    }

    [Fact]
    public void Cover_noise_marked_clear_or_cleaner_is_no_finding()
    {
        None(new[] { Stamp(Clear(0)), Bam(Sid, T(30), Cleaner) }, "COR-COVER-01");
        None(new[] { Clear(0), Stamp(Bam(Sid, T(30), Cleaner)) }, "COR-COVER-01");
    }

    [Fact]
    public void Cover_undated_live_process_cannot_stand_in_for_the_cleaner() =>
        None(new[] { Clear(0), Snap("77", Cleaner) }, "COR-COVER-01");

    [Fact]
    public void Cover_is_capped_at_medium_even_when_a_step_is_high()
    {
        var high = Bam(Sid, T(30), Cleaner) with { Severity = Severity.High };
        Assert.Equal(Severity.Medium, One(new[] { Clear(0), high, Wipe() }, "COR-COVER-01").Severity);
    }

    [Fact]
    public void Cover_one_cleaner_seen_by_four_sources_is_one_finding()
    {
        var facts = new List<Fact>
        {
            Clear(0), Bam(Sid, T(30), Cleaner), UserAssist("raj", 31, Cleaner), Pf("BLEACHBIT.EXE", 32, Cleaner), Proc4688(Cleaner, 33),
        };
        Assert.Single(Findings(Run(facts), "COR-COVER-01"));
    }

    [Fact]
    public void Cover_two_clears_in_the_same_second_are_one_episode()
    {
        var facts = new[] { Clear(0), Evt("Log Tampering", "104", T(0), ("data_SubjectUserSid", Sid), ("channel", "System")), Bam(Sid, T(30), Cleaner) };
        Assert.Single(Findings(Run(facts), "COR-COVER-01"));
    }

    [Fact]
    public void Cover_security_and_system_logs_cleared_seconds_apart_by_one_account_are_one_finding()
    {
        var facts = new[] { Clear(0), Evt("Log Tampering", "104", Ts(2), ("data_SubjectUserSid", Sid), ("channel", "System")), Bam(Sid, T(30), Cleaner) };
        Assert.Single(Findings(Run(facts), "COR-COVER-01"));   // one covering-tracks episode, not one per log
    }

    // ---- COR-ENCHIDE-01 -------------------------------------------------------------------------------

    [Fact]
    public void Enchide_full_chain_lists_five_steps_the_right_links_and_stays_medium()
    {
        var corr = Finding("analyzers.encryption", "Encrypted Container (corroborated by the container tool's own history)", Severity.Medium, ("path", Vault));
        var facts = new List<Fact> { Bam(Sid, T(0), Vc), Hist(), corr, Lnk(Vault), Usb() };
        var f = One(facts, "COR-ENCHIDE-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("5 of 5 steps (3 optional)", f.Fields["completeness"]);
        Assert.Equal(new[] { "value", "record", "record", "record" }, Links(f));
        Assert.Equal("Name", Steps(f)[1].GetProperty("join_key").GetString());
        Assert.DoesNotContain("not identified", f.Fields["completeness"]);
    }

    [Fact]
    public void Enchide_is_high_through_the_corroborated_container_finding()
    {
        var corr = Finding("analyzers.encryption", "Encrypted Container (corroborated by the container tool's own history)", Severity.High, ("path", Vault));
        var f = One(new[] { Bam(Sid, T(0), Vc), Hist(), corr }, "COR-ENCHIDE-01");
        Assert.Equal(Severity.High, f.Severity);
        Assert.Contains("Container confirmed encrypted", StepNames(f));
    }

    [Fact]
    public void Enchide_a_heuristic_not_confirmable_finding_does_not_make_the_chain_high()
    {
        var heur = Finding("analyzers.encryption", "Potential Encrypted Container (heuristic \u2014 not confirmable)", Severity.High, ("path", Vault));
        Assert.Equal(Severity.Medium, One(new[] { Bam(Sid, T(0), Vc), Hist(), heur }, "COR-ENCHIDE-01").Severity);   // the plan: only the corroborated finding raises it
    }

    [Fact]
    public void Enchide_wording_when_the_volume_and_the_device_are_unknown()
    {
        var f = One(new[] { Bam(Sid, T(0), Vc), Hist() }, "COR-ENCHIDE-01");
        Assert.Equal("2 of 5 steps (3 optional); volume not identified", f.Fields["completeness"]);
        f = One(new[] { Bam(Sid, T(0), Vc), Hist(), Lnk(Vault) }, "COR-ENCHIDE-01");
        Assert.Contains("device not identified; removable volume serial 1A2B3C4D", f.Fields["completeness"]);
        Assert.DoesNotContain("volume not identified", f.Fields["completeness"]);
        f = One(new[] { Bam(Sid, T(0), Vc), Hist(), Lnk(Vault), Usb("FFFF-0000") }, "COR-ENCHIDE-01");   // an unrelated stick does not fill the device step
        Assert.Contains("device not identified", f.Fields["completeness"]);
    }

    [Fact]
    public void Enchide_a_link_file_on_a_fixed_disk_is_not_called_a_removable_volume()
    {
        var f = One(new[] { Bam(Sid, T(0), Vc), Hist(), Lnk(Vault, "1A2B3C4D", "Fixed") }, "COR-ENCHIDE-01");
        Assert.DoesNotContain("removable", f.Fields["completeness"]);
    }

    [Fact]
    public void Enchide_a_link_file_with_no_serial_gives_no_device_note()
    {
        var lnk = Art("LNK Files", ("target_path", Vault), ("accessed_utc", T(2)), ("drive_type", "Removable"), ("source_file", @"C:\Users\raj\AppData\Roaming\Microsoft\Windows\Recent\v.lnk"));
        var f = One(new[] { Bam(Sid, T(0), Vc), Hist(), lnk }, "COR-ENCHIDE-01");
        Assert.DoesNotContain("device not identified", f.Fields["completeness"]);
    }

    [Fact]
    public void Enchide_never_joins_on_drive_letter_mount_point_volume_name_or_label()
    {
        var hist = Hist("VeraCrypt", Vault, ("mount_point", "E:"), ("volume_name", "VAULT"));
        var sameLetter = Lnk(@"D:\other.bin");
        var labelled = Art("LNK Files", ("target_path", @"F:\x.bin"), ("accessed_utc", T(2)), ("drive_type", "Removable"), ("volume_label", "VAULT"), ("drive_letter", "D:"), ("source_file", "s.lnk"));
        var usbNoSerial = Mod("crossplatform.osmetrics", "USB Device History", ("volume_name", "VAULT"), ("drive_letter", "D:"), ("connect_times", T(-5)), ("device_name", "VAULT"));
        var f = One(new[] { Bam(Sid, T(0), Vc), hist, sameLetter, labelled, usbNoSerial }, "COR-ENCHIDE-01");
        Assert.Contains("volume not identified", f.Fields["completeness"]);
        Assert.Equal(new[] { "value" }, Links(f));
    }

    [Fact]
    public void Enchide_the_path_key_is_letter_free_so_a_remount_on_another_letter_still_links()
    {
        // documents the built behaviour: the key is the path without its drive letter (a different file at the same path on another drive would also link)
        var f = One(new[] { Bam(Sid, T(0), Vc), Hist(), Lnk(@"E:\vault.hc", drive: "Fixed") }, "COR-ENCHIDE-01");   // F1: a removable file on another letter no longer links; a fixed remount does
        Assert.DoesNotContain("volume not identified", f.Fields["completeness"]);
    }

    [Fact]
    public void Enchide_history_of_another_tool_or_a_different_program_is_no_finding()
    {
        None(new[] { Bam(Sid, T(0), Vc), Hist("Cryptomator") }, "COR-ENCHIDE-01");
        None(new[] { Bam(Sid, T(0), @"C:\Program Files\TrueCrypt\TrueCrypt.exe"), Hist("VeraCrypt") }, "COR-ENCHIDE-01");
        None(new[] { Bam(Sid, T(0), @"C:\Program Files\Neutral\tool.exe"), Hist("VeraCrypt") }, "COR-ENCHIDE-01");
    }

    [Fact]
    public void Enchide_a_lone_tool_run_or_a_lone_history_row_is_no_finding()
    {
        None(new[] { Bam(Sid, T(0), Vc) }, "COR-ENCHIDE-01");
        None(new[] { Hist() }, "COR-ENCHIDE-01");
    }

    [Fact]
    public void Enchide_noise_marked_anchor_or_history_is_no_finding()
    {
        None(new[] { Stamp(Bam(Sid, T(0), Vc)), Hist() }, "COR-ENCHIDE-01");
        None(new[] { Bam(Sid, T(0), Vc), Stamp(Hist()) }, "COR-ENCHIDE-01");
    }

    [Fact]
    public void Enchide_account_only_context_is_irrelevant_a_second_account_running_the_tool_still_joins_by_name()
    {
        // the tool's own history names no account, so the link is the tool name alone, and it says so
        var f = One(new[] { Bam(Sid2, T(0), Vc), Hist() }, "COR-ENCHIDE-01");
        Assert.Equal("value", Links(f)[0]);
    }

    [Fact]
    public void Enchide_lnk_for_a_different_file_on_the_same_volume_is_not_the_container()
    {
        var f = One(new[] { Bam(Sid, T(0), Vc), Hist(), Lnk(@"D:\holiday.jpg") }, "COR-ENCHIDE-01");
        Assert.Contains("volume not identified", f.Fields["completeness"]);
    }

    [Theory]
    [InlineData("bam")]
    [InlineData("userassist")]
    [InlineData("4688")]
    [InlineData("prefetch")]
    [InlineData("snapshot")]
    public void Enchide_anchors_on_every_execution_source_through_the_tool_name(string kind)
    {
        var run = kind switch
        {
            "bam" => Bam(Sid, T(0), Vc),
            "userassist" => UserAssist("raj", 0, Vc),
            "4688" => Proc4688(Vc, 0),
            "prefetch" => Pf("VERACRYPT.EXE", 0, Vc),
            _ => Snap("4242", Vc),
        };
        Assert.Single(Findings(Run(new[] { run, Hist() }), "COR-ENCHIDE-01"));
    }

    [Fact]
    public void Enchide_a_prefetch_row_with_no_resolved_path_still_anchors_by_tool_name() =>
        One(new[] { Pf("VERACRYPT.EXE", 0), Hist() }, "COR-ENCHIDE-01");

    [Fact]
    public void Enchide_one_tool_seen_by_three_execution_sources_is_one_finding()
    {
        var facts = new List<Fact> { Bam(Sid, T(0), Vc), UserAssist("raj", 1, Vc), Pf("VERACRYPT.EXE", 2, Vc), Hist() };
        Assert.Single(Findings(Run(facts), "COR-ENCHIDE-01"));
    }

    [Fact]
    public void Enchide_one_tool_seen_by_bam_and_a_prefetch_row_with_no_path_is_one_finding()
    {
        var facts = new List<Fact> { Bam(Sid, T(0), Vc), Pf("VERACRYPT.EXE", 2), Hist() };
        Assert.Single(Findings(Run(facts), "COR-ENCHIDE-01"));
    }

    [Fact]
    public void Enchide_the_entropy_catalogue_row_for_the_same_file_is_not_the_history_step()
    {
        var cat = Enc(("path", Vault), ("matched_name", "VeraCrypt"), ("app", "VeraCrypt"), ("modified_utc", T(1)));
        None(new[] { Bam(Sid, T(0), Vc), cat }, "COR-ENCHIDE-01");
    }

    // ---- COR-DLDEL-01 ---------------------------------------------------------------------------------

    [Fact]
    public void Dldel_positive_with_a_run_in_between_checks_links_and_medium()
    {
        var f = One(new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), Bin(Dest, 20) }, "COR-DLDEL-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("3 of 5 steps (3 optional)", f.Fields["completeness"]);
        Assert.Equal(new[] { "record", "record" }, Links(f));
    }

    [Fact]
    public void Dldel_without_a_red_flag_is_no_finding()
    {
        None(new[] { Dl(@"C:\Users\raj\Downloads\report.pdf", 0), Bin(@"C:\Users\raj\Downloads\report.pdf", 20) }, "COR-DLDEL-01");
        None(new[] { Dl(Dest, 0), Bin(Dest, 20) }, "COR-DLDEL-01");
    }

    [Fact]
    public void Dldel_a_keyword_flag_on_the_path_is_the_red_flag_and_a_high_flag_makes_it_high()
    {
        var med = One(new[] { Dl(Dest, 0), Kw(Dest, Severity.Medium), Bin(Dest, 20) }, "COR-DLDEL-01");
        Assert.Equal(Severity.Medium, med.Severity);
        Assert.Contains("Matched an indicator", StepNames(med));
        var high = One(new[] { Dl(Dest, 0), Kw(Dest, Severity.High), Bin(Dest, 20) }, "COR-DLDEL-01");
        Assert.Equal(Severity.High, high.Severity);
    }

    [Fact]
    public void Dldel_a_low_flag_is_no_red_flag() =>
        None(new[] { Dl(Dest, 0), Kw(Dest, Severity.Low), Bin(Dest, 20) }, "COR-DLDEL-01");

    [Fact]
    public void Dldel_deletion_before_the_download_is_no_finding()
    {
        None(new[] { Dl(Dest, 10), Bam(Sid, T(15), Dest), Bin(Dest, 0) }, "COR-DLDEL-01");
        None(new[] { Dl(Dest, 10), Kw(Dest, Severity.Medium), Bin(Dest, 0) }, "COR-DLDEL-01");
    }

    [Fact]
    public void Dldel_a_run_dated_after_the_deletion_does_not_hide_a_flagged_download_that_was_binned()
    {
        // the flag already makes it a lead; a later row for the same path must not break the chain
        var facts = new[] { Dl(Dest, 0), Kw(Dest, Severity.Medium), Bam(Sid, T(30), Dest), Bin(Dest, 20) };
        Assert.Single(Findings(Run(facts), "COR-DLDEL-01"));
    }

    [Fact]
    public void Dldel_a_different_file_or_folder_is_no_finding()
    {
        None(new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), Bin(@"C:\Users\raj\Downloads\other.exe", 20) }, "COR-DLDEL-01");
        None(new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), Bin(@"C:\Users\raj\Documents\tool.exe", 20) }, "COR-DLDEL-01");
    }

    [Fact]
    public void Dldel_noise_marked_download_is_no_anchor()
    {
        None(new[] { Stamp(Dl(Dest, 0)), Bam(Sid, T(5), Dest), Bin(Dest, 20) }, "COR-DLDEL-01");
    }

    [Fact]
    public void Dldel_a_deletion_seen_only_by_the_file_system_is_out_of_scope_and_the_rule_says_so()
    {
        var mft = Mod("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", ("original_path", Dest), ("file_name", "tool.exe"), ("record_number", "42"), ("user_account", "raj"));
        var facts = new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), mft };
        var all = Run(facts);
        Assert.Empty(Findings(all, "COR-DLDEL-01"));
        Assert.Contains("A deletion that bypassed the Recycle Bin, and a download that never ran and has no flag, are not checked", Rule(all, "COR-DLDEL-01").GetProperty("status").GetString());
    }

    [Fact]
    public void Dldel_a_file_system_deletion_row_is_listed_as_corroboration_without_changing_severity()
    {
        var usn = Mod("windows.artifacts.lab", "NTFS $UsnJrnl", ("path", Dest), ("file_name", "tool.exe"), ("change_types", "FileDelete"), ("first_change_utc", T(21)), ("mft_entry_number", "42"), ("mft_sequence_number", "3"));
        var f = One(new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), Bin(Dest, 20), usn }, "COR-DLDEL-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Contains("Deletion confirmed elsewhere", StepNames(f));
    }

    [Fact]
    public void Dldel_the_corroborating_row_alone_never_stands_in_for_the_recycle_bin()
    {
        var usn = Mod("windows.artifacts.lab", "NTFS $UsnJrnl", ("path", Dest), ("file_name", "tool.exe"), ("change_types", "FileDelete"), ("first_change_utc", T(21)), ("mft_entry_number", "42"), ("mft_sequence_number", "3"));
        None(new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), usn }, "COR-DLDEL-01");
    }

    [Fact]
    public void Dldel_an_executable_download_finding_is_a_red_flag()
    {
        var flag = Finding("analyzers.osartifacts", "Executable Download", Severity.Medium, ("path", Dest));
        var f = One(new[] { Dl(Dest, 0), flag, Bin(Dest, 20) }, "COR-DLDEL-01");
        Assert.Equal(Severity.Medium, f.Severity);
    }

    [Fact]
    public void Dldel_one_download_and_one_binned_file_is_one_finding_even_with_three_run_sources()
    {
        var facts = new[] { Dl(Dest, 0), Bam(Sid, T(5), Dest), UserAssist("raj", 6, Dest), Pf("TOOL.EXE", 7, Dest), Bin(Dest, 20) };
        Assert.Single(Findings(Run(facts), "COR-DLDEL-01"));
    }

    // ---- COR-PWGUESS-01 -------------------------------------------------------------------------------

    [Fact]
    public void Pwguess_positive_checks_severity_link_and_burst_count()
    {
        var facts = Fails(6); facts.Add(Ok(8));
        var f = One(facts, "COR-PWGUESS-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("2 of 2 steps", f.Fields["completeness"]);
        Assert.Equal(new[] { "value" }, Links(f));
        var burst = Steps(f)[1];
        Assert.Equal("Name+Endpoint", burst.GetProperty("join_key").GetString());
        Assert.Equal(6, burst.GetProperty("record_count").GetInt32());
    }

    [Fact]
    public void Pwguess_threshold_is_five_failures()
    {
        var four = Fails(4); four.Add(Ok(8));
        None(four, "COR-PWGUESS-01");
        var five = Fails(5); five.Add(Ok(8));
        One(five, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_failures_older_than_ten_minutes_do_not_count()
    {
        var facts = Fails(6); facts.Add(Ok(25));
        None(facts, "COR-PWGUESS-01");
    }

    [Theory]
    [InlineData("-")]
    [InlineData("")]
    [InlineData("LOCAL")]
    [InlineData("local")]
    [InlineData("fe80::1")]
    [InlineData("0.0.0.0")]
    public void Pwguess_failures_and_success_from_a_non_remote_address_are_no_finding(string ip)
    {
        var facts = Fails(6, "raj", ip); facts.Add(Ok(8, "raj", ip));
        None(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_failures_from_a_blank_address_and_a_remote_success_do_not_meet()
    {
        var facts = Fails(6, "raj", "-"); facts.Add(Ok(8));
        None(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_failures_from_another_address_are_no_finding()
    {
        var facts = Fails(6, "raj", "203.0.113.9"); facts.Add(Ok(8, "raj", "203.0.113.77"));
        None(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_failures_split_over_two_addresses_never_add_up()
    {
        var facts = Fails(3, "raj", "203.0.113.9"); facts.AddRange(Fails(3, "raj", "203.0.113.77", 3)); facts.Add(Ok(8));
        None(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_failures_for_another_name_are_no_finding()
    {
        var facts = Fails(6, "admin"); facts.Add(Ok(8, "raj"));
        None(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_failures_after_the_success_are_no_finding()
    {
        var facts = Fails(6, "raj", "203.0.113.9", 10); facts.Add(Ok(8));
        None(facts, "COR-PWGUESS-01");
    }

    [Theory]
    [InlineData("3", true)]
    [InlineData("10", true)]
    [InlineData("2", false)]
    [InlineData("4", false)]
    [InlineData("5", false)]
    [InlineData("7", false)]
    [InlineData("11", false)]
    [InlineData("", false)]
    public void Pwguess_only_a_network_or_remote_interactive_logon_type_anchors(string type, bool fires)
    {
        var facts = Fails(6); facts.Add(Ok(8, "raj", "203.0.113.9", type));
        Assert.Equal(fires, Findings(Run(facts), "COR-PWGUESS-01").Count == 1);
    }

    [Fact]
    public void Pwguess_a_success_with_no_logon_type_is_no_anchor()
    {
        var facts = Fails(6); facts.Add(Evt("Logon Events", "4624", T(8), ("data_TargetUserName", "raj"), ("data_IpAddress", "203.0.113.9")));
        None(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_name_forms_domain_prefix_and_case_meet_on_the_canonical_name()
    {
        var facts = Fails(6, @"CORP\Raj"); facts.Add(Ok(8, "raj"));
        One(facts, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_five_failures_and_reconnects_are_one_finding()
    {
        var facts = Fails(5); facts.Add(Ok(8)); facts.Add(Ok(9)); facts.Add(Ok(10, "raj", "203.0.113.9", "10"));
        Assert.Single(Findings(Run(facts), "COR-PWGUESS-01"));
    }

    [Fact]
    public void Pwguess_two_separate_bursts_are_two_findings()
    {
        var facts = Fails(6); facts.Add(Ok(8)); facts.AddRange(Fails(6, "raj", "203.0.113.9", 100)); facts.Add(Ok(108));
        Assert.Equal(2, Findings(Run(facts), "COR-PWGUESS-01").Count);
    }

    [Fact]
    public void Pwguess_a_second_account_attacked_from_the_same_address_is_its_own_finding()
    {
        var facts = Fails(6); facts.Add(Ok(8)); facts.AddRange(Fails(6, "ops", "203.0.113.9")); facts.Add(Ok(8, "ops"));
        Assert.Equal(2, Findings(Run(facts), "COR-PWGUESS-01").Count);
    }

    [Fact]
    public void Pwguess_noise_marked_success_or_failures_are_no_finding()
    {
        var a = Fails(6); a.Add(Stamp(Ok(8)));
        None(a, "COR-PWGUESS-01");
        var b = Fails(6).Select((f, i) => i < 2 ? Stamp(f) : f).ToList(); b.Add(Ok(8));
        None(b, "COR-PWGUESS-01");
    }

    [Fact]
    public void Pwguess_the_sign_in_row_shows_its_logon_type_in_the_evidence()
    {
        var facts = Fails(6); facts.Add(Ok(8));
        Assert.Contains("Logon type", One(facts, "COR-PWGUESS-01").Fields["evidence"]);   // N8: the detail column reads the real field
    }

    // ---- COR-REMOTERUN-01 -----------------------------------------------------------------------------

    private static List<Fact> Remote(Fact? session = null, params Fact[] more)
    {
        var l = new List<Fact> { UserAccount(Sid, "raj"), session ?? Rdp(), Bam(Sid, T(30), @"C:\Users\raj\Downloads\x.exe") };
        l.AddRange(more);
        return l;
    }

    [Fact]
    public void Remoterun_positive_checks_severity_link_completeness_and_wording()
    {
        var f = One(Remote(), "COR-REMOTERUN-01");
        Assert.Equal(Severity.Medium, f.Severity);
        Assert.Equal("2 of 3 steps (1 optional)", f.Fields["completeness"]);
        Assert.Equal(new[] { "value" }, Links(f));
        Assert.Equal("Account inside session", Steps(f)[1].GetProperty("join_key").GetString());
        Assert.Contains("Program ran in session", StepNames(f));
        Assert.DoesNotContain("first run", f.Fields["evidence"], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Remoterun_a_session_end_past_the_latest_dated_record_is_clamped_and_says_so()
    {
        var f = One(Remote(), "COR-REMOTERUN-01");
        Assert.Contains("session end set to the latest dated artifact on this machine", f.Fields["evidence"]);
    }

    [Fact]
    public void Remoterun_set_to_start_adds_a_record_link()
    {
        var f = One(Remote(null, RunKey(@"C:\Users\raj\Downloads\x.exe")), "COR-REMOTERUN-01");
        Assert.Equal("3 of 3 steps (1 optional)", f.Fields["completeness"]);
        Assert.Equal(new[] { "value", "record" }, Links(f));
    }

    [Fact]
    public void Remoterun_two_staged_programs_in_one_session_are_one_finding() =>
        Assert.Single(Findings(Run(Remote(null, Bam(Sid, T(31), @"C:\Users\raj\Downloads\y.exe"))), "COR-REMOTERUN-01"));

    [Fact]
    public void Remoterun_a_session_with_no_end_is_no_finding()
    {
        var noEnd = Mod("windows.eventlogs.lab", "RDP Sessions", ("user_account", "raj"), ("data_Address", "203.0.113.9"), ("first_event_utc", T(0)));
        None(Remote(noEnd), "COR-REMOTERUN-01");
        None(Remote(Rdp(to: 0)), "COR-REMOTERUN-01");
    }

    [Theory]
    [InlineData("LOCAL")]
    [InlineData("-")]
    [InlineData("")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    public void Remoterun_a_session_without_a_remote_address_is_no_finding(string addr)
    {
        None(Remote(Rdp(addr: addr, sub: "Interactive Sessions")), "COR-REMOTERUN-01");
        None(Remote(Rdp(addr: addr)), "COR-REMOTERUN-01");
    }

    [Fact]
    public void Remoterun_a_remote_interactive_session_row_counts()
    {
        One(Remote(Rdp(addr: "10.1.2.3", sub: "Interactive Sessions")), "COR-REMOTERUN-01");
    }

    [Theory]
    [InlineData(-1, false)]
    [InlineData(0, true)]
    [InlineData(60, true)]
    [InlineData(61, false)]
    public void Remoterun_the_run_must_fall_inside_the_session_interval(int at, bool fires)
    {
        var facts = new List<Fact> { UserAccount(Sid, "raj"), Rdp(from: 0, to: 60), Bam(Sid, T(at), @"C:\Users\raj\Downloads\x.exe"), Bam(Sid2, T(500), @"C:\Program Files\Neutral\z.exe") };   // a later dated row so the session end is not clamped
        Assert.Equal(fires, Findings(Run(facts), "COR-REMOTERUN-01").Count == 1);
    }

    [Fact]
    public void Remoterun_a_program_files_run_needs_a_signal()
    {
        var plain = new List<Fact> { UserAccount(Sid, "raj"), Rdp(), Bam(Sid, T(30), @"C:\Program Files\Neutral\tool.exe") };
        None(plain, "COR-REMOTERUN-01");
        var flagged = new List<Fact> { UserAccount(Sid, "raj"), Rdp(), Bam(Sid, T(30), @"C:\Program Files\BleachBit\bleachbit.exe") };
        One(flagged, "COR-REMOTERUN-01");
        var cmd = new List<Fact> { UserAccount(Sid, "raj"), Rdp(), Evt("Process Execution", "4688", T(30), ("data_NewProcessName", @"C:\Windows\System32\cmd.exe"), ("data_SubjectUserSid", Sid), ("data_CommandLine", "powershell -enc AAAA")) };
        One(cmd, "COR-REMOTERUN-01");
    }

    [Fact]
    public void Remoterun_another_account_is_no_finding()
    {
        var facts = new List<Fact> { UserAccount(Sid, "raj"), UserAccount(Sid2, "ops"), Rdp(), Bam(Sid2, T(30), @"C:\Users\ops\Downloads\x.exe") };
        None(facts, "COR-REMOTERUN-01");
    }

    [Fact]
    public void Remoterun_sid_form_name_form_and_domain_form_meet_on_the_canonical_account()
    {
        One(Remote(Rdp(@"CORP\raj")), "COR-REMOTERUN-01");   // domain-prefixed session name, BAM by SID
        var ua = new List<Fact> { Rdp(), UserAssist("raj", 30, @"C:\Users\raj\Downloads\x.exe") };   // name form on both sides, no SID table
        One(ua, "COR-REMOTERUN-01");
        var s4688 = new List<Fact> { UserAccount(Sid, "raj"), Rdp(), Proc4688(@"C:\Users\raj\Downloads\x.exe", 30) };
        One(s4688, "COR-REMOTERUN-01");
    }

    [Fact]
    public void Remoterun_a_sid_with_no_known_name_does_not_meet_a_name_form_session() =>
        None(new List<Fact> { Rdp(), Bam(Sid, T(30), @"C:\Users\raj\Downloads\x.exe") }, "COR-REMOTERUN-01");

    [Fact]
    public void Remoterun_noise_marked_session_or_program_is_no_finding()
    {
        None(new List<Fact> { UserAccount(Sid, "raj"), Stamp(Rdp()), Bam(Sid, T(30), @"C:\Users\raj\Downloads\x.exe") }, "COR-REMOTERUN-01");
        None(new List<Fact> { UserAccount(Sid, "raj"), Rdp(), Stamp(Bam(Sid, T(30), @"C:\Users\raj\Downloads\x.exe")) }, "COR-REMOTERUN-01");
    }

    [Fact]
    public void Remoterun_an_undated_live_process_cannot_fill_the_run()
    {
        None(new List<Fact> { UserAccount(Sid, "raj"), Rdp(), Snap("77", @"C:\Users\raj\Downloads\x.exe") }, "COR-REMOTERUN-01");
    }

    [Fact]
    public void Remoterun_an_rdp_row_and_an_interactive_row_for_one_session_are_one_finding()
    {
        var facts = Remote(Rdp(), Rdp(addr: "203.0.113.9", sub: "Interactive Sessions"));
        Assert.Single(Findings(Run(facts), "COR-REMOTERUN-01"));
    }

    [Fact]
    public void Remoterun_an_rdp_row_and_an_interactive_row_starting_seconds_apart_are_still_one_session()
    {
        var rdp = Mod("windows.eventlogs.lab", "RDP Sessions", ("user_account", "raj"), ("data_Address", "203.0.113.9"), ("first_event_utc", Ts(0)), ("last_event_utc", T(60)));
        var inter = Mod("windows.eventlogs.lab", "Interactive Sessions", ("user_account", "raj"), ("data_Address", "203.0.113.9"), ("first_event_utc", Ts(7)), ("last_event_utc", T(60)));
        Assert.Single(Findings(Run(Remote(rdp, inter)), "COR-REMOTERUN-01"));
    }

    [Fact]
    public void Remoterun_the_same_program_in_a_second_session_is_a_second_finding()
    {
        var facts = Remote(Rdp(from: 0, to: 60), Rdp(from: 200, to: 260), Bam(Sid, T(230), @"C:\Users\raj\Downloads\z.exe"));
        Assert.Equal(2, Findings(Run(facts), "COR-REMOTERUN-01").Count);
    }

    // ---- N2: ToolName ---------------------------------------------------------------------------------

    [Theory]
    [InlineData(@"C:\Program Files\VeraCrypt\VeraCrypt.exe", "veracrypt")]
    [InlineData("VERACRYPT.EXE", "veracrypt")]
    [InlineData("/usr/bin/bleachbit", "bleachbit")]
    [InlineData("tool.EXE", "tool")]
    [InlineData("tool", "tool")]
    [InlineData("setup.com", "setup.com")]
    [InlineData("a.exe.exe", "a.exe")]
    [InlineData(@"\\srv\share\Tool.exe", "tool")]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData(null, null)]
    [InlineData(".exe", null)]
    public void Toolname_is_lower_without_folder_or_exe(string? raw, string? want) => Assert.Equal(want, JoinKeys.ToolName(raw));

    [Theory]
    [InlineData("windows.artifacts", "BAM/DAM", "image_path")]
    [InlineData("windows.artifacts", "UserAssist", "name_rot13_decoded")]
    [InlineData("windows.eventlogs.lab", "Process Execution", "data_NewProcessName")]
    [InlineData("crossplatform.liveioc", "Process Snapshot", "image")]
    [InlineData("windows.artifacts", "Prefetch", "executable")]
    public void Toolname_name_key_is_projected_on_every_n2_source(string module, string sub, string field)
    {
        var keys = CorrelationTable.Projections[(module, sub)].SelectMany(p => p.Keys ?? Array.Empty<Key>()).ToList();
        Assert.Contains(keys, k => k.Kind == JoinKind.Name && k.Norm == Norm.ToolName && k.Fields.Contains(field));
    }

    // ---- N3: record_type split ------------------------------------------------------------------------

    [Fact]
    public void Record_type_container_history_projects_container_mounted_with_a_path_and_a_name_key()
    {
        var p = CorrelationTable.Projections[("crossplatform.filecategory", "Encryption & Anti-Forensics")];
        var mounted = Assert.Single(p, x => x.Kind == ActKind.ContainerMounted);
        Assert.True(mounted.When!(Hist()));
        Assert.False(mounted.When!(Wipe()));
        Assert.False(mounted.When!(Enc(("path", @"C:\x\a.exe"))));
        Assert.Contains(mounted.Keys!, k => k.Kind == JoinKind.Path && k.Fields.Contains("volume_path"));
        Assert.Contains(mounted.Keys!, k => k.Kind == JoinKind.Name && k.Fields.Contains("tool"));
    }

    [Fact]
    public void Record_type_wiper_config_projects_a_tagged_file_seen_and_the_catalogue_row_is_unchanged()
    {
        var p = CorrelationTable.Projections[("crossplatform.filecategory", "Encryption & Anti-Forensics")];
        var wiper = Assert.Single(p, x => x.Tag == "wiper");
        Assert.Equal(ActKind.FileSeen, wiper.Kind);
        Assert.True(wiper.When!(Wipe()));
        Assert.False(wiper.When!(Hist()));
        var cat = Assert.Single(p, x => x.Kind == ActKind.FileSeen && x.Tag != "wiper");
        Assert.True(cat.When!(Enc(("path", @"C:\x\a.exe"), ("matched_name", "VeraCrypt"))));
        Assert.True(cat.When!(Enc(("record_type", "catalogue"), ("path", @"C:\x\a.exe"))));
        Assert.False(cat.When!(Hist()));
        Assert.False(cat.When!(Wipe()));
    }

    [Fact]
    public void A_container_history_row_is_not_a_second_catalogue_signal()
    {
        var all = Run(new[] { Hist() });
        var unl = Findings(all).Single(f => f.Fields["rule_id"] == "COR-UNLINKED-01");
        var names = Steps(unl).Select(x => x.GetProperty("step").GetString()).ToList();
        Assert.Equal(new[] { "Container program history lists an encrypted volume" }, names);
    }

    // ---- N4: engine plumbing --------------------------------------------------------------------------

    [Fact]
    public void Note_of_a_playbook_is_appended_to_its_status_only()
    {
        var all = Run(new[] { Dl(Dest, 0), Bin(Dest, 20) });
        Assert.Contains("A deletion that bypassed the Recycle Bin, and a download that never ran and has no flag, are not checked", Rule(all, "COR-DLDEL-01").GetProperty("status").GetString());
        foreach (var id in B4Rules.Where(r => r != "COR-DLDEL-01")) Assert.DoesNotContain("Recycle Bin", Rule(all, id).GetProperty("status").GetString());
    }

    [Fact]
    public void Only_dldel_requires_a_signal_and_the_two_note_steps_are_the_only_skip_notes()
    {
        Assert.Equal(new[] { "COR-DLDEL-01" }, CorrelationTable.Playbooks.Where(p => p.RequireSignal).Select(p => p.Id));
        Assert.Equal(new[] { "COR-COVER-01", "COR-PWGUESS-01", "COR-REMOTERUN-01", "COR-ACCTABUSE-01", "COR-ACCTREVIVE-01" }.OrderBy(x => x), CorrelationTable.Playbooks.Where(p => p.Episodic || p.SharedKey is not null).Select(p => p.Id).OrderBy(x => x));
    }

    // ---- the Admissible change: undated rows through Value links --------------------------------------

    [Fact]
    public void Value_links_that_accept_an_undated_row_are_exactly_the_two_tool_name_steps()
    {
        var open = new List<string>();
        foreach (var pb in CorrelationTable.Playbooks)
            for (var s = 1; s < pb.Steps.Length; s++)
                if (pb.Steps[s].AllowUndated && CorrelationTable.LinkOfStep(pb.Steps[s]) is LinkType.Value) open.Add($"{pb.Id}/{pb.Steps[s].Name}");
        Assert.Equal(new[]
        {
            "COR-APPGONE-01/Last used, and no longer found", "COR-BROWSERWIPE-01/Deleted history recovered", "COR-COVER-01/Wiper settings found", "COR-ENCHIDE-01/Container in program history",
            "COR-GATEKEEPER-01/App opened or set to start", "COR-GATEKEEPER-01/Downloaded", "COR-PH31-01/Account registered to that number", "COR-RATSCREEN-01/Allowed to control the computer", "COR-RATSCREEN-01/Installer downloaded", "COR-RATSCREEN-01/Program ran", "COR-ROOTCRON-01/Entry's account switched to root", "COR-USBOUT-01/Same-name file in user folder",
            "COR-WALLET-01/Address on watchlist", "COR-WALLET-01/Program ran",
        }, open.OrderBy(x => x));   // B5 adds the name-and-size step; W2 adds the browser-profile, Gatekeeper and wallet steps
    }

    [Fact]
    public void The_two_open_value_steps_can_only_be_filled_by_a_projection_that_has_no_act_time()
    {
        foreach (var (kind, tag) in new[] { (ActKind.FileSeen, "wiper"), (ActKind.ContainerMounted, (string?)null) })
            foreach (var p in CorrelationTable.Projections.Values.SelectMany(x => x).Where(x => x.Kind == kind && (tag is null || x.Tag == tag) && x.Keys?.Any(k => k.Kind == JoinKind.Name) == true))
                Assert.Equal(TimeKind.Bound, p.Time);   // a dated row (BAM, 4688, Prefetch...) can never reach these steps
    }

    [Fact]
    public void An_undated_row_with_a_common_tool_name_cannot_attach_through_a_value_link_in_any_shipped_playbook()
    {
        var chains = AllPlaybookFacts();
        string Sig(IEnumerable<Fact> facts) => string.Join("\n", Run(facts).Where(f => f.ModuleId == Corr && f.SubArtifact == CorrelationTable.FindingSub && f.Fields["rule_id"]!.StartsWith("COR-") && f.Fields["rule_id"] is not ("COR-UNLINKED-01" or "COR-CHAIN-01" or "COR-SIGNALS-01"))
            .Select(f => f.Fields["rule_id"] + "|" + f.Fields["completeness"] + "|" + f.Fields["steps"]).OrderBy(x => x, StringComparer.Ordinal));
        var baseline = Sig(chains);
        Assert.NotEmpty(baseline);
        var names = new[] { "setup", "updater", "svc", "upd", "x", "tool", "powershell", "cmd", "notepad", "helper" };   // family names are anchors by design and have their own tests
        var undated = new List<Fact>();
        var n = 900;
        foreach (var nm in names)
        {
            undated.Add(Snap((n++).ToString(), $@"C:\Other\{nm}.exe"));
            undated.Add(Snap((n++).ToString(), $@"C:\Program Files\Neutral\{nm}.exe"));
            undated.Add(Art("Prefetch", ("executable", nm.ToUpperInvariant() + ".EXE")));
        }
        Assert.Equal(baseline, Sig(chains.Concat(undated)));
    }

    [Fact]
    public void Cover_an_undated_bleachbit_process_and_prefetch_row_never_become_the_cleaner()
    {
        None(new[] { Clear(0), Snap("5", Cleaner), Art("Prefetch", ("executable", "BLEACHBIT.EXE")) }, "COR-COVER-01");
    }

    [Fact]
    public void Enchide_an_undated_wiper_or_unrelated_history_row_cannot_fill_the_history_step_for_another_tool()
    {
        None(new[] { Bam(Sid, T(0), Vc), Wipe("VeraCrypt") }, "COR-ENCHIDE-01");   // a wiper-config row is not container history
        None(new[] { Bam(Sid, T(0), @"C:\Users\raj\Downloads\setup.exe"), Hist("setup", @"D:\s.hc") }, "COR-ENCHIDE-01");   // a common name that is no container tool
    }

    // ---- coverage -------------------------------------------------------------------------------------

    [Fact]
    public void Coverage_lists_every_new_rule()
    {
        var cov = Coverage(Run(new[] { Bam(Sid, T(0), @"C:\x\a.exe") })).Fields["rules"]!;
        foreach (var id in B4Rules) Assert.Contains(id, cov);
    }

    [Fact]
    public void Coverage_reports_evaluated_no_match_for_all_five_when_sources_ran_and_nothing_matched()
    {
        var facts = new List<Fact>
        {
            Evt("Log Tampering", "1102", T(0), ("data_SubjectUserSid", "S-1-5-18"), ("data_Channel", "Security")),
            Bam(Sid, T(1), @"C:\Program Files\Neutral\tool.exe"),
            Enc(("path", @"C:\x\a.exe"), ("matched_name", "VeraCrypt"), ("modified_utc", T(2))),
            Dl(@"C:\Users\raj\Downloads\n.pdf", 0), Bin(@"C:\Users\raj\Documents\other.txt", 3),
            Evt("Logon Events", "4624", T(4), ("data_TargetUserName", "raj"), ("data_IpAddress", "-"), ("data_LogonType", "2")),
            Rdp(addr: "LOCAL", sub: "Interactive Sessions"),
        };
        var all = Run(facts);
        foreach (var id in B4Rules)
        {
            var r = Rule(all, id);
            Assert.StartsWith("evaluated", r.GetProperty("status").GetString());
            Assert.Equal(0, r.GetProperty("found").GetInt32());
        }
    }

    [Fact]
    public void Coverage_reports_not_evaluable_when_no_source_module_ran()
    {
        var all = Run(new[] { UserAccount(Sid, "raj") });
        foreach (var id in B4Rules) Assert.StartsWith("not evaluable", Rule(all, id).GetProperty("status").GetString());
    }

    [Fact]
    public void Coverage_reports_source_present_zero_rows_when_the_module_ran_without_the_artifact()
    {
        var facts = new List<Fact> { Mod("windows.eventlogs.lab", "Task Events", ("data_TaskName", "t"), ("event_id", "106"), ("time_created_utc", T(0))), Art("Shimcache", ("path", @"C:\x\n.exe")),
            Mod("crossplatform.filecategory", "VPN Apps", ("path", @"C:\x\v.exe")), Mod("crossplatform.browser", "Browsing History", ("url", "https://example.test/"), ("visit_time_utc", T(0))),
            Mod("crossplatform.deletedfiles", "Trash", ("original_path", @"/h/x"), ("deletion_time_utc", T(0))) };
        var all = Run(facts);
        foreach (var id in B4Rules.Where(r => r != "COR-DLDEL-01")) Assert.StartsWith("source present, 0 rows", Rule(all, id).GetProperty("status").GetString());
    }

    [Fact]
    public void Coverage_counts_a_fired_rule_for_each_new_playbook()
    {
        var all = Run(AllB4Facts());
        foreach (var id in B4Rules) Assert.Equal(1, Rule(all, id).GetProperty("found").GetInt32());
        Assert.StartsWith("evaluated, 1 found", Rule(all, "COR-COVER-01").GetProperty("status").GetString());
    }

    // ---- keep-cited -----------------------------------------------------------------------------------

    [Fact]
    public void Cited_noise_stamped_rows_survive_the_noise_drop_and_the_report_budget()
    {
        var facts = new List<Fact>
        {
            Dl(Dest, 0), Bam(Sid, T(5), Dest), Stamp(Bin(Dest, 20)),   // DLDEL: the deletion is a record link
            Bam(Sid, T(100), Vc), Hist(), Stamp(Lnk(Vault)),   // ENCHIDE: the opened-on-volume row
        };
        var all = Run(facts);
        var dl = Assert.Single(Findings(all, "COR-DLDEL-01"));
        var en = Assert.Single(Findings(all, "COR-ENCHIDE-01"));
        var bin = all.Single(x => x.SubArtifact == "Recycle Bin");
        var lnk = all.Single(x => x.SubArtifact == "LNK Files");
        Assert.Contains(dl.Fields["finding_id"]!, bin.Fields["finding_refs"]!);
        Assert.Contains(en.Fields["finding_id"]!, lnk.Fields["finding_refs"]!);
        var kept = ScanRunner.DropSystemNoise(all.ToList(), new FootprintLog());
        Assert.Contains(kept, x => x.SubArtifact == "Recycle Bin");
        Assert.Contains(kept, x => x.SubArtifact == "LNK Files");
        var padded = kept.Concat(Enumerable.Range(0, 8).Select(i => Art("Amcache", ("path", $@"C:\Users\raj\Downloads\filler_{i}.exe")))).ToList();
        var (carried, _) = ReportBudget.Apply(padded, perSubArtifactCap: 1);
        Assert.Contains(carried, x => x.SubArtifact == "Recycle Bin" && ReportBudget.IsCited(x));
        Assert.Contains(carried, x => x.SubArtifact == "LNK Files" && ReportBudget.IsCited(x));
    }

    [Fact]
    public void Every_fact_a_new_finding_cites_carries_its_finding_id()
    {
        var all = Run(AllB4Facts());
        foreach (var f in Findings(all).Where(x => B4Rules.Contains(x.Fields["rule_id"]!)))
            Assert.True(all.Count(x => x.ModuleId != Corr && (x.Fields.GetValueOrDefault("finding_refs") ?? "").Contains(f.Fields["finding_id"]!)) >= Steps(f).Count);
    }

    // ---- standing: banned words, determinism, playbooks off -------------------------------------------

    private static readonly string[] Banned =
        { "suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to" };

    private static List<Fact> AllB4Facts()
    {
        var f = new List<Fact> { TimeZone("UTC+05:30"), UserAccount(Sid, "raj") };
        f.AddRange(new[] { Clear(0), Bam(Sid, T(30), Cleaner), Wipe() });   // COVER
        f.AddRange(new[] { Bam(Sid, T(400), Vc), Hist(), Lnk(Vault), Usb(), Finding("analyzers.encryption", "Encrypted Container (corroborated by the container tool's own history)", Severity.High, ("path", Vault)) });   // ENCHIDE
        f.AddRange(new[] { Dl(Dest, 600), Bam(Sid, T(605), Dest), Bin(Dest, 620) });   // DLDEL
        f.AddRange(Fails(6, "ops", "203.0.113.9", 800)); f.Add(Ok(808, "ops")); f.Add(Ok(809, "ops"));   // PWGUESS
        f.AddRange(new[] { Rdp(from: 1000, to: 1060), Bam(Sid, T(1030), @"C:\Users\raj\Downloads\x.exe"), RunKey(@"C:\Users\raj\Downloads\x.exe") });   // REMOTERUN
        return f;
    }

    [Fact]
    public void The_combined_scenario_fires_all_five_rules_once_and_only_enchide_is_high()
    {
        var all = Run(AllB4Facts());
        foreach (var id in B4Rules) Assert.Single(Findings(all, id));
        Assert.Equal(Severity.High, Findings(all, "COR-ENCHIDE-01")[0].Severity);
        foreach (var id in B4Rules.Where(r => r != "COR-ENCHIDE-01")) Assert.Equal(Severity.Medium, Findings(all, id)[0].Severity);
        Assert.DoesNotContain(Findings(all), f => f.Severity > Severity.High);
    }

    [Fact]
    public void No_new_title_step_name_explanation_note_or_finding_text_contains_a_banned_word()
    {
        var fp = new FootprintLog();
        var all = Run(AllB4Facts(), fp);
        var strings = new List<string>();
        foreach (var pb in CorrelationTable.Playbooks.Where(p => B4Rules.Contains(p.Id)))
        {
            strings.Add(pb.Name); strings.AddRange(pb.OtherExplanations); strings.AddRange(pb.Steps.Select(s => s.Name));
            if (pb.Note is not null) strings.Add(pb.Note);
            strings.AddRange(pb.Steps.Where(s => s.SkipNote is not null).Select(s => s.SkipNote!));
        }
        foreach (var f in Findings(all).Where(x => B4Rules.Contains(x.Fields["rule_id"]!))) strings.AddRange(new[] { f.Fields["title"], f.Fields["evidence"], f.Fields["completeness"], f.Fields["other_explanations"], f.Fields["label"] }.Select(s => s ?? ""));
        foreach (var id in B4Rules) strings.Add(Rule(all, id).GetProperty("status").GetString()!);
        strings.AddRange(fp.Snapshot().Where(e => e.ModuleId == Corr).Select(e => e.Detail));
        var bare = Run(new[] { Bam(Sid, T(0), Vc), Hist() }).Where(x => x.SubArtifact == CorrelationTable.FindingSub).Select(x => x.Fields["completeness"] ?? "");
        strings.AddRange(bare);
        Assert.True(strings.Count > 30);
        foreach (var s in strings) foreach (var w in Banned) Assert.False(s.Contains(w, StringComparison.OrdinalIgnoreCase), $"banned word '{w}' in: {s}");
    }

    [Fact]
    public void Every_new_playbook_has_an_other_explanation_and_ids_are_unique()
    {
        var pbs = CorrelationTable.Playbooks.Where(p => B4Rules.Contains(p.Id)).ToList();
        Assert.Equal(5, pbs.Count);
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
        var baseline = Run(AllB4Facts());
        var shuffled = Run(Shuffled(AllB4Facts(), seed));
        Assert.Equal(Dump(baseline), Dump(shuffled));
        Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
    }

    [Fact]
    public void Playbooks_off_emits_none_of_the_new_rules_and_does_not_throw()
    {
        var off = Run(AllB4Facts(), new FootprintLog(), "/nonexistent-sidecar", playbooksOff: true);
        foreach (var id in B4Rules) Assert.Empty(Findings(off, id));
    }

    // ---- one fact list that fires P1 + B3 + B4, to probe every shipped playbook ------------------------

    private static List<Fact> AllPlaybookFacts()
    {
        const string orig = @"C:\Users\raj\Downloads\setup.exe", copy = @"C:\Users\raj\AppData\Roaming\svc\updater.exe", rat = @"C:\Users\raj\Downloads\AnyDesk.exe";
        const string svc = @"C:\Users\Public\svc.exe", task = @"C:\Users\raj\AppData\Roaming\x\upd.exe";
        var sha = new string('a', 40);
        Fact Amc(string p, int m) => Art("Amcache", ("path", p.ToLowerInvariant()), ("sha1", sha), ("key_last_write_utc", T(m)), ("signature_status", "Unsigned"));
        var f = AllB4Facts();
        f.AddRange(AcctChain("svc_backup", 1002, new DateTime(2026, 10, 2, 20, 0, 0, DateTimeKind.Utc)));
        f.AddRange(Fails(6, "svc_backup", "10.0.0.9", 1190).Select(x => x));
        f.AddRange(new[] { Dl(orig, 1300), Bam(Sid, T(1305), orig), Amc(orig, 1306), Amc(copy, 1307), RunKey(copy) });   // dropper
        f.AddRange(new[] { Bam(Sid, T(1400), rat), Evt("Service Installs", "7045", T(1403), ("data_ImagePath", rat), ("data_ServiceName", "AnyDesk")) });   // remote tool
        f.AddRange(new[] { Evt("Service Installs", "7045", T(1430), ("data_ImagePath", svc), ("data_ServiceName", "Helper")), Bam(Sid, T(1432), svc) });   // service from a user folder
        f.AddRange(new[] { Art("Scheduled Tasks", ("task_name", "Upd"), ("executable", task), ("exec_command", task), ("signature_status", "Unsigned"), ("registration_date", T(1440))), Bam(Sid, T(1444), task) });
        return f;
    }
}
