using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P2 batch 2: interval containment, canonical accounts, burst Also/Required, Traits, multi-serial volumes, event-based account links with a window, Family, re-pick guard.</summary>
public sealed class CorrelationP2B2Tests
{
    private const string Sid = Dom + "-1001";
    private const string Exe = "updater_x.exe";

    private static Playbook Pb(params Step[] steps) => new("TEST-01", "Test", Triage.Hiding, steps, new[] { "x" });

    private static List<Fact> RunPb(Playbook pb, IEnumerable<Fact> facts)
    {
        var list = facts.ToList();
        var e = new CorrelationEngine(null, new[] { pb });
        for (var i = 0; i < list.Count; i++) e.Observe(list[i], i);
        return e.Finish(list).Findings.Where(f => f.Fields.GetValueOrDefault("rule_id") == "TEST-01").ToList();
    }

    private static string Drop(string file = Exe) => $@"C:\Users\raj\Downloads\{file}";
    private static string Vol(string file = Exe) => $@"Users\raj\Downloads\{file}";
    private static Fact Dl(string t, string file = Exe) => Mod("crossplatform.browser", "Downloads", ("target_path", Drop(file)), ("start_utc", t), ("source_url", "https://example.test/f"));
    private static Fact MftDel(string file, string user = "raj") => Mod("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", ("file_name", file), ("path", Vol(file)), ("record_number", "5"), ("user_account", user));
    private static Fact Session(string user, string start, string? end) =>
        Mod("windows.eventlogs.lab", "RDP Sessions", end is null ? new[] { ("user_account", user), ("first_event_utc", start) } : new[] { ("user_account", user), ("first_event_utc", start), ("last_event_utc", end) });

    // ---- 1 + 2: interval containment on the canonical account ----
    private static readonly Playbook Inside = Pb(new Step("Session", new[] { ActKind.Session }), new Step("Ran inside", new[] { ActKind.Executed }, Within: true));

    [Fact]
    public void An_act_inside_a_session_with_a_recorded_end_links_through_the_canonical_account()
    {
        var f = Assert.Single(RunPb(Inside, new[] { UserAccount(Sid, "raj"), Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z"), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) }));
        Assert.Equal("value", Steps(f)[1].GetProperty("link_type").GetString());   // a record-defined range, never proximity
        Assert.Equal("Medium", f.Severity.ToString());
    }

    [Fact]
    public void An_act_outside_the_session_or_a_session_without_an_end_links_nothing()
    {
        var ua = UserAccount(Sid, "raj");
        Assert.Empty(RunPb(Inside, new[] { ua, Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z"), Bam(Sid, "2026-10-02T11:30:00Z", Drop()) }));
        Assert.Empty(RunPb(Inside, new[] { ua, Session("raj", "2026-10-02T10:00:00Z", null), Bam(Sid, "2026-10-02T10:00:00Z", Drop()) }));
        Assert.Empty(RunPb(Inside, new[] { ua, Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T10:00:00Z"), Bam(Sid, "2026-10-02T10:00:00Z", Drop()) }));
    }

    [Fact]
    public void Time_inside_the_session_never_links_a_different_or_unknown_account()
    {
        var s = Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z");
        Assert.Empty(RunPb(Inside, new[] { UserAccount(Sid, "raj"), UserAccount(Dom + "-1002", "mira"), s, Bam(Dom + "-1002", "2026-10-02T10:30:00Z", Drop()) }));
        Assert.Empty(RunPb(Inside, new[] { s, Bam(Sid, "2026-10-02T10:30:00Z", Drop()) }));   // the SID is not known, so it cannot be the session's account
    }

    [Fact]
    public void A_session_end_serves_containment_only_and_never_moves_reference_time_or_the_last_act()
    {
        var facts = new[] { UserAccount(Sid, "raj"), Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T13:00:00Z"), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) };
        var noEnd = new[] { UserAccount(Sid, "raj"), Session("raj", "2026-10-02T10:00:00Z", null), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) };
        Assert.Single(RunPb(Inside, facts));
        var withEnd = Run(facts);
        var without = Run(noEnd);
        Assert.Equal(Coverage(without).Fields["reference_time_utc"], Coverage(withEnd).Fields["reference_time_utc"]);
        Assert.Equal("2026-10-02T10:30:00.0000000Z", Coverage(withEnd).Fields["reference_time_utc"]);
        var chain = Run(facts.Append(Dl("2026-10-02T09:00:00Z")).Append(Art("Run Keys", ("name", "U"), ("hive", "HKCU"), ("executable", Drop()), ("command", Drop()))));
        foreach (var f in Findings(chain)) Assert.True(string.CompareOrdinal(f.Fields.GetValueOrDefault("last_act_utc") ?? "", "2026-10-02T11:00") < 0);
    }

    // ---- 3: burst Also and Required ----
    private static Fact Logon(string t, string name, string ip) => Evt("Logon Events", "4624", t, ("data_TargetUserName", name), ("data_IpAddress", ip));
    private static Fact Fail(string t, string name, string ip) => Evt("Logon Events", "4625", t, ("data_TargetUserName", name), ("data_IpAddress", ip));
    private static Step Bst(bool optional, JoinKind? also, int refStep = 0) =>
        new("Failures", new[] { ActKind.LogonFailed }, null, JoinKind.Name, Optional: optional, BurstMin: 3, BurstWindowMinutes: 10, BurstRef: refStep, Also: also);

    [Fact]
    public void A_burst_counts_only_candidates_that_also_share_the_second_slot()
    {
        var pb = Pb(new Step("Signed in", new[] { ActKind.LoggedOn }), Bst(false, JoinKind.Endpoint));
        var login = Logon("2026-10-02T10:10:00Z", "raj", "10.0.0.9");
        var same = Enumerable.Range(0, 3).Select(i => Fail($"2026-10-02T10:0{i}:00Z", "raj", "10.0.0.9"));
        var f = Assert.Single(RunPb(pb, same.Prepend(login)));
        Assert.Equal(3, Steps(f)[1].GetProperty("record_count").GetInt32());
        var split = new[] { Fail("2026-10-02T10:00:00Z", "raj", "10.0.0.9"), Fail("2026-10-02T10:01:00Z", "raj", "10.0.0.9"), Fail("2026-10-02T10:02:00Z", "raj", "10.0.0.8"), Fail("2026-10-02T10:03:00Z", "raj", "10.0.0.8") };
        Assert.Empty(RunPb(pb, split.Prepend(login)));
    }

    [Fact]
    public void A_required_burst_enters_the_severity_link_set_and_an_optional_one_does_not()
    {
        Playbook P(bool optional) => Pb(new Step("Created", new[] { ActKind.AccountCreated }), new Step("Signed in", new[] { ActKind.LoggedOn }, null, JoinKind.Sid), Bst(optional, null, 1));
        var facts = AcctChain("svc_backup", 1002, new DateTime(2026, 10, 2, 10, 0, 0, DateTimeKind.Utc)).Where(x => x.SubArtifact != "Account Changes" || x.Fields["event_id"] == "4720").ToList();
        for (var i = 0; i < 3; i++) facts.Add(Fail($"2026-10-02T10:0{i}:30Z", "svc_backup", "10.0.0.9"));
        Assert.Equal("High", Assert.Single(RunPb(P(true), facts)).Severity.ToString());   // identity links only
        Assert.Equal("Medium", Assert.Single(RunPb(P(false), facts)).Severity.ToString());   // the name-linked burst is now required
    }

    // ---- 4: traits ----
    private static readonly Step Arrive = new("Arrived", new[] { ActKind.Downloaded });
    private static Playbook Seen(Func<ActEvent, bool> where) => Pb(Arrive, new Step("Seen", new[] { ActKind.Opened, ActKind.FileSeen }, where, JoinKind.Path, AllowUndated: true));
    private static Fact Lnk(string driveType) => Art("LNK Files", ("target_path", Drop()), ("accessed_utc", "2026-10-02T09:10:00Z"), ("drive_type", driveType), ("source_file", @"C:\Users\raj\AppData\Roaming\Microsoft\Windows\Recent\x.lnk"));
    private static Fact Amc(string status) => Art("Amcache", ("path", Drop()), ("key_last_write_utc", "2026-10-02T09:10:00Z"), ("signature_status", status));

    [Fact]
    public void The_removable_trait_comes_from_drive_type()
    {
        var pb = Seen(e => (e.Traits & Traits.Removable) != 0);
        Assert.Single(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), Lnk("Removable") }));
        Assert.Empty(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), Lnk("Fixed") }));
    }

    [Fact]
    public void The_not_trusted_trait_is_any_signature_status_but_trusted()
    {
        var pb = Seen(e => (e.Traits & Traits.NotTrusted) != 0);
        Assert.Single(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), Amc("Unsigned") }));
        Assert.Empty(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), Amc("Trusted") }));
        Assert.Empty(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), Art("Amcache", ("path", Drop()), ("key_last_write_utc", "2026-10-02T09:10:00Z")) }));   // no field, no claim
    }

    // ---- 5: multi-serial volumes ----
    [Fact]
    public void A_joined_serial_list_keeps_every_valid_serial_and_a_single_serial_is_unchanged()
    {
        Assert.Equal("00000001;ABCD1234", JoinKeys.VolSerial("ABCD-1234; 0000-0001"));
        Assert.Equal("ABCD1234", JoinKeys.VolSerial("abcd-1234"));
        Assert.Equal("ABCD1234", JoinKeys.VolSerial("not hex; ABCD-1234"));
        Assert.Null(JoinKeys.VolSerial("zz; --"));
    }

    private static Fact Usb(string serials) => Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", serials), ("connect_times", "2026-10-02T09:00:00Z"), ("physical_device", "Disk"));
    private static Fact LnkVol(string serial) => Art("LNK Files", ("target_path", Drop()), ("accessed_utc", "2026-10-02T09:10:00Z"), ("volume_serial_number", serial));

    [Fact]
    public void A_volume_matches_on_any_listed_serial_in_either_direction()
    {
        var fromUsb = Pb(new Step("Device", new[] { ActKind.DeviceConnected }), new Step("Opened", new[] { ActKind.Opened }, null, JoinKind.Vol, AllowUndated: true));
        Assert.Single(RunPb(fromUsb, new[] { Usb("AAAA-0001; BBBB-0002"), LnkVol("BBBB0002") }));
        Assert.Empty(RunPb(fromUsb, new[] { Usb("AAAA-0001; BBBB-0002"), LnkVol("CCCC0003") }));
        var fromLnk = Pb(new Step("Opened", new[] { ActKind.Opened }), new Step("Device", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol));
        Assert.Single(RunPb(fromLnk, new[] { LnkVol("AAAA0001"), Usb("AAAA-0001; BBBB-0002") }));
        Assert.Empty(RunPb(fromLnk, new[] { LnkVol("CCCC0003"), Usb("AAAA-0001; BBBB-0002") }));
    }

    // ---- 6 + 7: event-based rare check, window, family ----
    private static Fact Tamper(string t, string user) => Evt("Log Tampering", "1102", t, ("data_SubjectUserName", user), ("data_Channel", "Security"));
    private static readonly Step Ran = new("Ran", new[] { ActKind.Executed });
    private static readonly Step Gone = new("Removed", new[] { ActKind.Deleted }, null, JoinKind.Path, AllowUndated: true);
    private static Step Cleared(int window) => new("Log cleared", new[] { ActKind.LogCleared }, WindowMinutes: window);

    [Fact]
    public void An_anti_forensic_program_run_is_rare_so_it_reaches_a_log_clear_through_a_file_system_step()
    {
        var pb = Pb(Ran, Gone, Cleared(10));
        var ua = UserAccount(Sid, "raj");
        var f = Assert.Single(RunPb(pb, new[] { ua, Bam(Sid, "2026-10-02T09:00:00Z", Drop("sdelete64.exe")), MftDel("sdelete64.exe"), Tamper("2026-10-02T09:05:00Z", "raj") }));
        Assert.Equal("3 of 3 steps", f.Fields["completeness"]);
        Assert.Equal("sidebyside", Steps(f)[2].GetProperty("link_type").GetString());
        Assert.Equal("Medium", f.Severity.ToString());
        Assert.Empty(RunPb(pb, new[] { ua, Bam(Sid, "2026-10-02T09:00:00Z", Drop("notepad.exe")), MftDel("notepad.exe"), Tamper("2026-10-02T09:05:00Z", "raj") }));
    }

    [Fact]
    public void A_side_by_side_step_is_capped_at_medium_even_when_an_earlier_step_is_high()
    {
        var pb = Pb(Ran, Gone, Cleared(10));
        var bam = Bam(Sid, "2026-10-02T09:00:00Z", Drop("sdelete64.exe")) with { Severity = Severity.High };
        Assert.Equal("Medium", Assert.Single(RunPb(pb, new[] { UserAccount(Sid, "raj"), bam, MftDel("sdelete64.exe"), Tamper("2026-10-02T09:05:00Z", "raj") })).Severity.ToString());
    }

    [Fact]
    public void The_window_bounds_the_gap_both_ways_and_makes_no_order_claim()
    {
        var pb = Pb(Ran, Gone, Cleared(10));
        List<Fact> Facts(string tamper) => new() { UserAccount(Sid, "raj"), Bam(Sid, "2026-10-02T09:00:00Z", Drop("sdelete64.exe")), MftDel("sdelete64.exe"), Tamper(tamper, "raj") };
        Assert.Single(RunPb(pb, Facts("2026-10-02T08:55:00Z")));   // before the run, inside the window
        Assert.Empty(RunPb(pb, Facts("2026-10-02T09:45:00Z")));
        Assert.Empty(RunPb(pb, Facts("2026-10-02T08:15:00Z")));
    }

    [Fact]
    public void A_window_never_links_a_different_account_and_does_nothing_on_an_identifier_step()
    {
        var pb = Pb(Ran, Gone, Cleared(10));
        Assert.Empty(RunPb(pb, new[] { UserAccount(Sid, "raj"), Bam(Sid, "2026-10-02T09:00:00Z", Drop("sdelete64.exe")), MftDel("sdelete64.exe"), Tamper("2026-10-02T09:01:00Z", "mira") }));
        Assert.Empty(RunPb(pb, new[] { Bam(Sid, "2026-10-02T09:00:00Z", Drop("sdelete64.exe")), MftDel("sdelete64.exe"), Tamper("2026-10-02T09:01:00Z", "raj") }));   // SID unresolved: not the same account
        var windowOnPath = Pb(Arrive, new Step("Removed", new[] { ActKind.Deleted }, null, JoinKind.Path, AllowUndated: true, WindowMinutes: 1));
        Assert.Single(RunPb(windowOnPath, new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe) }));   // a window is ignored where an identifier links
    }

    [Theory]
    [InlineData("tor.exe", "Anonymity", true)]
    [InlineData("tor.exe", "AntiForensic", false)]
    [InlineData("sdelete64.exe", "AntiForensic", true)]
    [InlineData("veracrypt.exe", "Encryption", true)]
    [InlineData("veracrypt.exe", "AntiForensic", false)]
    [InlineData("notepad.exe", "Anonymity", false)]
    public void An_executed_program_carries_its_catalogue_family(string file, string family, bool expected)
    {
        var want = Enum.Parse<Family>(family);
        var pb = Pb(new Step("Ran", new[] { ActKind.Executed }, e => e.Family == want), Gone);
        var found = RunPb(pb, new[] { Bam(Sid, "2026-10-02T09:00:00Z", Drop(file)), MftDel(file) });
        Assert.Equal(expected, found.Count == 1);
    }

    [Fact]
    public void The_event_form_of_the_rare_check_follows_kind_and_family()
    {
        ActEvent Ev(ActKind k, Family fam = Family.None) => new() { Proj = new Projection(k), Family = fam };
        Assert.True(CorrelationTable.AccountLinkAllowed(Ev(ActKind.Executed, Family.AntiForensic), Ev(ActKind.LogCleared)));
        Assert.True(CorrelationTable.AccountLinkAllowed(Ev(ActKind.Executed, Family.Anonymity), Ev(ActKind.LogCleared)));   // B5: an anonymity-tool run is rare, so ANON's installer step may pair on account and time
        Assert.False(CorrelationTable.AccountLinkAllowed(Ev(ActKind.Executed), Ev(ActKind.LogCleared)));
        Assert.False(CorrelationTable.AccountLinkAllowed(Ev(ActKind.Opened, Family.AntiForensic), Ev(ActKind.LogCleared)));
    }

    // ---- 8: re-pick guard ----
    [Fact]
    public void A_step_never_picks_a_fact_that_an_earlier_step_already_chose()
    {
        var pb = Pb(new Step("First run", new[] { ActKind.Executed }), new Step("Later run", new[] { ActKind.Executed }, null, JoinKind.Path));
        Assert.Empty(RunPb(pb, new[] { Bam(Sid, "2026-10-02T09:00:00Z", Drop()) }));   // the lone record would otherwise be both steps
        var f = Assert.Single(RunPb(pb, new[] { Bam(Sid, "2026-10-02T09:00:00Z", Drop()), Bam(Sid, "2026-10-02T10:00:00Z", Drop()) }));
        Assert.NotEqual(Steps(f)[0].GetProperty("act_utc").GetString(), Steps(f)[1].GetProperty("act_utc").GetString());
    }

    // ---- operator scope A: one-to-one canonical accounts ----
    private static Fact Logonui(string sid, string name) => Mod("crossplatform.osmetrics", "Recently Logged-On Users", ("sid", sid), ("user", name));
    private const string Sid2 = Dom + "-1105";

    [Fact]
    public void A_local_and_a_domain_account_with_one_name_never_merge()
    {
        var s = Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z");
        var accounts = new[] { UserAccount(Sid, "raj"), UserAccount(Sid2, @"CORP\raj") };
        Assert.Empty(RunPb(Inside, accounts.Concat(new[] { s, Bam(Sid, "2026-10-02T10:30:00Z", Drop()) })));
        Assert.Empty(RunPb(Inside, accounts.Concat(new[] { s, Bam(Sid2, "2026-10-02T10:30:00Z", Drop()) })));
    }

    [Fact]
    public void A_forged_logonui_pair_cannot_rename_a_sid_the_sam_list_names()
    {
        var facts = new[] { UserAccount(Sid, "raj"), Logonui(Sid, "aaa"), Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z"), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) };
        var f = Assert.Single(RunPb(Inside, facts));
        Assert.Equal("raj", Steps(f)[1].GetProperty("account").GetString());
        Assert.Empty(RunPb(Inside, new[] { UserAccount(Sid, "raj"), Logonui(Sid, "aaa"), Session("aaa", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z"), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) }));
    }

    [Fact]
    public void A_logonui_only_sid_with_one_unique_name_still_merges()
    {
        Assert.Single(RunPb(Inside, new[] { Logonui(Sid, "raj"), Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z"), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) }));
    }

    // ---- operator scope B: only Unsigned and Untrusted are not trusted ----
    [Theory]
    [InlineData("Unsigned", true)]
    [InlineData("Untrusted", true)]
    [InlineData("NotApplicable", false)]
    [InlineData("Unreadable", false)]
    [InlineData("Trusted", false)]
    public void Only_a_failed_or_missing_signature_sets_the_not_trusted_trait(string status, bool expected) =>
        Assert.Equal(expected, RunPb(Seen(e => (e.Traits & Traits.NotTrusted) != 0), new[] { Dl("2026-10-02T09:00:00Z"), Amc(status) }).Count == 1);

    // ---- operator scope C: the session end is clamped to the latest dated record ----
    [Fact]
    public void A_far_future_logoff_is_clamped_and_the_evidence_says_so()
    {
        var facts = new[] { UserAccount(Sid, "raj"), Session("raj", "2026-10-02T10:00:00Z", "2099-01-01T00:00:00Z"), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) };
        var f = Assert.Single(RunPb(Inside, facts));
        Assert.Contains("session end set to the latest dated artefact on this machine", f.Fields["evidence"]);
        var plain = Assert.Single(RunPb(Inside, new[] { UserAccount(Sid, "raj"), Session("raj", "2026-10-02T10:00:00Z", "2026-10-02T11:00:00Z"), Bam(Sid, "2026-10-02T12:00:00Z", Drop("b.exe")), Bam(Sid, "2026-10-02T10:30:00Z", Drop()) }));
        Assert.DoesNotContain("clamped", plain.Fields["evidence"]);
    }

    // ---- operator scope E: B.4 needs the MFT sequence ----
    private static Fact Usn(string rec, string? seq) =>
        Mod("windows.artifacts.lab", "NTFS $UsnJrnl", seq is null
            ? new[] { ("file_name", Exe), ("mft_entry_number", rec), ("change_types", "FileDelete,Close"), ("first_change_utc", "2026-10-02T09:30:00Z"), ("record_count", "1") }
            : new[] { ("file_name", Exe), ("mft_entry_number", rec), ("mft_sequence_number", seq), ("change_types", "FileDelete,Close"), ("first_change_utc", "2026-10-02T09:30:00Z"), ("record_count", "1") });
    private static Fact Fat(string rec, string? seq) =>
        Mod("windows.artifacts.lab", "File Activity Timeline", seq is null
            ? new[] { ("file_name", Exe), ("path", Vol()), ("record_number", rec), ("si_created_utc", "2026-10-02T08:00:00Z") }
            : new[] { ("file_name", Exe), ("path", Vol()), ("record_number", rec), ("mft_sequence_number", seq), ("si_created_utc", "2026-10-02T08:00:00Z") });
    private static Fact Del(string rec, string? seq) =>
        Mod("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", seq is null
            ? new[] { ("file_name", Exe), ("path", Vol()), ("record_number", rec), ("user_account", "raj") }
            : new[] { ("file_name", Exe), ("path", Vol()), ("record_number", rec), ("mft_sequence_number", seq), ("user_account", "raj") });

    private static (bool Resolved, FootprintLog Fp) Resolve(params Fact[] fs)
    {
        var fp = new FootprintLog();
        var all = Run(DropChain(Exe).Concat(fs), fp);
        var usn = Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl");
        return (!string.IsNullOrEmpty(usn.Fields.GetValueOrDefault("finding_refs")), fp);
    }

    [Fact]
    public void A_reused_record_slot_never_lends_its_path()
    {
        Assert.True(Resolve(Fat("77", "1"), Usn("77", "1")).Resolved);
        Assert.False(Resolve(Fat("77", "2"), Usn("77", "1")).Resolved);
        Assert.False(Resolve(Fat("77", "1"), Usn("77", "2")).Resolved);
    }

    [Fact]
    public void A_deleted_claimant_one_sequence_ahead_resolves_but_a_timeline_claimant_does_not()
    {
        Assert.True(Resolve(Del("77", "2"), Usn("77", "1")).Resolved);
        Assert.True(Resolve(Del("77", "1"), Usn("77", "1")).Resolved);
        Assert.False(Resolve(Del("77", "3"), Usn("77", "1")).Resolved);
        Assert.False(Resolve(Fat("77", "2"), Usn("77", "1")).Resolved);
    }

    [Fact]
    public void A_missing_sequence_on_either_side_stays_unresolved_and_is_counted()
    {
        var (a, fpA) = Resolve(Fat("77", null), Usn("77", "1"));
        var (b, fpB) = Resolve(Fat("77", "1"), Usn("77", null));
        Assert.False(a); Assert.False(b);
        Assert.Contains(fpA.Snapshot(), e => e.Detail.Contains("1 stayed without a path (1 for a missing sequence number)"));
        Assert.Contains(fpB.Snapshot(), e => e.Detail.Contains("1 stayed without a path (1 for a missing sequence number)"));
    }

    // ---- no-scope F to J ----
    [Fact]
    public void A_windowed_pick_never_moves_the_order_reference()
    {
        Playbook P() => Pb(Ran, Cleared(10), new Step("Cleared again", new[] { ActKind.LogCleared }, null, JoinKind.Actor));
        List<Fact> Facts(string second) => new()
        {
            UserAccount(Sid, "raj"), Bam(Sid, "2026-10-02T10:00:00Z", Drop("sdelete64.exe")),
            Evt("Log Tampering", "1102", "2026-10-02T09:55:00Z", ("data_SubjectUserSid", Sid), ("data_Channel", "Security")),
            Evt("Log Tampering", "1102", second, ("data_SubjectUserSid", Sid), ("data_Channel", "Security")),
        };
        Assert.Empty(RunPb(P(), Facts("2026-10-02T09:57:00Z")));   // earlier than the anchor: the windowed step must not lower the reference
        Assert.Single(RunPb(P(), Facts("2026-10-02T10:05:00Z")));
    }

    private static Fact UsbAt(string serials, string t) => Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", serials), ("connect_times", t), ("physical_device", "Disk"));

    [Fact]
    public void A_burst_and_its_second_slot_compare_serial_lists_by_part()
    {
        var pb = Pb(new Step("Device", new[] { ActKind.DeviceConnected }), new Step("More", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol, BurstMin: 2, BurstWindowMinutes: 120, BurstRef: 0, Also: JoinKind.Vol));
        var anchor = UsbAt("AAAA-0001; BBBB-0002", "2026-10-02T10:00:00Z");
        Assert.Single(RunPb(pb, new[] { anchor, UsbAt("BBBB-0002", "2026-10-02T09:30:00Z"), UsbAt("BBBB-0002", "2026-10-02T09:40:00Z") }));
        Assert.Empty(RunPb(pb, new[] { anchor, UsbAt("CCCC-0003", "2026-10-02T09:30:00Z"), UsbAt("CCCC-0003", "2026-10-02T09:40:00Z") }));
    }

    [Fact]
    public void A_shared_volume_key_matches_on_any_listed_serial()
    {
        var pb = new Playbook("TEST-01", "Test", Triage.Hiding, new[] { new Step("Device", new[] { ActKind.DeviceConnected }), new Step("Opened", new[] { ActKind.Opened }, null, JoinKind.Vol, AllowUndated: true) }, new[] { "x" }, SharedKey: JoinKind.Vol);
        Assert.Single(RunPb(pb, new[] { UsbAt("AAAA-0001; BBBB-0002", "2026-10-02T09:00:00Z"), LnkVol("BBBB0002") }));
        Assert.Empty(RunPb(pb, new[] { UsbAt("AAAA-0001; BBBB-0002", "2026-10-02T09:00:00Z"), LnkVol("CCCC0003") }));
    }

    [Fact]
    public void Only_the_first_sixteen_serials_of_a_list_join_and_the_rest_are_counted()
    {
        var list = string.Join("; ", Enumerable.Range(1, 20).Select(n => n.ToString("D8")));
        var pb = Pb(new Step("Device", new[] { ActKind.DeviceConnected }), new Step("Opened", new[] { ActKind.Opened }, null, JoinKind.Vol, AllowUndated: true));
        Assert.Single(RunPb(pb, new[] { UsbAt(list, "2026-10-02T09:00:00Z"), LnkVol("00000016") }));
        Assert.Empty(RunPb(pb, new[] { UsbAt(list, "2026-10-02T09:00:00Z"), LnkVol("00000017") }));
        var fp = new FootprintLog();
        Run(new[] { UsbAt(list, "2026-10-02T09:00:00Z") }, fp);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("4 serials beyond the first 16"));
    }

    [Fact]
    public void No_shipped_step_mixes_a_window_or_containment_with_an_identifier_slot()
    {
        foreach (var st in CorrelationTable.Playbooks.SelectMany(p => p.Steps))
        {
            Assert.False(st.Within && st.On is not null, st.Name);
            Assert.False(st.WindowMinutes > 0 && st.On is not null, st.Name);
            Assert.False(st.Within && st.WindowMinutes > 0, st.Name);
        }
    }
}
