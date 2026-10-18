using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Windows;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P2 B2/B2c gap-fillers: the gateway #23 boundary, canonical accounts, multi-serial joins, determinism, family tie-break, Prefetch locations.</summary>
public sealed class CorrelationP2B2ExtraTests
{
    private const string Sid = Dom + "-1001";
    private const string Exe = "updater_x.exe";

    private static Playbook Pb(params Step[] steps) => new("TEST-01", "Test", Triage.Hiding, steps, new[] { "x" });

    private static List<Fact> RunPb(Playbook pb, IEnumerable<Fact> facts, IEnumerable<string>? extra = null)
    {
        var list = facts.ToList();
        var e = new CorrelationEngine(extra, new[] { pb });
        for (var i = 0; i < list.Count; i++) e.Observe(list[i], i);
        return e.Finish(list).Findings.Where(f => f.Fields.GetValueOrDefault("rule_id") == "TEST-01").ToList();
    }

    private static string Drop(string file = Exe) => $@"C:\Users\raj\Downloads\{file}";
    private static Fact Session(string user, string start, string end) =>
        Mod("windows.eventlogs.lab", "RDP Sessions", ("user_account", user), ("first_event_utc", start), ("last_event_utc", end));
    private static Fact Tamper(string t, params (string K, string V)[] who) => Evt("Log Tampering", "1102", t, who.Append(("data_Channel", "Security")).ToArray());
    private static Fact Usb(string serials) => Mod("crossplatform.osmetrics", "USB Device History", ("volume_serial", serials), ("connect_times", "2026-10-02T09:00:00Z"), ("physical_device", "Disk"));
    private static Fact LnkVol(string serial) => Art("LNK Files", ("target_path", Drop()), ("accessed_utc", "2026-10-02T09:10:00Z"), ("volume_serial_number", serial));
    private static Fact MftDel(string file) => Mod("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", ("file_name", file), ("path", $@"Users\raj\Downloads\{file}"), ("record_number", "5"), ("user_account", "raj"));

    private const string S0 = "2026-10-02T10:00:00Z", S1 = "2026-10-02T11:00:00Z", Mid = "2026-10-02T10:30:00Z";

    // ---- gateway #23 boundary ----
    [Fact]
    public void Containment_without_an_account_on_the_act_never_links()
    {
        var pb = Pb(new Step("Session", new[] { ActKind.Session }), new Step("Cleared", new[] { ActKind.LogCleared }, Within: true));
        var s = Session("raj", S0, S1);
        Assert.Empty(RunPb(pb, new[] { s, Tamper(Mid) }));                                      // no account at all
        Assert.Empty(RunPb(pb, new[] { s, Tamper(Mid, ("data_SubjectUserName", "mira")) }));   // a different account
        Assert.Single(RunPb(pb, new[] { s, Tamper(Mid, ("data_SubjectUserName", "raj")) }));   // control: same account, inside
    }

    [Fact]
    public void A_window_on_a_path_step_is_ignored_even_when_the_times_are_far_apart()
    {
        var pb = Pb(new Step("Arrived", new[] { ActKind.Downloaded }), new Step("Ran", new[] { ActKind.Executed }, null, JoinKind.Path, WindowMinutes: 1));
        var dl = Mod("crossplatform.browser", "Downloads", ("target_path", Drop()), ("start_utc", "2026-10-02T09:00:00Z"), ("source_url", "https://example.test/f"));
        var lnk = Bam(Sid, "2026-10-02T14:00:00Z", Drop());
        var f = Assert.Single(RunPb(pb, new[] { dl, lnk }));
        Assert.NotEqual("sidebyside", Steps(f)[1].GetProperty("link_type").GetString());
    }

    // ---- canonical account ----
    private static readonly Playbook Inside = Pb(new Step("Session", new[] { ActKind.Session }), new Step("Ran inside", new[] { ActKind.Executed }, Within: true));

    [Fact]
    public void A_sid_and_a_session_name_for_the_same_person_join_regardless_of_input_order_or_case()
    {
        var facts = new[] { UserAccount(Sid, "raj"), Session("RAJ", S0, S1), Bam(Sid, Mid, Drop()) };
        Assert.Single(RunPb(Inside, facts));
        Assert.Single(RunPb(Inside, facts.Reverse()));
    }

    [Fact]
    public void An_unknown_sid_never_folds_onto_a_name_even_when_another_sid_is_known()
        => Assert.Empty(RunPb(Inside, new[] { UserAccount(Sid, "raj"), Session("raj", S0, S1), Bam(Dom + "-1999", Mid, Drop()) }));

    // ---- multi-serial ----
    [Fact]
    public void An_lnk_on_the_second_serial_joins_in_the_lnk_first_playbook_and_a_malformed_entry_joins_nothing()
    {
        var fromLnk = Pb(new Step("Opened", new[] { ActKind.Opened }), new Step("Device", new[] { ActKind.DeviceConnected }, null, JoinKind.Vol));
        Assert.Single(RunPb(fromLnk, new[] { LnkVol("BBBB0002"), Usb("AAAA-0001; BBBB-0002") }));
        Assert.Empty(RunPb(fromLnk, new[] { LnkVol("12G4"), Usb("AAAA-0001; 12G4") }));        // the bad entry is dropped, not matched literally
        Assert.Empty(RunPb(fromLnk, new[] { LnkVol("12G4"), Usb("12G4") }));
        var fromUsb = Pb(new Step("Device", new[] { ActKind.DeviceConnected }), new Step("Opened", new[] { ActKind.Opened }, null, JoinKind.Vol, AllowUndated: true));
        Assert.Empty(RunPb(fromUsb, new[] { Usb("AAAA-0001; zz"), LnkVol("00000000") }));
    }

    [Fact]
    public void The_generic_chain_reaches_a_device_through_the_second_listed_serial_only()
    {
        List<Fact> Facts(string lnkSerial) => new(DropChain(Exe)) { Usb("AAAA-0001; BBBB-0002"), LnkVol(lnkSerial) };
        var hit = string.Join("\n", Findings(Run(Facts("BBBB0002"))).Select(f => string.Join("|", f.Fields.Values)));
        var miss = string.Join("\n", Findings(Run(Facts("CCCC0003"))).Select(f => string.Join("|", f.Fields.Values)));
        Assert.Contains("USB Device History", hit);
        Assert.DoesNotContain("USB Device History", miss);
    }

    // ---- determinism ----
    private static List<Fact> B2Shapes()
    {
        var f = new List<Fact> { UserAccount(Sid, "raj"), Session("raj", S0, S1), Bam(Sid, Mid, Drop()), Usb("AAAA-0001; BBBB-0002"), LnkVol("BBBB0002"),
            Bam(Sid, "2026-10-02T09:00:00Z", Drop("sdelete64.exe")), MftDel("sdelete64.exe"), Tamper("2026-10-02T09:05:00Z", ("data_SubjectUserName", "raj")) };
        f.AddRange(DropChain(Exe));
        return f;
    }

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(11)] [InlineData(4242)]
    public void B2_shapes_keep_shuffled_output_byte_identical(int seed)
    {
        var baseline = Run(Scenario().Concat(B2Shapes()));
        Assert.NotEmpty(Findings(baseline));
        var shuffled = Run(Shuffled(Scenario().Concat(B2Shapes()), seed));
        Assert.Equal(Dump(baseline), Dump(shuffled));
        Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
    }

    // ---- family tie-break ----
    [Fact]
    public void Family_prefix_overlap_is_independent_of_input_and_catalogue_order()
    {
        var pb = Pb(new Step("Ran", new[] { ActKind.Executed }, e => e.Family == Family.Encryption), new Step("Removed", new[] { ActKind.Deleted }, null, JoinKind.Path, AllowUndated: true));
        foreach (var file in new[] { "sdelet_x.exe", "sdelete64_x.exe" })
        {
            var expectEnc = file == "sdelet_x.exe";
            foreach (var extra in new[] { new[] { "sdele", "sdelet" }, new[] { "sdelet", "sdele" } })
            {
                var facts = new[] { Bam(Sid, "2026-10-02T09:00:00Z", Drop(file)), MftDel(file), Bam(Sid, "2026-10-02T09:30:00Z", Drop(Exe)) };
                Assert.Equal(expectEnc, RunPb(pb, facts, extra).Count == 1);
                Assert.Equal(expectEnc, RunPb(pb, facts.Reverse(), extra).Count == 1);
            }
        }
    }

    // ---- B2c: Prefetch volume location ----
    [Fact]
    public void Prefetch_serial_is_the_second_half_of_the_volume_token_and_the_time_half_is_never_used()
    {
        var (_, serial) = PrefetchCollector.ExecutableLocation(new[] { @"\VOLUME{0000000a-0000bbbb}\USERS\RAJ\A.EXE" }, "A.EXE");
        Assert.Equal("0000BBBB", serial);
        Assert.Null(PrefetchCollector.ExecutableLocation(new[] { @"\VOLUME{0000000a}\USERS\RAJ\A.EXE" }, "A.EXE").Serial);   // no serial half, no guess
    }

    [Fact]
    public void Prefetch_exe_match_is_case_insensitive_and_needs_a_whole_file_name()
    {
        var names = new[] { @"\VOLUME{01-00001111}\USERS\RAJ\TOOLEVIL.EXE", @"\VOLUME{01-0000abcd}\USERS\RAJ\Evil.Exe" };
        var (path, serial) = PrefetchCollector.ExecutableLocation(names, "evil.exe");
        Assert.Equal(@"\USERS\RAJ\Evil.Exe", path);
        Assert.Equal("0000ABCD", serial);
    }

    [Fact]
    public void Prefetch_finds_the_exe_when_the_header_name_is_truncated_to_29_characters()
    {
        const string full = "A_VERY_LONG_PROGRAM_NAME_X.EXE_AND_MORE.EXE";
        var header = full[..29];
        var (path, serial) = PrefetchCollector.ExecutableLocation(new[] { @"\VOLUME{01-0000abcd}\USERS\RAJ\" + full }, header);
        Assert.Equal(@"\USERS\RAJ\" + full, path);
        Assert.Equal("0000ABCD", serial);
    }
}
