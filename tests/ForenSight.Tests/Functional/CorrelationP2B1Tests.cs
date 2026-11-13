using System.Globalization;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P2 batch 1: file-system sources are corroborating-only (gateway §3.1a), read lazily, plus Bound/Undated step admission.</summary>
public sealed class CorrelationP2B1Tests
{
    private const string Exe = "updater_x.exe";
    private const string FsDel = "File removed (file-system record)";
    private static readonly string[] FsSubs = { "File Activity Timeline", "NTFS $MFT (Deleted)", "NTFS $UsnJrnl", "macOS FSEvents" };

    private static Fact Usn(string file, string? path, string rec, string types = "FileDelete,Close", string t = "2026-10-02T09:30:00Z")
    {
        var f = new List<(string, string)> { ("file_name", file), ("mft_entry_number", rec), ("mft_sequence_number", "1"), ("change_types", types), ("first_change_utc", t), ("last_change_utc", t), ("record_count", "1") };
        if (path is not null) f.Add(("path", path));
        return Mod("windows.artifacts.lab", "NTFS $UsnJrnl", f.ToArray());
    }

    private static Fact Fat(string file, string path, string rec) =>
        Mod("windows.artifacts.lab", "File Activity Timeline", ("file_name", file), ("path", path), ("record_number", rec), ("mft_sequence_number", "1"), ("si_created_utc", "2026-10-02T08:00:00Z"), ("file_size_bytes", "10"));

    private static Fact MftDel(string file, string path, string rec) =>
        Mod("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", ("file_name", file), ("path", path), ("record_number", rec), ("mft_sequence_number", "1"), ("user_account", "raj"), ("si_mft_changed_utc", "2026-10-02T09:31:00Z"));

    private static Fact Shim(string path) => Art("Shimcache", ("path", path), ("last_modified_utc", "2026-10-02T07:00:00Z"));

    private static string Drop(string file = Exe) => $@"C:\Users\raj\Downloads\{file}";
    private static string Vol(string file = Exe) => $@"Users\raj\Downloads\{file}";

    private static bool IsFs(Fact f) => Array.IndexOf(FsSubs, f.SubArtifact) >= 0;

    private static IEnumerable<string?> StepSubs(Fact f) => Steps(f).Select(s => s.GetProperty("sub_artifact").GetString());

    // ---- B.2 ----
    [Fact]
    public void VolPath_of_a_volume_relative_path_equals_the_path_key_of_its_drive_form()
    {
        Assert.Equal(JoinKeys.PathKey(@"C:\Users\raj\a.txt"), JoinKeys.VolPath(@"Users\raj\a.txt"));
        Assert.Equal(JoinKeys.PathKey(@"C:\Users\raj\a.txt"), JoinKeys.VolPath(@"C:\Users\raj\a.txt"));
        Assert.Equal(JoinKeys.PathKey("/Users/raj/a.txt"), JoinKeys.VolPath("Users/raj/a.txt"));
        Assert.Equal("/users/raj/a.txt", JoinKeys.VolPath("/Users/raj/a.txt"));
        Assert.Null(JoinKeys.VolPath(" "));
    }

    // ---- tripwire ----
    [Fact]
    public void The_four_file_system_sources_are_projected_corroborating_and_no_longer_not_an_act()
    {
        foreach (var s in FsSubs)
        {
            Assert.Equal(CorrelationTable.Coverage.Projected, CorrelationTable.StatusOf(s));
            Assert.False(CorrelationTable.NotAnAct.ContainsKey(s));
        }
        var corr = CorrelationTable.Projections.Where(kv => kv.Value.Any(p => p.Corroborating)).Select(kv => kv.Key.Sub).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
        Assert.Equal(FsSubs.OrderBy(x => x, StringComparer.Ordinal), corr);
        foreach (var kv in CorrelationTable.Projections.Where(kv => Array.IndexOf(FsSubs, kv.Key.Sub) >= 0))
            Assert.All(kv.Value, p => { Assert.True(p.Corroborating); Assert.Equal(Sig.None, p.Sig); });
        Assert.Empty(CorrelationTable.Deferred);
        Assert.Equal(CorrelationTable.Coverage.NotAnAct, CorrelationTable.StatusOf("Spotlight Store"));
        Assert.Equal(CorrelationTable.Coverage.Projected, CorrelationTable.StatusOf("Document Content"));   // content identity: a path + SHA-256 join, not an act
    }

    // ---- positive ----
    [Fact]
    public void A_file_system_row_naming_a_chain_item_is_listed_as_a_step_and_cited_without_changing_the_chain()
    {
        var baseFacts = DropChain(Exe);
        var without = Run(baseFacts);
        var chain0 = Assert.Single(Findings(without, "COR-CHAIN-01"));
        var fs = new[] { Usn(Exe, Vol(), "5"), Usn(Exe, Vol(), "6", "FileCreate,Close"), MftDel(Exe, Vol(), "7") };
        var with = Run(baseFacts.Concat(fs));
        var chain = Assert.Single(Findings(with, "COR-CHAIN-01"));
        Assert.Equal(chain0.Fields["finding_id"], chain.Fields["finding_id"]);
        foreach (var k in new[] { "title", "completeness", "first_act_utc", "last_act_utc", "accounts", "triage_group" }) Assert.Equal(chain0.Fields.GetValueOrDefault(k), chain.Fields.GetValueOrDefault(k));
        Assert.Equal(chain0.Severity, chain.Severity);
        Assert.Equal(StepSubs(chain0).Count() + 3, StepSubs(chain).Count());
        Assert.Equal(3, Steps(chain).Count(s => s.GetProperty("link_type").GetString() == "record" && s.GetProperty("join_key").GetString() == "Path" && IsFsName(s.GetProperty("sub_artifact").GetString())));
        Assert.Contains(Steps(chain), s => s.GetProperty("step").GetString() == FsDel);
        var cited = with.Where(f => IsFs(f) && f.Fields.GetValueOrDefault("finding_refs") == chain.Fields["finding_id"]).ToList();
        Assert.Equal(3, cited.Count);
        Assert.All(Steps(chain).Where(s => IsFsName(s.GetProperty("sub_artifact").GetString())), s => Assert.Null(s.GetProperty("signal").GetString()));
    }

    private static bool IsFsName(string? s) => s is not null && Array.IndexOf(FsSubs, s) >= 0;

    [Fact]
    public void A_noise_stamped_file_system_row_that_names_a_chain_item_is_cited_and_so_survives_noise_removal()
    {
        var all = Run(DropChain(Exe).Append(Stamp(Usn(Exe, Vol(), "5"))));
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        var usn = Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl");
        Assert.Equal(chain.Fields["finding_id"], usn.Fields.GetValueOrDefault("finding_refs"));
    }

    [Fact]
    public void The_footprint_says_how_many_rows_were_held_and_how_many_named_a_correlated_item()
    {
        var fp = new FootprintLog();
        Run(DropChain(Exe).Concat(new[] { Usn(Exe, Vol(), "5"), Usn("other.bin", Vol("other.bin"), "9") }), fp);
        Assert.Contains(fp.Snapshot(), e => e.Detail.StartsWith("Correlation: 2 file-system record(s) held as corroboration only; 1 named a correlated item; never an anchor, a signal or an activity count.", StringComparison.Ordinal));
    }

    // ---- negatives ----
    [Fact]
    public void File_system_rows_alone_never_form_a_finding_at_any_layer()
    {
        var facts = Enumerable.Range(0, 400).SelectMany(i => new[] { Usn($"f{i}.exe", Vol($"f{i}.exe"), $"{i}"), Fat($"f{i}.exe", Vol($"f{i}.exe"), $"{i}"), MftDel($"f{i}.exe", Vol($"f{i}.exe"), $"{i}") }).ToList();
        facts.Add(Mod("macos.artifacts.lab", "macOS FSEvents", ("path", "Users/raj/Downloads/f1.exe"), ("event_flags_decoded", "Removed"), ("record_count", "1")));
        var all = Run(facts);
        Assert.Empty(Findings(all));
        Assert.Empty(Activity(all));
    }

    [Fact]
    public void Three_hundred_file_system_deletes_in_one_hour_make_no_deleted_burst_and_stay_out_of_the_counts()
    {
        var names = Enumerable.Range(0, 300).Select(i => $"doc{i}.bin").ToList();
        var shim = names.Select(n => Shim(Drop(n))).ToList();
        var del = names.Select((n, i) => Usn(n, Vol(n), $"{i}", t: $"2026-10-02T09:{i % 60:00}:{i % 60:00}Z")).ToList();
        var fp = new FootprintLog();
        var with = Run(shim.Concat(del), fp);
        var without = Run(shim);
        Assert.Equal("0", Coverage(with).Fields["bursts"]);
        Assert.Empty(Findings(with));
        Assert.Equal(Coverage(without).Fields["dated_acts_counted"], Coverage(with).Fields["dated_acts_counted"]);
        Assert.Equal(Coverage(without).Fields["reference_time_utc"], Coverage(with).Fields["reference_time_utc"]);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("300 shared a file or parent-image name with another record;"));
    }

    [Fact]
    public void Ten_thousand_file_system_rows_leave_activity_days_and_the_quiet_hour_note_unchanged()
    {
        var baseline = Scenario();
        var fs = new List<Fact>();
        for (var i = 0; i < 10000; i++)
            fs.Add(i % 3 == 0 ? Usn($"tool_{i % 7}.exe", Vol($"tool_{i % 7}.exe"), $"{i}", t: $"2026-10-05T{3 + i % 4:00}:{i % 60:00}:00Z") : Fat($"n{i}.dat", Vol($"n{i}.dat"), $"{i}"));
        var a = Run(baseline);
        var b = Run(baseline.Concat(fs));
        Assert.Equal(Dump(Activity(a)), Dump(Activity(b)));
        Assert.Equal(Coverage(a).Fields["quiet_hours_note"], Coverage(b).Fields["quiet_hours_note"]);
        Assert.Equal(Coverage(a).Fields["dated_acts_counted"], Coverage(b).Fields["dated_acts_counted"]);
        Assert.Equal(Coverage(a).Fields["reference_time_utc"], Coverage(b).Fields["reference_time_utc"]);
        Assert.Equal(Coverage(a).Fields["bursts"], Coverage(b).Fields["bursts"]);
    }

    [Fact]
    public void No_file_system_row_appears_in_the_unlinked_finding()
    {
        var facts = Scenario().Concat(new[] { Usn("helper_y.exe", Vol("helper_y.exe"), "5"), Usn("alpha_notes.txt", @"Users\raj\Documents\alpha_notes.txt", "6"), MftDel("tool_1.exe", Vol("tool_1.exe"), "7") });
        var unlinked = Findings(Run(facts), "COR-UNLINKED-01");
        Assert.NotEmpty(unlinked);
        Assert.All(unlinked, f => Assert.DoesNotContain(StepSubs(f), s => IsFsName(s)));
    }

    [Fact]
    public void A_file_system_row_never_bridges_two_chains_and_is_cited_only_by_its_own()
    {
        var facts = DropChain("aaa_one.exe").Concat(DropChain("bbb_two.exe", "2026-10-02T10:00:00Z", "mia")).ToList();
        facts.Add(Usn("aaa_one.exe", Vol("aaa_one.exe"), "5"));
        facts.Add(MftDel("bbb_two.exe", @"Users\mia\Downloads\bbb_two.exe", "6"));
        facts.Add(Usn("aaa_one.exe", Vol("bbb_two.exe"), "7"));   // a record whose name and path disagree still names exactly one item
        var all = Run(facts);
        var chains = Findings(all, "COR-CHAIN-01");
        Assert.Equal(2, chains.Count);
        foreach (var c in chains)
        {
            var title = c.Fields["title"];
            var own = title.Contains("aaa_one") ? "aaa_one" : "bbb_two";
            Assert.All(Steps(c).Where(s => IsFsName(s.GetProperty("sub_artifact").GetString())), s => Assert.Contains(own, s.GetProperty("item").GetString()!.Replace('\\', '/')));
        }
    }

    [Fact]
    public void A_journal_row_whose_name_differs_from_the_mft_referenced_row_stays_unresolved()
    {
        var fp = new FootprintLog();
        var facts = DropChain(Exe).Concat(new[] { Shim(Drop("other.exe")), Fat(Exe, Vol(), "77"), Usn("other.exe", null, "77") }).ToList();
        var all = Run(facts, fp);
        var usn = Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl");
        Assert.Null(usn.Fields.GetValueOrDefault("finding_refs"));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("1 stayed without a path") && e.Detail.Contains("0 journal row(s) took their current path"));
    }

    [Fact]
    public void A_null_path_journal_row_takes_its_path_from_the_matching_mft_record_and_says_so()
    {
        var fp = new FootprintLog();
        var all = Run(DropChain(Exe).Concat(new[] { Fat(Exe, Vol(), "77"), Usn(Exe, null, "77") }), fp);
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        var usn = Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl");
        Assert.Equal(chain.Fields["finding_id"], usn.Fields.GetValueOrDefault("finding_refs"));
        Assert.Contains("current path of MFT record 77, matched by MFT record, sequence and file name; location at the time of the act not proven", chain.Fields["evidence"]);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("1 journal row(s) took their current path from an MFT record matched by record, sequence and file name (location at the time of the act not proven), 0 stayed without a path"));
    }

    [Fact]
    public void Two_timeline_rows_claiming_one_record_number_with_different_names_resolve_nothing()
    {
        var fp = new FootprintLog();
        var facts = DropChain(Exe).Concat(new[] { Fat(Exe, Vol(), "77"), Fat("other.exe", Vol("other.exe"), "77"), Shim(Drop("other.exe")), Usn(Exe, null, "77") }).ToList();
        var all = Run(facts, fp);
        Assert.Null(Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl").Fields.GetValueOrDefault("finding_refs"));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("1 MFT record number(s) named two different files"));
    }

    [Fact]
    public void A_hostile_value_in_a_file_system_row_cannot_forge_an_evidence_line()
    {
        var all = Run(DropChain(Exe).Append(Usn(Exe, Vol(), "5", "FileDelete\r\nFORGED: High")));
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        Assert.Equal(StepSubs(chain).Count(), chain.Fields["evidence"].Split('\n').Length);
    }

    [Fact]
    public void An_extended_attribute_removal_is_not_a_removal_and_a_removed_event_is()
    {
        var removed = Mod("macos.artifacts.lab", "macOS FSEvents", ("path", "Users/raj/Downloads/" + Exe), ("event_flags_decoded", "Removed,IsDirectory"), ("record_count", "1"));
        var xattr = Mod("macos.artifacts.lab", "macOS FSEvents", ("path", "Users/raj/Downloads/" + Exe), ("event_flags_decoded", "ExtendedAttrRemoved"), ("record_count", "1"));
        var all = Run(DropChain(Exe).Concat(new[] { removed, xattr }));
        var steps = Steps(Assert.Single(Findings(all, "COR-CHAIN-01"))).Where(s => s.GetProperty("sub_artifact").GetString() == "macOS FSEvents").ToList();
        Assert.Equal(new[] { "File removed (file-system record)", "File seen (file-system record)" }, steps.Select(s => s.GetProperty("step").GetString()!).OrderBy(x => x, StringComparer.Ordinal));
    }

    // ---- determinism ----
    [Theory]
    [InlineData(1)] [InlineData(7)] [InlineData(42)] [InlineData(2026)] [InlineData(98765)]
    public void Shuffled_input_with_file_system_rows_gives_byte_identical_output(int seed)
    {
        List<Fact> Build()
        {
            var l = Scenario();
            l.AddRange(new[]
            {
                Fat("updater_x.exe", Vol("updater_x.exe"), "300"), Usn("updater_x.exe", null, "300"),   // resolved through the MFT reference
                Stamp(Usn("updater_x.exe", Vol("updater_x.exe"), "301", "FileCreate")),                  // noise-stamped
                Fat("runner.exe", @"Users\raj\AppData\Roaming\upd\runner.exe", "400"), Fat("runner.exe", @"Users\raj\AppData\Roaming\upd\runner2.exe", "400"),
                Usn("runner.exe", null, "400"), MftDel("helper_y.exe", @"Users\raj\Desktop\helper_y.exe", "500"),
            });
            return l;
        }
        var baseline = Run(Build());
        Assert.Contains(baseline, f => IsFs(f) && f.Fields.ContainsKey("finding_refs"));
        var shuffled = Run(Shuffled(Build(), seed));
        Assert.Equal(Dump(baseline), Dump(shuffled));
        Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
    }

    // ---- D.2 allocation guard ----
    [Fact]
    public void Observing_a_hundred_thousand_unnamed_file_system_rows_adds_no_events_and_stays_under_a_byte_bound()
    {
        var facts = new List<Fact>(100_000);
        for (var i = 0; i < 100_000; i++) facts.Add(Usn($"n{i}.bin", Vol($"n{i}.bin"), $"{i}"));
        var engine = new CorrelationEngine();
        engine.Observe(facts[0], 0);   // warm the dispatch cache
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 1; i < facts.Count; i++) engine.Observe(facts[i], i);
        var perRow = (GC.GetAllocatedBytesForCurrentThread() - before) / (double)facts.Count;
        Assert.Equal(0, engine.EventCount);
        Assert.True(perRow < 32, $"{perRow:F1} bytes per row");
        var r = engine.Finish(facts);
        Assert.Equal(0, engine.EventCount);
        Assert.Empty(r.Findings);
    }

    // ---- Bound / Undated admission (plan C) ----
    private static Playbook Pb(params Step[] steps) => new("TEST-01", "Test", Triage.Hiding, steps, new[] { "x" });
    private static readonly Step Arrive = new("Arrived", new[] { ActKind.Downloaded });
    private static readonly Step Gone = new("Removed", new[] { ActKind.Deleted }, null, JoinKind.Path, AllowUndated: true);

    private static List<Fact> RunPb(Playbook pb, IEnumerable<Fact> facts)
    {
        var list = facts.ToList();
        var e = new CorrelationEngine(null, new[] { pb });
        for (var i = 0; i < list.Count; i++) e.Observe(list[i], i);
        return e.Finish(list).Findings.Where(f => f.Fields.GetValueOrDefault("rule_id") == "TEST-01").ToList();
    }

    private static Fact Dl(string t) => Mod("crossplatform.browser", "Downloads", ("target_path", Drop()), ("start_utc", t), ("source_url", "https://example.test/f"));

    [Fact]
    public void An_undated_record_fills_a_non_anchor_step_through_a_record_link()
    {
        var f = Assert.Single(RunPb(Pb(Arrive, Gone), new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe, Vol(), "5") }));
        Assert.Equal("2 of 2 steps", f.Fields["completeness"]);
        Assert.Equal("record", Steps(f)[1].GetProperty("link_type").GetString());
    }

    [Fact]
    public void A_file_system_row_never_anchors_a_playbook()
    {
        Assert.Empty(RunPb(Pb(new Step("Gone", new[] { ActKind.Deleted }, AllowUndated: true), Gone), new[] { MftDel(Exe, Vol(), "5"), MftDel(Exe, Vol(), "6"), Shim(Drop()) }));
    }

    [Fact]
    public void An_exact_dated_record_before_the_anchor_is_still_rejected()
    {
        Assert.Empty(RunPb(Pb(Arrive, Gone), new[] { Dl("2026-10-02T09:00:00Z"), Usn(Exe, Vol(), "5", t: "2026-10-02T08:00:00Z") }));
        Assert.Single(RunPb(Pb(Arrive, Gone), new[] { Dl("2026-10-02T09:00:00Z"), Usn(Exe, Vol(), "5", t: "2026-10-02T09:05:00Z") }));
    }

    [Fact]
    public void A_name_or_side_by_side_link_never_admits_an_undated_record()
    {
        var byName = new Step("Removed", new[] { ActKind.Deleted }, null, JoinKind.Name, AllowUndated: true);
        Assert.Empty(RunPb(Pb(Arrive, byName), new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe, Vol(), "5") }));
        Assert.Empty(RunPb(Pb(Arrive, new Step("Removed", new[] { ActKind.Deleted }, AllowUndated: true)), new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe, Vol(), "5") }));
    }

    [Fact]
    public void The_order_reference_stays_at_the_last_orderable_step_after_an_undated_one()
    {
        var ran = new Step("Ran", new[] { ActKind.Executed }, null, JoinKind.Path);
        var pb = Pb(Arrive, Gone, ran);
        Fact Bam(string t) => Art("BAM/DAM", ("user_sid", "S-1-5-21-1-2-3-1001"), ("last_execution_utc", t), ("image_path", Drop()));
        Assert.Empty(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe, Vol(), "5"), Bam("2026-10-02T08:00:00Z") }));
        Assert.Single(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe, Vol(), "5"), Bam("2026-10-02T11:00:00Z") }));
    }

    [Fact]
    public void A_step_that_does_not_opt_in_rejects_an_undated_record()
    {
        var plain = new Step("Removed", new[] { ActKind.Deleted }, null, JoinKind.Path);
        Assert.Empty(RunPb(Pb(Arrive, plain), new[] { Dl("2026-10-02T09:00:00Z"), MftDel(Exe, Vol(), "5") }));
    }

    [Fact]
    public void A_sign_in_row_dated_before_the_account_existed_does_not_complete_account_abuse()
    {
        var sid = Dom + "-1002"; var by = Dom + "-1001";
        var f = new List<Fact>
        {
            Evt("Account Changes", "4720", "2026-10-01T10:00:00Z", ("data_TargetSid", sid), ("data_TargetUserName", "x"), ("data_SubjectUserSid", by)),
            Evt("Account Changes", "4732", "2026-10-01T10:01:00Z", ("data_MemberSid", sid), ("data_TargetSid", "S-1-5-32-544"), ("data_SubjectUserSid", by)),
            Mod("crossplatform.osmetrics", "Recently Logged-On Users", ("sid", sid), ("user", "x"), ("key_last_write_utc", "2026-09-01T10:00:00Z")),
        };
        Assert.Empty(Findings(Run(f), "COR-ACCTABUSE-01"));
        Assert.DoesNotContain(CorrelationTable.Playbooks.Where(p => p.Id == "COR-ACCTABUSE-01").SelectMany(p => p.Steps), st => st.AllowUndated);
    }

    [Fact]
    public void Every_matching_file_system_row_is_cited_past_the_listing_cap_and_survives_noise_removal()
    {
        var rows = Enumerable.Range(0, 8).Select(i => Stamp(Usn(Exe, Vol(), $"{i}", "FileCreate", $"2026-10-02T09:{i:00}:00Z"))).ToList();
        var fp = new FootprintLog();
        var all = Run(DropChain(Exe).Concat(rows), fp);
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        Assert.Equal(6, Steps(chain).Count(s => s.GetProperty("sub_artifact").GetString() == "NTFS $UsnJrnl"));
        var id = chain.Fields["finding_id"];
        Assert.Equal(8, all.Count(f => f.SubArtifact == "NTFS $UsnJrnl" && f.Fields.GetValueOrDefault("finding_refs") == id));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("2 attached row(s) not listed"));
        var kept = ScanRunner.DropSystemNoise(all.ToList(), new FootprintLog());
        Assert.Equal(8, kept.Count(f => f.SubArtifact == "NTFS $UsnJrnl"));
    }

    // ================= audit additions =================

    [Fact]
    public void A_scored_high_file_system_row_alone_or_on_a_chain_changes_no_finding()
    {
        Fact Hi(Fact f) => f with { Severity = Severity.High };
        Assert.Empty(Findings(Run(new[] { Hi(Usn(Exe, Vol(), "5")), Hi(Fat(Exe, Vol(), "6")), Hi(MftDel(Exe, Vol(), "7")) })));
        var baseChain = Assert.Single(Findings(Run(DropChain(Exe)), "COR-CHAIN-01"));
        var chain = Assert.Single(Findings(Run(DropChain(Exe).Append(Hi(Usn(Exe, Vol(), "5")))), "COR-CHAIN-01"));
        Assert.Equal(baseChain.Severity, chain.Severity);
        Assert.Equal(baseChain.Fields["completeness"], chain.Fields["completeness"]);
    }

    [Fact]
    public void An_exact_dated_unstamped_journal_row_or_a_bound_timeline_row_never_anchors_step_zero()
    {
        var later = Dl("2026-10-02T10:00:00Z");
        var delFirst = new Step("Gone", new[] { ActKind.Deleted });
        Assert.Empty(RunPb(Pb(delFirst, new Step("Arrived", new[] { ActKind.Downloaded }, null, JoinKind.Path)), new[] { Usn(Exe, Vol(), "5", t: "2026-10-02T09:00:00Z"), later }));
        var seenFirst = new Step("Seen", new[] { ActKind.FileSeen });
        Assert.Empty(RunPb(Pb(seenFirst, new Step("Arrived", new[] { ActKind.Downloaded }, null, JoinKind.Path)), new[] { Fat(Exe, Vol(), "5"), later }));
    }

    [Fact]
    public void An_exact_dated_unstamped_journal_row_never_adds_an_activity_day_or_a_signal_or_a_reference_time()
    {
        var a = Run(DropChain(Exe));
        var b = Run(DropChain(Exe).Append(Usn(Exe, Vol(), "5", t: "2031-01-01T03:00:00Z")));
        Assert.Equal(Dump(Activity(a)), Dump(Activity(b)));
        Assert.Equal(Coverage(a).Fields["reference_time_utc"], Coverage(b).Fields["reference_time_utc"]);
        Assert.Equal(Findings(a, "COR-CHAIN-01").Single().Fields["last_act_utc"], Findings(b, "COR-CHAIN-01").Single().Fields["last_act_utc"]);
        Assert.DoesNotContain(Findings(b), f => f.Fields["rule_id"] == "COR-SIGNALS-01");
    }

    [Fact]
    public void An_opted_in_step_admits_a_bound_record_through_an_identifier_link_but_never_through_an_account_only_link()
    {
        var sid = Dom + "-1002"; var by = Dom + "-1001";
        var acct = new List<Fact>
        {
            Evt("Account Changes", "4720", "2026-10-01T10:00:00Z", ("data_TargetSid", sid), ("data_TargetUserName", "x"), ("data_SubjectUserSid", by)),
            Mod("crossplatform.osmetrics", "Recently Logged-On Users", ("sid", sid), ("user", "x"), ("key_last_write_utc", "2026-09-01T10:00:00Z")),
        };
        var create = new Step("Created", new[] { ActKind.AccountCreated });
        Assert.Single(RunPb(Pb(create, new Step("Seen", new[] { ActKind.LoggedOn }, null, JoinKind.Sid, AllowUndated: true)), acct));
        Assert.Empty(RunPb(Pb(create, new Step("Seen", new[] { ActKind.LoggedOn }, AllowUndated: true)), acct));
        Assert.Empty(RunPb(Pb(create, new Step("Seen", new[] { ActKind.LoggedOn }, null, JoinKind.Sid)), acct));
    }

    [Fact]
    public void A_reused_mft_entry_with_a_different_name_never_lends_its_path_even_when_the_other_claimant_is_unrelated()
    {
        var fp = new FootprintLog();
        var facts = DropChain(Exe).Concat(new[] { Fat(Exe, Vol(), "77"), MftDel("zzz.dat", @"Users\raj\Documents\zzz.dat", "77"), Usn(Exe, null, "77") }).ToList();
        var all = Run(facts, fp);
        Assert.Null(Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl").Fields.GetValueOrDefault("finding_refs"));
    }

    [Fact]
    public void Two_claimants_with_the_same_name_and_different_paths_resolve_neither_whatever_the_input_order()
    {
        var rows = new[] { Fat(Exe, Vol(), "77"), Fat(Exe, @"Users\raj\Documents\" + Exe, "77"), Usn(Exe, null, "77") };
        var fp = new FootprintLog();
        var a = Run(DropChain(Exe).Concat(rows), fp);
        var b = Run(DropChain(Exe).Concat(rows.Reverse()));
        Assert.Null(Assert.Single(a, f => f.SubArtifact == "NTFS $UsnJrnl").Fields.GetValueOrDefault("finding_refs"));
        Assert.Null(Assert.Single(b, f => f.SubArtifact == "NTFS $UsnJrnl").Fields.GetValueOrDefault("finding_refs"));
        Assert.Equal(Dump(a), Dump(b));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("1 MFT record number(s) named two different files and resolved nothing", StringComparison.Ordinal));
    }

    [Fact]
    public void A_burst_step_is_not_satisfied_by_journal_deletes_alone()
    {
        var burst = new Step("Mass delete", new[] { ActKind.Deleted }, null, JoinKind.Path, BurstMin: 2, BurstWindowMinutes: 60, BurstRef: 0);
        var pb = Pb(Arrive, burst);
        var journal = new[] { Dl("2026-10-02T09:00:00Z"), Usn(Exe, Vol(), "5", t: "2026-10-02T08:50:00Z"), Usn(Exe, Vol(), "6", t: "2026-10-02T08:51:00Z") };
        Assert.Empty(RunPb(pb, journal));
        var bin = Enumerable.Range(0, 2).Select(i => Mod("crossplatform.deletedfiles", "Recycle Bin", ("deletion_time_utc", $"2026-10-02T08:5{i}:00Z"), ("original_path", Drop()), ("user_sid", Dom + "-1001")));
        Assert.Single(RunPb(pb, new[] { Dl("2026-10-02T09:00:00Z") }.Concat(bin)));
    }

    [Fact]
    public void An_account_only_step_after_a_file_system_step_never_links_through_the_file_system_row()
    {
        var sid = Dom + "-1001";
        var pb = Pb(new Step("Ran", new[] { ActKind.Executed }), Gone, new Step("Logon", new[] { ActKind.LoggedOn }));
        var facts = new[] { Bam(sid, "2026-10-02T07:00:00Z", Drop()), MftDel(Exe, Vol(), "5"), Evt("Logon Events", "4624", "2026-10-02T10:00:00Z", ("data_TargetUserSid", sid), ("data_TargetUserName", "raj")) };
        Assert.Empty(RunPb(pb, facts));
    }

    [Fact]
    public void A_file_system_row_naming_a_chains_parent_image_attaches()
    {
        var parentImg = "parent_img.exe";
        var facts = DropChain("child_x.exe").Append(Evt("Process Execution", "4688", "2026-10-02T09:05:00Z", ("data_NewProcessName", Drop("child_x.exe")), ("data_ParentProcessName", Drop(parentImg)), ("data_SubjectUserSid", Dom + "-1001")))
            .Append(Usn(parentImg, Vol(parentImg), "5"));
        var all = Run(facts);
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        Assert.Equal(chain.Fields["finding_id"], Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl").Fields.GetValueOrDefault("finding_refs"));
    }

    [Fact]
    public void A_resolved_journal_row_whose_resolved_path_matches_no_chain_item_is_left_uncited()
    {
        var all = Run(DropChain(Exe).Concat(new[] { Fat(Exe, @"Users\raj\Documents\" + Exe, "77"), Usn(Exe, null, "77") }));
        Assert.Null(Assert.Single(all, f => f.SubArtifact == "NTFS $UsnJrnl").Fields.GetValueOrDefault("finding_refs"));
    }

    [Fact]
    public void An_orphan_placeholder_path_counts_as_no_path_and_is_never_cited()
    {
        var m = Mod("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", ("file_name", Exe), ("original_path", "Path unknown (parent record 5)"), ("record_number", "9"));
        var all = Run(DropChain(Exe).Append(m));
        Assert.Null(Assert.Single(all, f => f.SubArtifact == "NTFS $MFT (Deleted)").Fields.GetValueOrDefault("finding_refs"));
    }

    [Fact]
    public void A_bare_command_name_keeps_its_plain_path_key_on_non_file_system_projections()
    {
        Assert.NotEqual(JoinKeys.PathKey("notepad.exe"), JoinKeys.VolPath("notepad.exe"));
        Assert.Equal("notepad.exe", JoinKeys.PathKey("notepad.exe"));
        Assert.Equal("/notepad.exe", JoinKeys.VolPath("notepad.exe"));
        Assert.Equal("/notepad.exe", JoinKeys.VolPath(@"\notepad.exe"));
    }

    [Fact]
    public void Which_six_rows_are_listed_and_which_are_cited_do_not_depend_on_input_order()
    {
        List<Fact> Build() => DropChain(Exe).Concat(Enumerable.Range(0, 11).Select(i => i % 2 == 0
            ? Usn(Exe, Vol(), $"{i}", i % 4 == 0 ? "FileDelete" : "FileCreate", $"2026-10-02T09:{i / 3:00}:00Z")   // repeated timestamps force tie-breaks
            : Stamp(Usn(Exe, Vol(), $"{i}", "FileCreate", $"2026-10-02T09:{i / 3:00}:00Z")))).ToList();
        var baseline = Run(Build());
        var chain = Assert.Single(Findings(baseline, "COR-CHAIN-01"));
        Assert.Equal(6, Steps(chain).Count(s => s.GetProperty("sub_artifact").GetString() == "NTFS $UsnJrnl"));
        Assert.Equal(11, baseline.Count(f => f.SubArtifact == "NTFS $UsnJrnl" && f.Fields.GetValueOrDefault("finding_refs") == chain.Fields["finding_id"]));
        foreach (var seed in new[] { 3, 17, 99, 4242 })
        {
            var shuffled = Run(Shuffled(Build(), seed));
            Assert.Equal(Dump(baseline), Dump(shuffled));
            Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
        }
    }

    [Fact]
    public void Bidi_and_line_separator_characters_in_a_file_name_are_escaped_in_the_evidence_line()
    {
        foreach (var name in new[] { "a\u202Eexe.txt", "b\u2028c.exe" })
        {
            var all = Run(DropChain(name).Append(Usn(name, Vol(name), "5")));
            var ev = Assert.Single(Findings(all, "COR-CHAIN-01")).Fields["evidence"];
            Assert.Contains(name.Contains('\u202E') ? "<U+202E>" : "<U+2028>", ev);
            Assert.DoesNotContain('\u202E', ev);
            Assert.DoesNotContain('\u2028', ev);
        }
    }

    [Fact]
    public void VolPath_of_a_relative_path_never_strips_a_device_or_volume_prefix_a_user_could_create()
    {
        var real = JoinKeys.PathKey(@"C:\Users\raj\a.txt");
        Assert.NotEqual(real, JoinKeys.VolPath(@"Device\HarddiskVolume3\Users\raj\a.txt"));
        Assert.NotEqual(real, JoinKeys.VolPath(@"Volume{1}\Users\raj\a.txt"));
    }

    [Theory]
    [InlineData("evil\r\n\u0007FORGED: High.exe")]
    [InlineData("x\u001b[31m\u0000.exe")]
    public void Control_characters_in_a_file_name_cannot_forge_or_break_an_evidence_line(string name)
    {
        var all = Run(DropChain(name).Append(Usn(name, Vol(name), "5")).Append(MftDel(name, Vol(name), "6")));
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        Assert.Equal(StepSubs(chain).Count(), chain.Fields["evidence"].Split('\n').Length);
        Assert.DoesNotContain(chain.Fields["evidence"].Replace("\n", ""), char.IsControl);
        Assert.Contains(Steps(chain), s => IsFsName(s.GetProperty("sub_artifact").GetString()));
    }

    [Fact]
    public void A_very_long_file_name_and_a_traversal_looking_path_neither_throw_nor_join_the_wrong_item()
    {
        var longName = new string('a', 5000) + ".exe";
        var all = Run(DropChain(Exe).Concat(new[]
        {
            Usn(longName, Vol(longName), "5"),
            Usn(Exe, @"Users\raj\Downloads\..\..\..\Windows\" + Exe, "6"),
            Usn(Exe, @"..\..\..\" + Exe, "7"),
        }));
        var chain = Assert.Single(Findings(all, "COR-CHAIN-01"));
        Assert.DoesNotContain(Steps(chain), s => IsFsName(s.GetProperty("sub_artifact").GetString()));
        Assert.All(all.Where(f => f.SubArtifact == "NTFS $UsnJrnl"), f => Assert.Null(f.Fields.GetValueOrDefault("finding_refs")));
    }
}
