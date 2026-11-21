using System.Globalization;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Gateway correlation-engine §6: determinism, tripwire, wording, caps, coverage, generic-layer guards, L5, activity bucketing.</summary>
public sealed class CorrelationLayersTests
{
    private static readonly DateTime T0 = new(2026, 10, 1, 10, 0, 0, DateTimeKind.Utc);
    private static string Z(DateTime t) => t.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    // ---- determinism ------------------------------------------------------------------------------

    [Theory]
    [InlineData(1)] [InlineData(2)] [InlineData(3)] [InlineData(42)] [InlineData(2026)] [InlineData(98765)]
    public void Shuffled_input_gives_byte_identical_correlation_output(int seed)
    {
        var baseline = Run(Scenario());
        Assert.NotEmpty(Findings(baseline));
        var shuffled = Run(Shuffled(Scenario(), seed));
        Assert.Equal(Dump(baseline), Dump(shuffled));
        Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
    }

    // ---- tripwire ---------------------------------------------------------------------------------

    private static List<string> BriefKeys()
    {
        var path = Path.Combine(RepoRoot(), "src", "report-template", "src", "modules", "sub-artifact-briefs.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        return doc.RootElement.EnumerateObject().Select(p => p.Name).ToList();
    }

    private static List<string> Unknown(IEnumerable<string> keys) =>
        keys.Where(k => CorrelationTable.StatusOf(k) == CorrelationTable.Coverage.Unknown).OrderBy(k => k, StringComparer.Ordinal).ToList();

    [Fact]
    public void Every_sub_artifact_brief_is_projected_not_an_act_or_deferred()
    {
        var keys = BriefKeys();
        Assert.True(keys.Count > 100);
        Assert.Empty(Unknown(keys));
    }

    [Fact]
    public void Tripwire_fails_on_an_unknown_key_and_reports_the_deferred_count()
    {
        Assert.Equal(new[] { "Zzz Invented Artifact" }, Unknown(BriefKeys().Append("Zzz Invented Artifact")));
        var deferred = BriefKeys().Count(k => CorrelationTable.StatusOf(k) == CorrelationTable.Coverage.Deferred);
        Assert.Equal(0, deferred);
        Assert.Empty(CorrelationTable.Deferred);
    }

    // ---- banned words -----------------------------------------------------------------------------

    private static readonly string[] Banned =
        { "suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to", "clean", "safe", "innocent", "guilty", "likely", "probability", "criminal" };

    [Fact]
    public void No_engine_authored_string_contains_a_banned_word()
    {
        var fp = new FootprintLog();
        var all = Run(Scenario(), fp);
        var strings = new List<string> { CorrelationTable.Label };
        foreach (var f in all.Where(x => x.ModuleId == Corr)) strings.AddRange(f.Fields.Values.Where(v => v is not null)!);
        strings.AddRange(fp.Snapshot().Where(e => e.ModuleId == Corr).Select(e => e.Detail));
        foreach (var pb in CorrelationTable.Playbooks) { strings.Add(pb.Name); strings.AddRange(pb.OtherExplanations); strings.AddRange(pb.Steps.Select(s => s.Name)); }
        foreach (var s in Enum.GetValues<Stage>()) strings.Add(CorrelationTable.StagePhrase(s));
        strings.AddRange(CorrelationTable.ShortNames.Select(n => n.Name));
        Assert.True(strings.Count > 50);
        foreach (var s in strings)
            foreach (var w in Banned)
                Assert.False(System.Text.RegularExpressions.Regex.IsMatch(s, @"\b" + System.Text.RegularExpressions.Regex.Escape(w) + @"\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase), $"banned word '{w}' in: {s}");
    }

    // ---- cap and coverage -------------------------------------------------------------------------

    [Fact]
    public void Sixty_chains_keep_fifty_and_both_coverage_and_footprint_disclose_sixty()
    {
        var facts = new List<Fact>();
        for (var i = 0; i < 60; i++) facts.AddRange(DropChain($"drop_{i:00}.exe", Z(T0.AddDays(i))));
        var fp = new FootprintLog();
        var all = Run(facts, fp);
        Assert.Equal(50, Findings(all, "COR-CHAIN-01").Count);
        var rules = JsonDocument.Parse(Coverage(all).Fields["rules"]).RootElement.EnumerateArray()
            .Single(r => r.GetProperty("rule_id").GetString() == "COR-CHAIN-01");
        Assert.Equal(60, rules.GetProperty("found").GetInt32());
        Assert.Contains("60 found", rules.GetProperty("status").GetString());
        Assert.Contains("first 50 kept", rules.GetProperty("status").GetString());
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("limit reached", StringComparison.OrdinalIgnoreCase) && e.Detail.Contains("60 found"));
    }

    [Fact]
    public void An_unknown_sub_artifact_gets_a_footprint_line_and_a_coverage_entry()
    {
        var fp = new FootprintLog();
        var all = Run(new List<Fact> { Mod("windows.artifacts", "Zzz Invented Artifact", ("note", "neutral")) }, fp);
        Assert.Contains("Zzz Invented Artifact", Coverage(all).Fields["unknown_subartifacts"]);
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("Zzz Invented Artifact"));
    }

    [Fact]
    public void A_known_scenario_reports_no_unknown_sub_artifacts()
    {
        var fp = new FootprintLog();
        var all = Run(Scenario().Where(f => f.SubArtifact != "Zzz Invented Artifact"), fp);
        Assert.Equal("", Coverage(all).Fields["unknown_subartifacts"]);
        Assert.DoesNotContain(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("does not know"));
    }

    // ---- playbooks off: gateway §6 completeness ----------------------------------------------------

    [Fact]
    public void With_every_playbook_off_each_planted_chain_still_surfaces_through_layer_two_or_three()
    {
        var facts = new List<Fact>();
        facts.AddRange(DropChain("alpha_one.exe", Z(T0)));
        facts.AddRange(DropChain("beta_two.exe", Z(T0.AddDays(1))));
        facts.Add(Art("Run Keys", ("name", "Helper"), ("hive", "HKCU"), ("executable", @"C:\Users\raj\Desktop\gamma_three.exe"), ("command", @"C:\Users\raj\Desktop\gamma_three.exe")));
        facts.Add(Finding("analyzers.osartifacts", "Persistence Path Evasion", Severity.Medium, ("path", @"C:\Users\raj\Desktop\gamma_three.exe")));
        // account abuse: no path, hash or serial, only the account's own SID
        facts.AddRange(AcctChain("svc_backup", 1002, T0.AddDays(2)));
        // joined only by SHA-1: the download and its auto-start name one path, the flagged copy names another, both with one hash
        const string hash = "aabbccddeeff00112233445566778899aabbccdd";
        facts.Add(Mod("crossplatform.browser", "Downloads", ("target_path", @"C:\Tools\sha_a.exe"), ("start_utc", Z(T0.AddDays(3))), ("source_url", "https://example.test/f")));
        facts.Add(Art("Run Keys", ("name", "Sha"), ("hive", "HKCU"), ("executable", @"C:\Tools\sha_a.exe"), ("command", @"C:\Tools\sha_a.exe")));
        facts.Add(Art("Amcache", ("path", @"C:\Tools\sha_a.exe"), ("sha1", hash), ("key_last_write_utc", Z(T0.AddDays(3)))));
        facts.Add(Art("Amcache", ("path", @"C:\Users\raj\Desktop\sdelete64.exe"), ("sha1", hash), ("key_last_write_utc", Z(T0.AddDays(3)))));
        // joined only by a volume serial: a USB device, a shortcut on that volume, and a flagged file at the shortcut's target
        facts.Add(Mod("crossplatform.osmetrics", "USB Device History", ("physical_device", "Neutral Stick"), ("volume_serial", "1A2B-3C4D"), ("connect_times", Z(T0.AddDays(4)))));
        facts.Add(Art("LNK Files", ("target_path", @"E:\vol_target.docx"), ("volume_serial_number", "1A2B3C4D"), ("accessed_utc", Z(T0.AddDays(4).AddMinutes(5)))));
        facts.Add(Mod("crossplatform.filecategory", "Encryption & Anti-Forensics", ("path", @"E:\vol_target.docx"), ("modified_utc", Z(T0.AddDays(4))), ("app", "Neutral")));

        var on = Findings(Run(facts));
        Assert.Contains(on, f => f.Fields["rule_id"] == "COR-ACCTABUSE-01");
        var off = Findings(Run(facts, new FootprintLog(), "/nonexistent-sidecar", playbooksOff: true));
        Assert.DoesNotContain(off, f => f.Fields["rule_id"] == "COR-ACCTABUSE-01");
        foreach (var name in new[] { "alpha_one.exe", "beta_two.exe", "gamma_three.exe", "svc_backup", "sha_a.exe", "vol_target.docx" })
            Assert.Contains(off, f => f.Fields["rule_id"] is "COR-CHAIN-01" or "COR-SIGNALS-01" && f.Fields["evidence"].Contains(name));
        // the SHA-1 chain really spans two paths, so the hash is what joins them
        Assert.Contains(off, f => f.Fields["rule_id"] == "COR-CHAIN-01" && f.Fields["evidence"].Contains("sha_a.exe") && f.Fields["evidence"].Contains("sdelete64"));
    }

    // ---- L2 guards --------------------------------------------------------------------------------

    private static List<Fact> ViaExplorer(string file, DateTime t, string sid) => new()
    {
        Mod("crossplatform.browser", "Downloads", ("target_path", $@"C:\Users\raj\Downloads\{file}"), ("start_utc", Z(t)), ("source_url", "https://example.test/f")),
        Evt("Process Execution", "4688", Z(t.AddMinutes(2)), ("data_NewProcessName", $@"C:\Users\raj\Downloads\{file}"),
            ("data_ParentProcessName", @"C:\Windows\explorer.exe"), ("data_SubjectUserSid", sid)),
        Art("Run Keys", ("name", "Updater"), ("hive", "HKCU"), ("executable", $@"C:\Users\raj\Downloads\{file}"), ("command", $@"C:\Users\raj\Downloads\{file}")),
    };

    [Fact]
    public void A_hub_like_explorer_never_merges_two_chains_and_a_shared_account_never_bridges_them()
    {
        var sid = $"{Dom}-1001";
        var facts = ViaExplorer("first_one.exe", T0, sid).Concat(ViaExplorer("second_two.exe", T0.AddHours(3), sid)).ToList();
        facts.Add(Bam(sid, Z(T0.AddHours(1)), @"C:\Users\raj\Downloads\first_one.exe"));
        facts.Add(Bam(sid, Z(T0.AddHours(4)), @"C:\Users\raj\Downloads\second_two.exe"));
        var chains = Findings(Run(facts), "COR-CHAIN-01");
        Assert.Equal(2, chains.Count);
        foreach (var c in chains)
            Assert.False(c.Fields["evidence"].Contains("first_one.exe") && c.Fields["evidence"].Contains("second_two.exe"), c.Fields["evidence"]);
    }

    [Fact]
    public void Two_files_that_share_only_an_account_form_no_cross_file_finding()
    {
        var facts = new List<Fact>
        {
            UserAccount($"{Dom}-1001", "raj"),
            Bam($"{Dom}-1001", Z(T0), @"C:\Users\raj\Downloads\lone_a.exe"),
            Mod("crossplatform.liveioc", "Persistence (Live Snapshot)", ("name", "B"), ("type", "run"), ("run_as_account", "raj"), ("target", @"C:\Users\raj\Downloads\lone_b.exe")),
        };
        Assert.Equal(2, facts.Skip(1).Select(f => f.ModuleId).Distinct().Count());   // two modules, two stages, one account: only the account could join them
        var found = Findings(Run(facts)).Where(f => f.Fields["rule_id"] != "COR-UNLINKED-01");
        Assert.DoesNotContain(found, f => f.Fields["evidence"].Contains("lone_a.exe") && f.Fields["evidence"].Contains("lone_b.exe"));
    }

    [Fact]
    public void A_value_hit_joins_the_flagged_file_chains_of_every_path_in_alsoFoundAt()
    {
        const string helper = @"C:\Users\raj\Desktop\helper_y.exe";
        int Mentions(Fact hit) => Findings(Run(Scenario().Where(f => f.SubArtifact != "Persistence Path Evasion").Append(hit))).Count(f => f.Fields.GetValueOrDefault("evidence", "").Contains("helper_y.exe"));
        var alone = Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", helper), ("matchedValue", "alpha"));
        var listed = Finding("analyzers.keywordhash", "Keyword Hit", Severity.Medium, ("path", @"C:\Users\raj\Documents\other.txt"), ("matchedValue", "alpha"), ("alsoFoundAt", helper));
        Assert.True(Mentions(alone) > 0);
        Assert.Equal(Mentions(alone), Mentions(listed));   // one hit naming the file in alsoFoundAt chains exactly as the per-file hit did
    }

    [Fact]
    public void An_alsoFoundAt_path_carries_its_own_severity_not_the_headlines()
    {
        const string helper = @"C:\Users\raj\Desktop\helper_y.exe";
        Severity? Top(Fact hit) => Findings(Run(Scenario().Where(f => f.SubArtifact != "Persistence Path Evasion").Append(hit))).Where(f => f.Fields.GetValueOrDefault("evidence", "").Contains("helper_y.exe")).Max(f => f.Severity);
        var lowAlone = Finding("analyzers.keywordhash", "Keyword Hit", Severity.Low, ("path", helper), ("matchedValue", "alpha"));
        var highHead = Finding("analyzers.keywordhash", "Keyword Hit", Severity.High, ("path", @"C:\Users\raj\Documents\other.txt"), ("matchedValue", "alpha"), ("alsoFoundAt", helper), ("alsoFoundSev", "Low"));
        Assert.Equal(Top(lowAlone), Top(highHead));   // the Low place must not inherit the High headline
    }

    // ---- L5: nothing dropped ----------------------------------------------------------------------

    [Fact]
    public void Every_medium_or_higher_input_signal_lands_in_a_finding_or_in_unlinked()
    {
        var facts = Scenario();
        facts.Add(Finding("analyzers.keywordhash", "Keyword Hit", Severity.High, ("path", "/home/raj/notes/orphan_a.txt"), ("matchedValue", "orphan_a")));
        facts.Add(Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", "/home/raj/notes/orphan_b.txt"), ("matchedValue", "orphan_b")));
        facts.Add(Finding("analyzers.liveioc", "Known-Bad Process Image", Severity.CriticalIoc, ("path", "/home/raj/bin/orphan_c")));
        var all = Run(facts);
        var unlinked = Findings(all, "COR-UNLINKED-01").Single().Fields["steps"];
        var signals = all.Where(f => f.ModuleId.StartsWith("analyzers.") && f.ModuleId != Corr && f.Severity is >= Severity.Medium).ToList();
        Assert.True(signals.Count >= 5);
        foreach (var s in signals)
        {
            var cited = !string.IsNullOrEmpty(s.Fields.GetValueOrDefault(ReportBudget.FindingRefsField));
            var item = s.Fields.GetValueOrDefault("path") ?? s.Fields.GetValueOrDefault("subject") ?? "";
            var inUnlinked = item.Length > 0 && unlinked.Replace("\\\\", "\\").Contains(item);
            Assert.True(cited || inUnlinked, $"{s.SubArtifact} {item} reached neither a finding nor Unlinked");
        }
    }

    // ---- activity: quarter-hour bucketing ---------------------------------------------------------

    [Theory]
    [InlineData("UTC+05:30", 330)]
    [InlineData("UTC+05:45", 345)]
    public void Quarter_hour_buckets_hold_across_a_quarter_hour_zone_and_totals_equal_the_dated_acts(string tz, int offsetMin)
    {
        var day = new DateTime(2026, 10, 6, 0, 0, 0, DateTimeKind.Utc);
        var localMidnight = day.AddHours(24).AddMinutes(-offsetMin);   // local 00:00 of the next local day, as UTC
        var sid = $"{Dom}-1001";
        var facts = new List<Fact> { TimeZone(tz), UserAccount(sid, "raj"),
            Bam(sid, Z(localMidnight.AddSeconds(-1)), @"C:\Program Files\Neutral\a.exe"),
            Bam(sid, Z(localMidnight), @"C:\Program Files\Neutral\b.exe"),
            Bam(sid, Z(localMidnight.AddMinutes(14).AddSeconds(59)), @"C:\Program Files\Neutral\c.exe"),
            Bam(sid, Z(localMidnight.AddMinutes(15)), @"C:\Program Files\Neutral\d.exe"),
            Stamp(Bam(sid, Z(localMidnight.AddMinutes(20)), @"C:\Program Files\Neutral\noisy.exe")),
            Art("BAM/DAM", ("user_sid", sid), ("image_path", @"C:\Program Files\Neutral\undated.exe")),
            Art("Amcache", ("path", @"C:\Program Files\Neutral\bound.exe"), ("key_last_write_utc", Z(localMidnight))),
            Art("Prefetch", ("executable", "LISTRUN.EXE"), ("last_run_times_utc", $"{Z(localMidnight.AddHours(1))};{Z(localMidnight.AddHours(2))};{Z(localMidnight.AddHours(3))}")),
            Mod("crossplatform.browser", "Browsing History", ("url", "https://example.test/"), ("visit_time_utc", Z(localMidnight.AddHours(4)))),
        };
        var all = Run(facts);
        const int planted = 4 + 3 + 1;   // four exact BAM + three listed Prefetch runs + one visit; noisy, undated and Bound rows count nothing
        var rows = Activity(all);
        Assert.Equal(planted, rows.Sum(r => int.Parse(r.Fields["total_acts"])));
        Assert.Equal(planted.ToString(), Coverage(all).Fields["dated_acts_counted"]);
        Assert.All(rows, r => Assert.Equal(int.Parse(r.Fields["total_acts"]), r.Fields["quarter_hour_counts"].Split(',').Sum(int.Parse)));
        Assert.All(rows, r => Assert.Equal(96, r.Fields["quarter_hour_counts"].Split(',').Length));

        // the engine's UTC quarters: a (1s before local midnight) is the quarter before, b and c share the local-midnight quarter, d is the next
        var utcBucket = (int)localMidnight.TimeOfDay.TotalMinutes / 15;
        var perBucket = new int[96];
        foreach (var r in rows.Where(r => r.Fields["account"] == "raj"))
            for (var q = 0; q < 96; q++) perBucket[q] += r.Fields["quarter_hour_counts"].Split(',').Select(int.Parse).ElementAt(q);
        Assert.Equal(1, perBucket[(utcBucket + 95) % 96]);
        Assert.Equal(2, perBucket[utcBucket]);
        Assert.Equal(1, perBucket[(utcBucket + 1) % 96]);
    }

    // ---- quiet hours: fixture shared with the JS version ------------------------------------------

    private sealed record QCase(string Name, string Tz, int[] Counts, int[]? Quiet);

    private static (int Min, double Share, List<QCase> Cases) LoadQuiet()
    {
        var path = Path.Combine(RepoRoot(), "tests", "fixtures", "quiet-hours", "cases.json");
        using var doc = JsonDocument.Parse(File.ReadAllText(path));
        var r = doc.RootElement;
        var cases = r.GetProperty("cases").EnumerateArray().Select(c => new QCase(
            c.GetProperty("name").GetString()!, c.GetProperty("time_zone_utc_offset").GetString()!,
            c.GetProperty("local_hour_counts").EnumerateArray().Select(x => x.GetInt32()).ToArray(),
            c.GetProperty("expected_quiet_hours").ValueKind == JsonValueKind.Null ? null : c.GetProperty("expected_quiet_hours").EnumerateArray().Select(x => x.GetInt32()).ToArray())).ToList();
        return (r.GetProperty("minimum_events").GetInt32(), r.GetProperty("quiet_hour_share").GetDouble(), cases);
    }

    [Fact]
    public void Quiet_hour_fixture_thresholds_equal_the_app_usage_constants_and_its_expectations_follow_the_rule()
    {
        var (min, share, cases) = LoadQuiet();
        Assert.Equal(OsArtifactRiskAnalyzer.MinimumSessionsForBaseline, min);
        Assert.Equal(OsArtifactRiskAnalyzer.QuietHourShare, share);
        foreach (var c in cases)
        {
            var expected = c.Counts.Sum() < OsArtifactRiskAnalyzer.MinimumSessionsForBaseline ? null
                : Enumerable.Range(0, 24).Where(h => c.Counts[h] < c.Counts.Max() * OsArtifactRiskAnalyzer.QuietHourShare).ToArray();
            Assert.Equal(expected, c.Quiet);
        }
    }

    public static IEnumerable<object[]> QuietCaseNames() => LoadQuiet().Cases.Select(c => new object[] { c.Name });

    [Theory]
    [MemberData(nameof(QuietCaseNames))]
    public void Engine_quiet_hours_match_the_shared_fixture(string name)
    {
        var c = LoadQuiet().Cases.Single(x => x.Name == name);
        var off = ParseOffset(c.Tz);
        var facts = new List<Fact> { TimeZone(c.Tz) };
        var day = new DateTime(2026, 10, 5, 0, 0, 0, DateTimeKind.Utc);
        var n = 0;
        for (var h = 0; h < 24; h++)
            for (var i = 0; i < c.Counts[h]; i++)
            {
                var utc = day.AddHours(h).AddMinutes(i % 60 - off);
                facts.Add(Bam($"{Dom}-1001", Z(utc), $@"C:\Program Files\Neutral\tool_{n++ % 7}.exe"));
            }
        var note = Coverage(Run(facts)).Fields["quiet_hours_note"]!;
        if (c.Quiet is null) { Assert.Contains("not assessed", note); return; }
        if (c.Quiet.Length == 0) { Assert.Contains("Quiet hours: none", note); return; }
        var list = note[(note.IndexOf("): ", StringComparison.Ordinal) + 3)..note.IndexOf(';')];
        Assert.Equal(c.Quiet, list.Split(',').Select(int.Parse).ToArray());
    }

    [Fact]
    public void An_absurd_time_zone_offset_is_clamped_to_fourteen_hours()
    {
        var facts = new List<Fact> { TimeZone("UTC-10675199.02:48:05") };   // TimeSpan.MaxValue: hostile OS Install Info
        var day = new DateTime(2026, 10, 5, 0, 0, 0, DateTimeKind.Utc);
        for (var h = 0; h < 24; h++)
            for (var i = 0; i < (h < 12 ? 20 : 0); i++)
                facts.Add(Bam($"{Dom}-1001", Z(day.AddHours(h).AddMinutes(i)), $@"C:\Program Files\Neutral\tool_{i % 7}.exe"));
        Assert.Contains("UTC-14:00", Coverage(Run(facts)).Fields["quiet_hours_note"]!);
    }

    [Fact]
    public void Quiet_hours_use_the_phones_time_zone()
    {
        var facts = new List<Fact> { new("mobile.ios", "Device", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["timezone"] = "Asia/Kolkata" }) };
        var day = new DateTime(2026, 10, 5, 0, 0, 0, DateTimeKind.Utc);
        for (var h = 0; h < 24; h++)
            for (var i = 0; i < (h < 12 ? 20 : 0); i++)
                facts.Add(Bam($"{Dom}-1001", Z(day.AddHours(h).AddMinutes(i)), $@"C:\Program Files\Neutral\tool_{i % 7}.exe"));
        Assert.Contains("UTC+05:30", Coverage(Run(facts)).Fields["quiet_hours_note"]!);
    }

    private static int ParseOffset(string tz)
    {
        var neg = tz.Contains('-');
        var ts = TimeSpan.Parse(tz.Replace("UTC", "").TrimStart('+', '-'), CultureInfo.InvariantCulture);
        return (int)(neg ? -ts.TotalMinutes : ts.TotalMinutes);
    }

    // ---- stable ids, command rules, caps, ordering, spray, hubs, escapes -----------------------------

    private static List<string> UnlinkedSteps(IEnumerable<Fact> all) =>
        Steps(Findings(all, "COR-UNLINKED-01").Single()).Select(e => e.GetProperty("step").GetString()!).ToList();

    [Fact]
    public void A_chain_id_survives_an_extra_earlier_chain_and_shuffling()
    {
        var late = DropChain("late_one.exe", Z(T0.AddDays(5)));
        var alone = Assert.Single(Findings(Run(late), "COR-CHAIN-01")).Fields["finding_id"];
        var both = Run(DropChain("early_one.exe", Z(T0)).Concat(late));
        Assert.Contains(alone, Findings(both, "COR-CHAIN-01").Select(f => f.Fields["finding_id"]));
        Assert.Matches(@"^COR-CHAIN-01#[0-9a-f]{8}$", alone);
        var shuffled = Run(Shuffled(DropChain("early_one.exe", Z(T0)).Concat(late), 7));
        Assert.Equal(Dump(both), Dump(shuffled));
    }

    [Fact]
    public void A_pty_script_block_and_an_alias_shadowing_line_both_fire_a_command_signal()
    {
        var all = Run(new List<Fact>
        {
            Evt("Process Execution", "4104", "2026-10-02T09:00:00Z", ("channel", "PowerShell"), ("data_ScriptBlockText", "import pty; pty.spawn('/bin/sh')")),
            Mod("crossplatform.liveioc", "Persistence (Live Snapshot)", ("type", "profile"), ("name", "rc"), ("target", "alias sudo='/tmp/neutral'")),
        });
        var steps = UnlinkedSteps(all);
        Assert.Contains("Command pattern: reverse shell", steps);
        Assert.Contains("Command pattern: utility shadowing", steps);
    }

    [Fact]
    public void A_payload_placed_after_long_padding_is_still_scanned_and_the_head_and_tail_scan_is_disclosed()
    {
        var fp = new FootprintLog();
        var all = Run(new List<Fact> { Art("Run Keys", ("name", "Pad"), ("hive", "HKCU"), ("executable", @"C:\Tools\padded.exe"),
            ("command", @"C:\Tools\padded.exe " + new string('a', 6000) + " powershell -enc AAAA")) }, fp);
        Assert.Contains("Command pattern: hidden execution", UnlinkedSteps(all));
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("command scan") && e.Detail.Contains("1 longer than"));
    }

    [Fact]
    public void More_than_twenty_bursts_keep_the_full_count_and_every_surface_says_first_twenty()
    {
        var facts = new List<Fact>();
        for (var h = 0; h < 60; h++) facts.Add(Evt("Logon Events", "4625", Z(T0.AddDays(-3).AddHours(h)), ("data_TargetUserName", "u" + h)));
        for (var b = 0; b < 25; b++)
            for (var i = 0; i < 12; i++) facts.Add(Evt("Logon Events", "4625", Z(T0.AddDays(2).AddHours(b * 2).AddMinutes(i)), ("data_TargetUserName", "v" + i)));
        var fp = new FootprintLog();
        var all = Run(facts, fp);
        var f = Findings(all, "COR-UNLINKED-01").Single();
        Assert.Contains("first 20 of 25 bursts", f.Fields["title"]);
        Assert.Contains("first 20 of 25 bursts", f.Fields["completeness"]);
        Assert.Equal(20, Steps(f).Count(e => e.GetProperty("module").GetString() == "derived"));
        Assert.Equal("25", Coverage(all).Fields["bursts"]);
        Assert.Contains("first 20 of 25 bursts", Coverage(all).Fields["listing_note"]);
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("listing limits") && e.Detail.Contains("first 20 of 25 bursts"));
    }

    [Fact]
    public void A_chain_over_the_step_cap_always_cites_its_high_step_and_says_how_many_were_cut()
    {
        const string p = @"C:\Users\raj\Downloads\wide_one.exe";
        var facts = new List<Fact> { Mod("crossplatform.browser", "Downloads", ("target_path", p), ("start_utc", Z(T0)), ("source_url", "https://example.test/f")) };
        for (var i = 0; i < 15; i++) facts.Add(Bam($"{Dom}-1001", Z(T0.AddMinutes(i + 1)), p));
        facts.Add(Finding("analyzers.osartifacts", "Persistence Path Evasion", Severity.High, ("path", p)));
        var chain = Assert.Single(Findings(Run(facts), "COR-CHAIN-01"));
        Assert.Equal(Severity.High, chain.Severity);
        var steps = Steps(chain);
        Assert.Equal(12, steps.Count);
        Assert.Contains(steps, e => e.GetProperty("sub_artifact").GetString() == "Persistence Path Evasion");
        Assert.Contains("12 of 17 artifacts shown", chain.Fields["completeness"]);
    }

    [Fact]
    public void Conflicting_zones_pids_and_exact_duplicates_resolve_the_same_way_in_any_order()
    {
        var facts = Scenario();
        facts.Add(TimeZone("UTC-08:00"));
        facts.Add(Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "77"), ("image", @"C:\Users\raj\Downloads\pid_b.exe")));
        facts.Add(Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "77"), ("image", @"C:\Users\raj\Downloads\pid_a.exe")));
        facts.Add(Mod("crossplatform.liveioc", "Network Connections", ("pid", "77"), ("remote_address", "203.0.113.7:443"), ("state", "ESTABLISHED")));
        facts.AddRange(DropChain("dup_x.exe"));
        facts.AddRange(DropChain("dup_x.exe"));
        var baseline = Run(facts);
        foreach (var seed in new[] { 1, 2, 3, 4, 5, 6, 7, 8 })
        {
            var shuffled = Run(Shuffled(facts, seed));
            Assert.Equal(Dump(baseline), Dump(shuffled));
            Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
        }
        Assert.Contains("UTC-08:00", Coverage(baseline).Fields["quiet_hours_note"]);   // the smallest offset wins, whatever the arrival order
    }

    [Fact]
    public void A_ten_thousand_name_failed_logon_spray_at_night_adds_no_activity_and_leaves_quiet_hours_alone()
    {
        var baseline = Run(Scenario());
        var facts = Scenario();
        for (var i = 0; i < 10000; i++)
            facts.Add(Evt("Logon Events", "4625", Z(new DateTime(2026, 10, 4, 21, 30, 0, DateTimeKind.Utc).AddSeconds(i % 600)), ("data_TargetUserName", "spray" + i), ("data_IpAddress", "198.51.100.9")));
        var sprayed = Run(facts);
        Assert.Equal(Activity(baseline).Count, Activity(sprayed).Count);
        Assert.Equal(Activity(baseline).Sum(r => int.Parse(r.Fields["total_acts"])), Activity(sprayed).Sum(r => int.Parse(r.Fields["total_acts"])));
        Assert.Equal(Coverage(baseline).Fields["quiet_hours_note"], Coverage(sprayed).Fields["quiet_hours_note"]);
        Assert.Equal(Coverage(baseline).Fields["dated_acts_counted"], Coverage(sprayed).Fields["dated_acts_counted"]);
    }

    [Fact]
    public void A_flagged_payload_with_many_endpoints_is_not_cut_as_a_hub_and_still_forms_a_chain()
    {
        const string p = @"C:\Users\raj\Desktop\payload_z.exe";
        var facts = new List<Fact>
        {
            Art("Run Keys", ("name", "Z"), ("hive", "HKCU"), ("executable", p), ("command", p)),
            Mod("crossplatform.liveioc", "Process Snapshot", ("pid", "4242"), ("image", p)),
        };
        for (var i = 0; i < 8; i++)
            facts.Add(Mod("crossplatform.liveioc", "Network Connections", ("pid", "4242"), ("remote_address", $"203.0.113.{10 + i}:443"), ("state", "ESTABLISHED")));
        var fp = new FootprintLog();
        var all = Run(facts, fp);
        Assert.Contains(Findings(all, "COR-CHAIN-01"), f => f.Fields["evidence"].Contains("payload_z.exe"));
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("shared-item limit") && !e.Detail.Contains(" 0 items"));
    }

    [Fact]
    public void The_system_tree_is_the_stock_folders_only_and_a_staging_folder_inside_it_is_not_stock()
    {
        Assert.True(CorrelationTable.IsSystemTree("/windows/system32/cmd.exe"));
        Assert.False(CorrelationTable.IsSystemTree("/program files/vendor/a.exe"));   // a tool someone installed is not a stock launcher
        Assert.False(CorrelationTable.IsSystemTree("/program files (x86)/vendor/a.exe"));
        foreach (var unix in new[] { "/bin/sh", "/usr/bin/python3", "/usr/sbin/cron", "/sbin/launchd", "/System/Library/CoreServices/Finder.app/x", "/system/library/x" })
            Assert.True(CorrelationTable.IsSystemTree(unix), unix);
        foreach (var other in new[] { "/usr/local/bin/tool", "/opt/tool/bin/x", "/tmp/bin/x", "/home/raj/bin/x", "/binary/x", "/users/raj/downloads/a.exe" })
            Assert.False(CorrelationTable.IsSystemTree(other), other);
        Assert.False(CorrelationTable.IsSystemTree("/windows/temp/dropped.exe"));
        Assert.False(CorrelationTable.IsSystemTree("/program files-evil/a.exe"));
        Assert.False(CorrelationTable.IsSystemTree("/users/raj/downloads/a.exe"));
    }

    [Fact]
    public void A_sidecar_entry_flags_a_name_with_a_word_boundary_not_a_longer_word_and_the_file_is_disclosed()
    {
        var sidecar = Directory.CreateTempSubdirectory("fs-corr-sc").FullName;
        try
        {
            Directory.CreateDirectory(Path.Combine(sidecar, "encryption"));
            File.WriteAllText(Path.Combine(sidecar, "encryption", "encryptor-processes.txt"), "crypt\n");
            var fp = new FootprintLog();
            var all = Run(new List<Fact>
            {
                Art("Run Keys", ("name", "A"), ("hive", "HKCU"), ("executable", @"C:\Tools\cryptsvc.exe"), ("command", @"C:\Tools\cryptsvc.exe")),
                Art("Run Keys", ("name", "B"), ("hive", "HKCU"), ("executable", @"C:\Tools\crypt_x.exe"), ("command", @"C:\Tools\crypt_x.exe")),
            }, fp, sidecar);
            var steps = UnlinkedSteps(all);
            Assert.Contains(steps, x => x.EndsWith("crypt_x"));
            Assert.DoesNotContain(steps, x => x.Contains("cryptsvc"));
            Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("encryptor-processes.txt") && e.Detail.Contains("sha256="));
        }
        finally { Directory.Delete(sidecar, true); }
    }

    [Fact]
    public void Control_characters_in_record_values_become_visible_escapes_and_cannot_forge_evidence_lines()
    {
        var f = Assert.Single(Findings(Run(DropChain("a\r\nFORGED LINE.exe", Z(T0))), "COR-CHAIN-01"));
        Assert.Equal(Steps(f).Count, f.Fields["evidence"].Split('\n').Length);
        Assert.DoesNotContain(f.Fields["title"], char.IsControl);
        Assert.DoesNotContain(f.Fields["evidence"].Replace("\n", ""), char.IsControl);
        Assert.Contains("^M^J", f.Fields["evidence"]);
    }

    [Fact]
    public void Listing_caps_and_unknown_analyzer_sub_artifacts_are_disclosed_and_a_cut_item_is_marked()
    {
        var fp = new FootprintLog();
        var longName = new string('n', 300) + ".exe";
        var facts = DropChain(longName, Z(T0));
        facts.Add(Finding("analyzers.keywordhash", "Zzz Invented Hit", Severity.Medium, ("path", "/home/raj/x")));
        var all = Run(facts, fp);
        Assert.Contains(Steps(Assert.Single(Findings(all, "COR-CHAIN-01"))), e => e.GetProperty("item").GetString()!.EndsWith("\u2026"));
        Assert.Contains("Zzz Invented Hit", Coverage(all).Fields["unknown_subartifacts"]);
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("Zzz Invented Hit"));
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("listing limits") && e.Detail.Contains("200"));
    }

    [Fact]
    public void Collector_derived_signals_land_in_a_finding_or_in_unlinked()
    {
        var all = Run(new List<Fact>
        {
            Evt("Log Tampering", "1102", "2026-10-03T03:00:00Z", ("data_SubjectUserSid", $"{Dom}-1001"), ("data_Channel", "Security")),
            Art("Run Keys", ("name", "Rk"), ("hive", "HKCU"), ("executable", @"C:\Users\raj\Desktop\only_rk.exe"), ("command", @"C:\Users\raj\Desktop\only_rk.exe")),
            Art("Run Keys", ("name", "Cmd"), ("hive", "HKCU"), ("executable", @"C:\Tools\only_cmd.exe"), ("command", @"C:\Tools\only_cmd.exe powershell -enc AAAA")),
        });
        var items = Steps(Findings(all, "COR-UNLINKED-01").Single()).Select(e => e.GetProperty("item").GetString()).ToList();
        Assert.Contains("Security", items);
        Assert.Contains(@"C:\Users\raj\Desktop\only_rk.exe", items);
        Assert.Contains(@"C:\Tools\only_cmd.exe", items);
    }
}
