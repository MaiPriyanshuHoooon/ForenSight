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
        Assert.Equal(29, deferred);
        Assert.Equal(29, CorrelationTable.Deferred.Count);
    }

    // ---- banned words -----------------------------------------------------------------------------

    private static readonly string[] Banned =
        { "suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to" };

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
                Assert.False(s.Contains(w, StringComparison.OrdinalIgnoreCase), $"banned word '{w}' in: {s}");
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
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("cap reached", StringComparison.OrdinalIgnoreCase) && e.Detail.Contains("60 found"));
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

    // ---- playbooks off (no switch exists; see report) ---------------------------------------------

    [Fact]
    public void Planted_chains_no_playbook_names_still_surface_through_layer_two_or_three()
    {
        var facts = new List<Fact>();
        facts.AddRange(DropChain("alpha_one.exe", Z(T0)));
        facts.AddRange(DropChain("beta_two.exe", Z(T0.AddDays(1))));
        facts.Add(Art("Run Keys", ("name", "Helper"), ("hive", "HKCU"), ("executable", @"C:\Users\raj\Desktop\gamma_three.exe"), ("command", @"C:\Users\raj\Desktop\gamma_three.exe")));
        facts.Add(Finding("analyzers.osartifacts", "Persistence Path Evasion", Severity.Medium, ("path", @"C:\Users\raj\Desktop\gamma_three.exe")));
        var found = Findings(Run(facts));
        Assert.DoesNotContain(found, f => f.Fields["rule_id"] == "COR-ACCTABUSE-01");
        foreach (var name in new[] { "alpha_one.exe", "beta_two.exe", "gamma_three.exe" })
            Assert.Contains(found, f => f.Fields["rule_id"] is "COR-CHAIN-01" or "COR-SIGNALS-01" && f.Fields["evidence"].Contains(name));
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
            Bam($"{Dom}-1001", Z(T0), @"C:\Users\raj\Downloads\lone_a.exe"),
            Art("Run Keys", ("name", "B"), ("hive", "HKCU"), ("executable", @"C:\Users\raj\Downloads\lone_b.exe"), ("command", @"C:\Users\raj\Downloads\lone_b.exe")),
        };
        var found = Findings(Run(facts)).Where(f => f.Fields["rule_id"] != "COR-UNLINKED-01");
        Assert.DoesNotContain(found, f => f.Fields["evidence"].Contains("lone_a.exe") && f.Fields["evidence"].Contains("lone_b.exe"));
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

        // the UTC bucket of each BAM act maps onto an exact local quarter-hour with no remainder
        int Local(DateTime utc) => (((int)utc.TimeOfDay.TotalMinutes / 15 * 15 + offsetMin) % 1440) / 15;
        Assert.Equal(95, Local(localMidnight.AddSeconds(-1)));
        Assert.Equal(0, Local(localMidnight));
        Assert.Equal(0, Local(localMidnight.AddMinutes(14).AddSeconds(59)));
        Assert.Equal(1, Local(localMidnight.AddMinutes(15)));
        var utcBucket = (int)localMidnight.TimeOfDay.TotalMinutes / 15;
        var onDay = rows.Where(r => r.Fields["account"] == "raj").Select(r => r.Fields["quarter_hour_counts"].Split(',').Select(int.Parse).ToArray()).ToList();
        Assert.Equal(2, onDay.Sum(a => a[utcBucket]));   // b.exe and c.exe share the quarter starting at local midnight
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
        if (c.Quiet.Length == 0) { Assert.Contains("quiet hours: none", note); return; }
        var list = note[(note.IndexOf("): ", StringComparison.Ordinal) + 3)..note.IndexOf(';')];
        Assert.Equal(c.Quiet, list.Split(',').Select(int.Parse).ToArray());
    }

    private static int ParseOffset(string tz)
    {
        var neg = tz.Contains('-');
        var ts = TimeSpan.Parse(tz.Replace("UTC", "").TrimStart('+', '-'), CultureInfo.InvariantCulture);
        return (int)(neg ? -ts.TotalMinutes : ts.TotalMinutes);
    }
}
