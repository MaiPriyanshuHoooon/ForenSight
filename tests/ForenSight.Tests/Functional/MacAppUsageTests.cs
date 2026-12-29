using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>App Usage sittings, day facts, intents split and the off-hours analyzer, over synthetic knowledgeC fixtures.</summary>
public sealed class MacAppUsageTests
{
    private const string Brave = "com.brave.Browser", Code = "com.microsoft.VSCode";
    private static readonly DateTimeOffset T0 = new(2026, 10, 1, 10, 0, 0, TimeSpan.Zero);

    private static double Core(DateTimeOffset t) => (t - new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalSeconds;

    private sealed record R(string Stream, string? Value, DateTimeOffset Start, double Secs, int Off = 0, int? Int = null);

    private static async Task<SqliteConnection> Db(IEnumerable<R> rows)
    {
        var conn = new SqliteConnection("Data Source=:memory:");
        await conn.OpenAsync();
        using (var c = conn.CreateCommand())
        {
            c.CommandText = "CREATE TABLE ZOBJECT (ZSTREAMNAME VARCHAR, ZVALUESTRING VARCHAR, ZSTARTDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZSECONDSFROMGMT INTEGER, ZVALUEINTEGER INTEGER);";
            await c.ExecuteNonQueryAsync();
        }
        foreach (var r in rows)
        {
            using var c = conn.CreateCommand();
            c.CommandText = "INSERT INTO ZOBJECT VALUES ($s,$v,$a,$b,$o,$i)";
            c.Parameters.AddWithValue("$s", r.Stream);
            c.Parameters.AddWithValue("$v", (object?)r.Value ?? DBNull.Value);
            c.Parameters.AddWithValue("$a", Core(r.Start));
            c.Parameters.AddWithValue("$b", Core(r.Start.AddSeconds(r.Secs)));
            c.Parameters.AddWithValue("$o", r.Off);
            c.Parameters.AddWithValue("$i", (object?)r.Int ?? DBNull.Value);
            await c.ExecuteNonQueryAsync();
        }
        return conn;
    }

    private static R U(string app, DateTimeOffset start, double secs, int off = 0) => new("/app/usage", app, start, secs, off);

    private static async Task<(List<Fact> All, FootprintLog Log)> Read(IEnumerable<R> rows, Dictionary<string, string?>? cats = null)
    {
        await using var conn = await Db(rows);
        var log = new FootprintLog();
        var facts = (await MacExecutionUsageCollector.ReadKnowledgeCAsync(conn, "macos.artifacts", CancellationToken.None, log, cats)).ToList();
        return (facts, log);
    }

    private static List<Fact> Sub(List<Fact> f, string s) => f.Where(x => x.SubArtifact == s).ToList();

    [Fact]
    public async Task Same_app_records_299s_apart_merge_and_301s_apart_do_not()
    {
        var (f, _) = await Read(new[] { U(Brave, T0, 20), U(Brave, T0.AddSeconds(20 + 299), 20), U(Code, T0, 20), U(Code, T0.AddSeconds(20 + 301), 20) });
        var s = Sub(f, "App Usage");
        Assert.Equal(3, s.Count);
        Assert.Equal("2", Assert.Single(s, x => x.Fields["bundle_id"] == Brave).Fields["record_count"]);
        Assert.Equal(2, s.Count(x => x.Fields["bundle_id"] == Code));
    }

    [Fact]
    public async Task Screen_off_inside_a_short_gap_splits_the_sitting()
    {
        var off = new R("/display/isBacklit", null, T0.AddSeconds(50), 100, Int: 0);
        var (f, _) = await Read(new[] { U(Brave, T0, 30), U(Brave, T0.AddSeconds(90), 30), off });
        Assert.Equal(2, Sub(f, "App Usage").Count);
        Assert.Empty(Sub(f, "App Usage").Where(x => x.Fields["record_count"] != "1"));
    }

    [Fact]
    public async Task Duration_is_time_in_front_not_span_and_raw_records_survive()
    {
        var (f, _) = await Read(new[] { U(Brave, T0, 30), U(Brave, T0.AddSeconds(230), 40) });
        var s = Assert.Single(Sub(f, "App Usage"));
        Assert.Equal("70", s.Fields["focused_seconds"]);
        Assert.Equal("270", s.Fields["span_seconds"]);
        Assert.Null(s.Severity);
        var raw = System.Text.Json.JsonSerializer.Deserialize<string[][]>(s.Fields["raw_records"]!)!;
        Assert.Equal(int.Parse(s.Fields["record_count"]!), raw.Length);
    }

    [Fact]
    public async Task A_run_under_10s_is_not_listed_but_counts_in_totals_and_sits_on_the_day_fact()
    {
        var (f, _) = await Read(new[] { U(Brave, T0, 600), U(Code, T0.AddHours(2), 4), U(Code, T0.AddHours(2).AddSeconds(5), 3) });
        var s = Assert.Single(Sub(f, "App Usage"));
        Assert.Equal(Brave, s.Fields["bundle_id"]);
        var day = Assert.Single(Sub(f, "App Usage Day"));
        Assert.Equal("1", day.Fields["brief_activation_count"]);   // one run, two raw records
        Assert.Equal(2, System.Text.Json.JsonSerializer.Deserialize<object[]>(day.Fields["brief_activations"]!)!.Length);
        Assert.Contains(Code, day.Fields["brief_activations"]);
        // Seconds are conserved: sittings plus brief activations equal the raw durations.
        Assert.Equal("607", day.Fields["total_seconds"]);
    }

    [Fact]
    public async Task A_sitting_across_local_midnight_is_listed_once_and_hours_split_600_600()
    {
        var start = new DateTimeOffset(2026, 10, 1, 23, 50, 0, TimeSpan.Zero);   // offset 0: local == UTC
        var (f, _) = await Read(new[] { U(Code, start, 1200) });
        var s = Assert.Single(Sub(f, "App Usage"));
        Assert.Equal("2026-10-01", s.Fields["local_day"]);
        Assert.Equal("yes", s.Fields["crosses_midnight"]);
        Assert.Equal("600", s.Fields["after_midnight_seconds"]);
        var days = Sub(f, "App Usage Day").ToDictionary(d => d.Fields["local_day"]!);
        Assert.Equal(2, days.Count);
        Assert.Equal("yes", days["2026-10-01"].Fields["ran_past_midnight"]);
        var h1 = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, long[]>>(days["2026-10-01"].Fields["hourly_seconds"]!)!;
        var h2 = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, long[]>>(days["2026-10-02"].Fields["hourly_seconds"]!)!;
        Assert.Equal(600, h1[Code][23]);
        Assert.Equal(600, h2[Code][0]);
    }

    [Fact]
    public async Task Local_day_follows_the_records_own_offset_not_the_host_zone()
    {
        var start = new DateTimeOffset(2026, 10, 1, 20, 0, 0, TimeSpan.Zero);   // IST (+19800) is already 1:30 on the 2nd
        var (f, _) = await Read(new[] { U(Code, start, 120, off: 19800) });
        var s = Assert.Single(Sub(f, "App Usage"));
        Assert.Equal("2026-10-02", s.Fields["local_day"]);
        Assert.Equal("01", s.Fields["start_local_hour"]);
        Assert.Equal("120", s.Fields["after_midnight_seconds"]);
    }

    [Fact]
    public async Task Intents_are_their_own_sub_artifact_and_noise_streams_are_excluded_with_counts()
    {
        var (f, log) = await Read(new[]
        {
            U(Brave, T0, 60),
            new R("/app/intents", "Messages", T0, 0), new R("/app/intents", "Calls", T0.AddSeconds(5), 0),
            new R("/notification/usage", "Receive", T0, 1),
            new R("/knowledge-sync-addition-window/AAA", "Rapport", T0, 100),
            new R("/knowledge-sync-deletion-bookmark/BBB", "Cloud(Up)", T0, 100),
            new R("/discoverability/signals", "com.apple.siri.dictation", T0, 1),
        });
        Assert.Single(Sub(f, "App Usage"));
        Assert.Equal(2, Sub(f, "App Intents").Count);
        Assert.DoesNotContain(Sub(f, "App Usage"), x => x.Fields["bundle_id"] is "Messages" or "Calls" or "Rapport");
        Assert.Equal(new[] { "Calls", "Messages" }, Sub(f, "App Intents").Select(x => x.Fields["intent"]!).OrderBy(x => x));
        var line = Assert.Single(log.Snapshot(), e => e.Detail.Contains("Streams not read")).Detail;
        Assert.Contains("/knowledge-sync-* (2)", line);
        Assert.Contains("/notification/usage (1)", line);
        Assert.Contains("/discoverability/signals (1)", line);
        Assert.All(f, x => Assert.Null(x.Severity));
    }

    [Fact]
    public async Task An_intent_row_with_an_out_of_range_start_is_skipped_counted_and_app_usage_survives()
    {
        await using var conn = await Db(new[] { U(Brave, T0, 60), new R("/app/intents", "Messages", T0, 0) });
        using (var c = conn.CreateCommand()) { c.CommandText = "INSERT INTO ZOBJECT (ZSTREAMNAME,ZVALUESTRING,ZSTARTDATE,ZENDDATE,ZSECONDSFROMGMT) VALUES ('/app/intents','Calls',1e300,1e300,0)"; await c.ExecuteNonQueryAsync(); }
        var log = new FootprintLog();
        var f = (await MacExecutionUsageCollector.ReadKnowledgeCAsync(conn, "macos.artifacts", CancellationToken.None, log)).ToList();
        Assert.Single(Sub(f, "App Usage"));
        Assert.Equal("Messages", Assert.Single(Sub(f, "App Intents")).Fields["intent"]);
        var line = Assert.Single(log.Snapshot(), e => e.Detail.Contains("/app/intents")).Detail;
        Assert.Contains("1 /app/intents row(s) dropped", line);
        Assert.Contains("direction unavailable (schema) — incoming not filtered", line);
    }

    private static async Task<SqliteConnection> IntentDb(params (string App, string Cls, string Verb, long Dir, long Siri, DateTimeOffset At)[] rows)
    {
        var conn = await Db(Array.Empty<R>());
        using var c = conn.CreateCommand();
        c.CommandText = "CREATE TABLE ZSOURCE (Z_PK INTEGER PRIMARY KEY, ZBUNDLEID VARCHAR); CREATE TABLE ZSTRUCTUREDMETADATA (Z_PK INTEGER PRIMARY KEY, Z_DKINTENTMETADATAKEY__INTENTCLASS VARCHAR, Z_DKINTENTMETADATAKEY__INTENTVERB VARCHAR, Z_DKINTENTMETADATAKEY__DIRECTION INTEGER, Z_DKINTENTMETADATAKEY__DONATEDBYSIRI INTEGER); ALTER TABLE ZOBJECT ADD COLUMN ZSOURCE INTEGER; ALTER TABLE ZOBJECT ADD COLUMN ZSTRUCTUREDMETADATA INTEGER;";
        await c.ExecuteNonQueryAsync();
        var i = 0;
        foreach (var (app, cls, verb, dir, siri, at) in rows)
        {
            i++;
            c.CommandText = "INSERT INTO ZSOURCE VALUES ($i,$a); INSERT INTO ZSTRUCTUREDMETADATA VALUES ($i,$c,$v,$d,$s); INSERT INTO ZOBJECT (ZSTREAMNAME,ZVALUESTRING,ZSTARTDATE,ZENDDATE,ZSECONDSFROMGMT,ZSOURCE,ZSTRUCTUREDMETADATA) VALUES ('/app/intents',$l,$t,$t,0,$i,$i)";
            c.Parameters.Clear();
            c.Parameters.AddWithValue("$i", i); c.Parameters.AddWithValue("$a", app); c.Parameters.AddWithValue("$c", cls); c.Parameters.AddWithValue("$v", verb);
            c.Parameters.AddWithValue("$d", dir); c.Parameters.AddWithValue("$s", siri); c.Parameters.AddWithValue("$t", Core(at));
            c.Parameters.AddWithValue("$l", cls == "INSendMessageIntent" ? "Messages" : cls == "INStartCallIntent" ? "Calls" : "Media");
            await c.ExecuteNonQueryAsync();
        }
        return conn;
    }

    [Fact]
    public async Task Intent_bursts_merge_per_app_keep_every_time_and_drop_only_incoming()
    {
        const string Wa = "net.whatsapp.WhatsApp", Ig = "com.burbn.instagram";
        await using var conn = await IntentDb(
            (Wa, "INSendMessageIntent", "SendMessage", 1, 0, T0), (Wa, "INSendMessageIntent", "SendMessage", 1, 0, T0),
            (Wa, "INSendMessageIntent", "SendMessage", 1, 0, T0.AddSeconds(299)), (Wa, "INSendMessageIntent", "SendMessage", 1, 0, T0.AddSeconds(299 + 301)),
            (Ig, "INSendMessageIntent", "SendMessage", 1, 0, T0),                       // same second, other app: its own row
            (Wa, "INSendMessageIntent", "SendMessage", 2, 0, T0.AddSeconds(5)),         // incoming: dropped
            (Wa, "INStartCallIntent", "StartCall", 1, 0, T0),                           // different intent: its own row
            ("com.apple.Music", "INPlayMediaIntent", "PlayMedia", 0, 1, T0),            // no direction: kept
            ("com.apple.mobiletimer", "MTUpdateAlarmIntent", "", 0, 0, T0));
        var log = new FootprintLog();
        var f = (await MacExecutionUsageCollector.ReadKnowledgeCAsync(conn, "macos.artifacts", CancellationToken.None, log)).ToList();
        var rows = Sub(f, "App Intents");
        Assert.Equal(6, rows.Count);
        var burst = Assert.Single(rows, r => r.Fields["bundle_id"] == Wa && r.Fields["intent"] == "Messages" && r.Fields["record_count"] == "3");
        using (var times = System.Text.Json.JsonDocument.Parse(burst.Fields["raw_times"]!)) Assert.Equal(3, times.RootElement.GetArrayLength());
        Assert.Equal(T0.AddSeconds(299).ToString("O"), burst.Fields["last_time_utc"]);
        Assert.Single(rows, r => r.Fields["bundle_id"] == Wa && r.Fields["intent"] == "Messages" && r.Fields["record_count"] == "1");
        Assert.Equal(9 - 1, rows.Sum(r => int.Parse(r.Fields["record_count"]!)));   // every non-incoming donation survives in a row
        Assert.Contains(rows, r => r.Fields["intent"] == "Alarm");
        Assert.Contains(rows, r => r.Fields["intent"] == "Media" && r.Fields["direction"] == "Unspecified by the app");
        var line = Assert.Single(log.Snapshot(), e => e.Detail.Contains("incoming donation(s) dropped")).Detail;
        Assert.Contains($"1 incoming donation(s) dropped", line);
        Assert.Contains($"{Wa} (1)", line);
    }

    [Fact]
    public async Task Overlapping_and_nested_records_count_once_and_no_hourly_cell_passes_an_hour()
    {
        var (f, _) = await Read(new[] { U(Brave, T0, 3600), U(Brave, T0.AddSeconds(60), 1800), U(Brave, T0.AddSeconds(3000), 1200) });
        Assert.Equal("4200", Assert.Single(Sub(f, "App Usage")).Fields["focused_seconds"]);   // union 10:00-11:10, not the 6,600 s sum
        var day = Assert.Single(Sub(f, "App Usage Day"));
        using var hourly = System.Text.Json.JsonDocument.Parse(day.Fields["hourly_seconds"]!);
        Assert.All(hourly.RootElement.GetProperty(Brave).EnumerateArray(), c => Assert.InRange(c.GetInt64(), 0, 3600));
        Assert.Equal("4200", day.Fields["total_seconds"]);
    }

    [Fact]
    public async Task Excluded_streams_never_eat_the_row_cap_and_person_act_streams_are_named()
    {
        await using var conn = await Db(new[] { U(Brave, T0, 60), new R("/app/webUsage", "example.com", T0, 30) });
        using (var c = conn.CreateCommand())
        {
            // 100,000 newer sync rows: before the fix they filled the LIMIT and the older /app/usage row was never read.
            c.CommandText = $"WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n LIMIT 100000) " +
                            $"INSERT INTO ZOBJECT SELECT '/knowledge-sync-addition-window/A', 'x', {Core(T0.AddDays(1))} + i, {Core(T0.AddDays(1))} + i + 1, 0, NULL FROM n;";
            await c.ExecuteNonQueryAsync();
        }
        var log = new FootprintLog();
        var facts = (await MacExecutionUsageCollector.ReadKnowledgeCAsync(conn, "macos.artifacts", CancellationToken.None, log)).ToList();

        Assert.Single(Sub(facts, "App Usage"));
        var line = Assert.Single(log.Snapshot(), e => e.Detail.Contains("Streams not read")).Detail;
        Assert.Contains($"/knowledge-sync-* ({100000:N0})", line);
        Assert.Contains("/app/webUsage record a person's act", line);
        Assert.DoesNotContain("TRUNCATED", line);
    }

    [Fact]
    public void Category_prefers_the_apps_own_plist_then_the_browser_terminal_table()
    {
        var root = Directory.CreateTempSubdirectory("fs-cat").FullName;
        try
        {
            var contents = Directory.CreateDirectory(Path.Combine(root, "Dev.app", "Contents")).FullName;
            File.WriteAllText(Path.Combine(contents, "Info.plist"),
                "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.acme.dev</string>" +
                "<key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string></dict></plist>");
            var declared = MacExecutionUsageCollector.DeclaredCategories(new[] { root });
            Assert.Equal(("Developer", "app-declared"), BundleIdNames.Category("com.acme.dev", declared["com.acme.dev"]));
        }
        finally { Directory.Delete(root, true); }
        Assert.Equal(("Browsers", "Built-in category list"), BundleIdNames.Category(Brave, null));
        Assert.Equal(("Developer", "Built-in category list"), BundleIdNames.Category("com.apple.Terminal", "public.app-category.utilities"));
        Assert.Equal(("Other", "none"), BundleIdNames.Category("com.x.y", null));
    }

    [Fact]
    public void Correlation_projects_App_Usage_as_a_range_and_every_new_sub_artifact_is_covered()
    {
        Assert.Equal(CorrelationTable.Coverage.Projected, CorrelationTable.StatusOf("App Usage"));
        Assert.Equal(CorrelationTable.Coverage.Projected, CorrelationTable.StatusOf("App Intents"));
        Assert.Equal(CorrelationTable.Coverage.NotAnAct, CorrelationTable.StatusOf("App Usage Day"));
    }

    // ---- Off-hours analyzer, fed by the REAL collector output (the regression: it filtered a removed field and found zero) ----

    private static Task<IReadOnlyList<Fact>> Analyze(List<Fact> facts, FootprintLog log) =>
        new OsArtifactRiskAnalyzer().AnalyzeAsync(new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = log }, CancellationToken.None);

    [Fact]
    public async Task Off_hours_rule_evaluates_sittings_produced_by_the_collector()
    {
        var rows = new List<R>();
        for (var d = 0; d < 30; d++)
            for (var h = 9; h <= 17; h++)
                rows.Add(U(Code, new DateTimeOffset(2026, 9, 1, h, 0, 0, TimeSpan.Zero).AddDays(d), 1200));   // 270 sittings
        rows.Add(U("com.apple.Terminal", new DateTimeOffset(2026, 9, 20, 3, 0, 0, TimeSpan.Zero), 1800));
        var (facts, _) = await Read(rows);
        Assert.True(Sub(facts, "App Usage").Count >= OsArtifactRiskAnalyzer.MinimumSessionsForBaseline);

        var log = new FootprintLog();
        var findings = await Analyze(facts, log);
        var hit = Assert.Single(findings, f => f.SubArtifact == "Unusual-Hours Activity");
        Assert.Equal("03:00", hit.Fields["local_hour"]);
    }

    [Fact]
    public async Task Off_hours_rule_writes_a_footprint_line_even_with_zero_sittings()
    {
        var log = new FootprintLog();
        await Analyze(new List<Fact>(), log);
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("Off-hours activity: not assessed"));
    }

    [Fact]
    public void App_history_folds_updates_and_lists_only_apps_that_are_gone()
    {
        static Dictionary<string, object?> Row(string name, string id, string version, int day) => new()
            { ["displayName"] = name, ["displayVersion"] = version, ["date"] = new DateTimeOffset(2026, 1, day, 0, 0, 0, TimeSpan.Zero), ["packageIdentifiers"] = new List<object?> { id } };
        var installed = Assert.Single(MacAppHistoryCollector.FromHistory("m", new List<object?> { Row("Zoom", "us.zoom.pkg", "1", 2), Row("Zoom", "us.zoom.pkg", "2", 9), Row("iMovie", "com.apple.pkg.iMovie", "1", 3) }));
        Assert.Equal(("2", "2"), (installed.Fields["install_count"], installed.Fields["version"]));
        Assert.StartsWith("2026-01-02", installed.Fields["first_installed_utc"]);

        var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { Brave };
        var gone = Assert.Single(MacAppHistoryCollector.Missing("m", new (string, string?, string)[]
            { (Brave, "2026-01-01", "App Usage"), (Brave + ".helper", null, "App Usage"), ("com.apple.finder", null, "App Usage"), ("org.gone.app", "2026-01-03", "App Usage"), ("org.gone.app", "2026-01-05", "Saved Application State") }, present));
        Assert.Equal(("org.gone.app", "2026-01-05", "No longer found"), (gone.Fields["package_id"], gone.Fields["last_used_utc"], gone.Fields["action"]));
    }
}
