using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Mobile.Ios;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Phase 5 STIX indicator matcher: synthetic bundle only, no real case data.</summary>
public sealed class PhoneIndicatorTests
{
    private const string Bundle = """
    {"type":"bundle","id":"bundle--1","objects":[
      {"type":"malware","id":"malware--1","name":"TestSpy"},
      {"type":"indicator","id":"indicator--p","pattern_type":"stix","pattern":"[process:name = 'badproc']"},
      {"type":"indicator","id":"indicator--d","pattern_type":"stix","pattern":"[domain-name:value = 'evil.example']"},
      {"type":"indicator","id":"indicator--a","pattern_type":"stix","pattern":"[app:id = 'com.evil.app']"},
      {"type":"indicator","id":"indicator--o","pattern_type":"stix","pattern":"[process:name = 'orone' OR process:name = 'ortwo']"},
      {"type":"indicator","id":"indicator--u","pattern_type":"stix","pattern":"[file:name = 'x' AND file:size = 5]"},
      {"type":"indicator","id":"indicator--m","pattern_type":"stix"},
      {"type":"indicator","id":"indicator--f1","pattern_type":"stix","pattern":"[file:path = '/var/db/implant/']"},
      {"type":"indicator","id":"indicator--f2","pattern_type":"stix","pattern":"[file:path = '/var/tmp/evil.bin']"},
      {"type":"indicator","id":"indicator--s","pattern_type":"stix","pattern":"[app:id = 'com.stalker.app']"},
      {"type":"indicator","id":"indicator--c","pattern_type":"stix","pattern":"[configuration-profile:id = 'com.evil.profile']"},
      "not an object",
      {"type":"relationship","id":"relationship--1","relationship_type":"indicates","source_ref":"indicator--p","target_ref":"malware--1"},
      {"type":"relationship","id":"relationship--2","relationship_type":"indicates","source_ref":"indicator--d","target_ref":"malware--1"}
    ]}
    """;

    private static Fact Phone(string sub, params (string, string)[] f) =>
        new("mobile.ios.sysdiagnose", sub, FactClassification.SystemContextMetric, f.ToDictionary(x => x.Item1, x => (string?)x.Item2));

    private static async Task<(IReadOnlyList<Fact> Findings, string Log)> Run(string? bundle, params Fact[] facts)
    {
        using var t = new TempDirectory();
        if (bundle is not null)
        {
            var dir = Path.Combine(t.Path, "mobile", "indicators");
            Directory.CreateDirectory(dir);
            File.WriteAllText(Path.Combine(dir, "test.stix2"), bundle);
        }
        return await RunIn(t.Path, facts);
    }

    private static async Task<(IReadOnlyList<Fact> Findings, string Log)> RunMulti(Dictionary<string, byte[]> files, string? stalkerYaml, params Fact[] facts)
    {
        using var t = new TempDirectory();
        var dir = Path.Combine(t.Path, "mobile", "indicators");
        Directory.CreateDirectory(dir);
        foreach (var (n, b) in files) File.WriteAllBytes(Path.Combine(dir, n), b);
        if (stalkerYaml is not null) File.WriteAllText(Path.Combine(t.Path, "mobile", "stalkerware-ioc.yaml"), stalkerYaml);
        return await RunIn(t.Path, facts);
    }

    private static async Task<(IReadOnlyList<Fact> Findings, string Log)> RunIn(string sidecar, Fact[] facts)
    {
        var log = new FootprintLog();
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = log, SidecarBaseDirectory = sidecar };
        var f = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        return (f, string.Join("\n", log.Snapshot().Select(e => e.Detail)));
    }

    [Fact]
    public async Task Running_process_is_CriticalIoc_and_historic_matches_are_High_with_malware_and_file_named()
    {
        var (f, _) = await Run(Bundle,
            Phone("Running Processes", ("process", "badproc")),
            Phone("Crash Logs", ("process", "badproc")),
            Phone("Installed Applications", ("package", "com.evil.app")));
        var hits = f.Where(x => x.SubArtifact == PhoneIndicators.HitSubArtifact).ToList();
        Assert.Equal(3, hits.Count);
        Assert.Equal(Severity.CriticalIoc, hits.Single(h => h.Fields["sourceSubArtifact"] == "Running Processes").Severity);
        Assert.All(hits.Where(h => h.Fields["sourceSubArtifact"] != "Running Processes"), h => Assert.Equal(Severity.High, h.Severity));
        var p = hits.First(h => h.Fields["matchedValue"] == "badproc");
        Assert.Equal("TestSpy", p.Fields["malwareName"]);
        Assert.Equal("test.stix2", p.Fields["indicatorFile"]);
        Assert.Equal("process:name", p.Fields["indicatorType"]);
        Assert.Equal("process", p.Fields["fieldName"]);
    }

    [Fact]
    public async Task Domain_indicator_matches_subdomains_and_urls_but_not_a_lookalike()
    {
        var (f, _) = await Run(Bundle,
            Phone("Browsing History", ("url", "https://a.b.evil.example/x?y=1")),
            Phone("Messages", ("body", "see http://EVIL.example/p now")),
            Phone("Browsing History", ("url", "https://notevil.example/")),
            Phone("Browsing History", ("url", "https://evil.example.org/")));
        Assert.Equal(2, f.Count(x => x.SubArtifact == PhoneIndicators.HitSubArtifact));
    }

    [Fact]
    public async Task Or_pattern_contributes_each_comparison()
    {
        var (f, _) = await Run(Bundle, Phone("Crash Logs", ("process", "ortwo")));
        Assert.Single(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
    }

    [Fact]
    public async Task Unsupported_and_malformed_objects_are_counted_and_disclosed_never_thrown()
    {
        var (_, log) = await Run(Bundle, Phone("Crash Logs", ("process", "x")));
        Assert.Contains("1 unsupported patterns", log);
        Assert.Contains("2 malformed objects rejected", log);
        Assert.Contains("sha256=", log);
        Assert.Contains("process:name=3", log);
    }

    [Fact]
    public async Task Oversized_bundle_is_not_read_and_is_disclosed()
    {
        using var t = new TempDirectory();
        var dir = Path.Combine(t.Path, "mobile", "indicators");
        Directory.CreateDirectory(dir);
        using (var fs = File.Create(Path.Combine(dir, "big.stix2"))) fs.SetLength(PhoneIndicators.MaxFileBytes + 1);
        var (f, log) = await RunIn(t.Path, new[] { Phone("Crash Logs", ("process", "badproc")) });
        Assert.DoesNotContain(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
        Assert.Contains("over the 64 MB limit and was not read", log);
        Assert.Contains("The compromise check did not run", log);
    }

    [Fact]
    public async Task No_files_says_not_run_and_no_hits_says_none_found_without_claiming_clean()
    {
        var (_, none) = await Run(null, Phone("Crash Logs", ("process", "badproc")));
        Assert.Contains("No indicator files supplied. The compromise check did not run", none);
        var (_, zero) = await Run(Bundle, Phone("Crash Logs", ("process", "fine")), Phone("Crash Logs", ("process", "fine2")));
        Assert.Contains("No known indicators found (", zero);
        Assert.Contains("indicators from 1 files checked against 2 artefacts)", zero);
        Assert.DoesNotContain("not compromised", zero, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("clean", zero.Split('\n').Single(l => l.Contains("No known indicators found")), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Unusual_path_heuristic_is_one_Medium_per_distinct_path_with_the_delay_count_and_skips_no_path_clients()
    {
        Fact Row(string t) => Phone("Shutdown Delays", ("timestamp_utc", t), ("unusual_paths", "/private/var/tmp/odd; weirdname"), ("risk_indicator", "Unusual path"));
        var (f, _) = await Run(Bundle, Row("2026-09-01T00:00:00Z"), Row("2026-09-02T00:00:00Z"), Row("2026-09-03T00:00:00Z"));
        var m = Assert.Single(f, x => x.SubArtifact == PhoneIndicators.HeuristicSubArtifact);
        Assert.Equal(Severity.Medium, m.Severity);
        Assert.Equal(("/private/var/tmp/odd", "3", "2026-09-01T00:00:00Z", "2026-09-03T00:00:00Z"), (m.Fields["path"], m.Fields["delay_count"], m.Fields["first_seen_utc"], m.Fields["last_seen_utc"]));
        var (g, _) = await Run(Bundle, Phone("Shutdown Delays", ("unusual_paths", "/private/var/tmp/badproc"), ("lingering_processes", "badproc")));
        Assert.DoesNotContain(g, x => x.SubArtifact == PhoneIndicators.HeuristicSubArtifact);
        Assert.Equal(Severity.High, Assert.Single(g, x => x.SubArtifact == PhoneIndicators.HitSubArtifact).Severity);
    }

    [Fact]
    public async Task File_paths_match_across_var_and_private_var_and_a_trailing_slash_indicator_is_a_directory_prefix()
    {
        var (f, _) = await Run(Bundle,
            Phone("Running Processes", ("process_name", "x1"), ("image_path", "/private/var/tmp/evil.bin")),
            Phone("Running Processes", ("process_name", "x2"), ("image_path", "/private/var/db/implant/deep/runner")),
            Phone("Running Processes", ("process_name", "x3"), ("image_path", "/private/var/db/implantx/runner")));
        var hit = f.Where(x => x.SubArtifact == PhoneIndicators.HitSubArtifact).Select(h => h.Fields["matchedValue"]).OrderBy(x => x, StringComparer.Ordinal).ToList();
        Assert.Equal(new[] { "/private/var/db/implant/", "/private/var/tmp/evil.bin" }, hit);
    }

    [Fact]
    public async Task A_utf8_bom_is_tolerated_and_an_unreadable_file_is_counted_in_every_summary_branch()
    {
        var bom = new byte[] { 0xEF, 0xBB, 0xBF }.Concat(System.Text.Encoding.UTF8.GetBytes(Bundle)).ToArray();
        var files = new Dictionary<string, byte[]> { ["bom.stix2"] = bom, ["broken.json"] = System.Text.Encoding.UTF8.GetBytes("{not json") };
        var (f, log) = await RunMulti(files, null, Phone("Crash Logs", ("process", "badproc")), Phone("Crash Logs", ("process", "fine")));
        Assert.Single(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
        Assert.Contains("known-indicator matches", log);
        Assert.Contains("1 indicator files were not read", log);
        var (_, none) = await RunMulti(new() { ["broken.json"] = System.Text.Encoding.UTF8.GetBytes("{not json") }, null, Phone("Crash Logs", ("process", "x")));
        Assert.Contains("0 usable indicators. The compromise check did not run. 1 indicator files were not read", none);
        var (_, zero) = await RunMulti(new() { ["bom.stix2"] = bom, ["broken.json"] = System.Text.Encoding.UTF8.GetBytes("{") }, null, Phone("Crash Logs", ("process", "fine")));
        Assert.Contains("No known indicators found (", zero);
        Assert.Contains("1 indicator files were not read", zero);
    }

    [Fact]
    public async Task Coverage_is_disclosed_per_type_and_an_android_property_is_never_matched()
    {
        const string props = """{"type":"bundle","id":"bundle--2","objects":[{"type":"indicator","id":"indicator--x","pattern_type":"stix","pattern":"[android-property:name = 'ro.evil.flag']"}]}""";
        var (f, log) = await RunMulti(new() { ["p.stix2"] = System.Text.Encoding.UTF8.GetBytes(props) }, null, Phone("Device", ("ro.evil.flag", "1"), ("model", "ro.evil.flag")));
        Assert.DoesNotContain(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
        Assert.Contains("Property x1 -> loaded, but no collected field carries it", log);
    }

    [Fact]
    public async Task A_stix_package_hit_suppresses_the_duplicate_stalkerware_list_finding_and_discloses_it()
    {
        const string yaml = "- name: SpyCo\n  type: stalkerware\n  packages:\n  - com.stalker.app\n  - com.other.app\n";
        var (f, log) = await RunMulti(new() { ["t.stix2"] = System.Text.Encoding.UTF8.GetBytes(Bundle) }, yaml.Replace("\\n", "\n"),
            new Fact("mobile.android", "Installed Applications", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["package"] = "com.stalker.app" }),
            new Fact("mobile.android", "Installed Applications", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["package"] = "com.other.app" }));
        Assert.Single(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
        Assert.Single(f, x => x.SubArtifact == "Known Stalkerware Package" && x.Fields["package"] == "com.other.app");
        Assert.DoesNotContain(f, x => x.SubArtifact == "Known Stalkerware Package" && x.Fields["package"] == "com.stalker.app");
        Assert.Contains("1 package matches were not reported again", log);
    }

    [Fact]
    public async Task Two_feeds_naming_the_same_value_keep_both_labels()
    {
        const string other = """{"type":"bundle","id":"bundle--3","objects":[{"type":"malware","id":"malware--9","name":"OtherSpy"},{"type":"indicator","id":"indicator--z","pattern_type":"stix","pattern":"[process:name = 'badproc']"},{"type":"relationship","id":"relationship--9","source_ref":"indicator--z","target_ref":"malware--9"}]}""";
        var (f, _) = await RunMulti(new() { ["a.stix2"] = System.Text.Encoding.UTF8.GetBytes(Bundle), ["b.stix2"] = System.Text.Encoding.UTF8.GetBytes(other) }, null, Phone("Crash Logs", ("process", "badproc")));
        var hit = Assert.Single(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
        Assert.Equal("TestSpy; OtherSpy", hit.Fields["malwareName"]);
        Assert.Equal("a.stix2; b.stix2", hit.Fields["indicatorFile"]);
    }

    [Fact]
    public void The_rescue_key_field_name_lives_in_Core()
    {
        Assert.Equal("rescue_key", ScanRunner.RescueKeyField);
    }

    private static string Powerlog(string path)
    {
        using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "CREATE TABLE PLProcessMonitorAgent_EventForward_ProcessID (ID INTEGER PRIMARY KEY, timestamp REAL, BundleID TEXT, ProcessName TEXT);" +
            "INSERT INTO PLProcessMonitorAgent_EventForward_ProcessID (timestamp, BundleID, ProcessName) VALUES (1790000100, NULL, 'badproc'), (1790000200, 'com.apple.fake', 'daemonx'), (1790000300, 'com.foo.app', 'Foo'), (1790000400, NULL, 'quietd')";
        cmd.ExecuteNonQuery();
        return path;
    }

    private static List<Fact> PowerlogRows(TempDirectory t) =>
        IosParsers.ProcessActivity("mobile.ios.sysdiagnose", Powerlog(Path.Combine(t.Path, "p.PLSQL")), "p.PLSQL", new HashSet<string>(), new HashSet<string>(), new List<string>(), CancellationToken.None, out _, out _);

    [Fact]
    public async Task Facts_from_the_real_sysdiagnose_parsers_are_matched_so_a_field_rename_breaks_this_test()
    {
        using var t = new TempDirectory();
        const string kernel = "/kernel/C8FBE89B-DD4F-3FC4-8354-D5E703C6AE77";
        var shutdown = IosParsers.ShutdownDelays("mobile.ios.sysdiagnose", new[] { ("shutdown.log", (IEnumerable<string>)
            $"After 1.10s, these clients are still here:\n\t\tremaining client pid: 11 (/private/var/db/stage/badproc)\n\t\tremaining client pid: 0 ({kernel})\nSIGTERM: [1790000000] All buffers flushed\n".Split('\n')) });
        const string ps = "USER               UID PRSNA   PID  PPID        F  %CPU %MEM PRI NI      VSZ    RSS WCHAN    TT  STAT STARTED      TIME COMMAND\n" +
            "mobile             501   200   413     1  4004004   0.0  0.0   0  0        0      0 -        ??  ?s   Fri01PM   0:02.00 /private/var/db/My Tool/badproc (System)\n";
        var running = IosParsers.RunningProcesses("mobile.ios.sysdiagnose", ps.Split('\n'), "ps.txt").Rows;
        var activity = PowerlogRows(t);
        var (f, _) = await Run(Bundle, shutdown.Concat(running).Concat(activity).ToArray());
        var hits = f.Where(x => x.SubArtifact == PhoneIndicators.HitSubArtifact).ToDictionary(x => x.Fields["sourceSubArtifact"]!);
        Assert.Equal(Severity.High, hits["Shutdown Delays"].Severity);
        Assert.Equal(Severity.CriticalIoc, hits["Running Processes"].Severity);
        Assert.Equal(Severity.High, hits["Process Activity"].Severity);
        Assert.Equal(3, hits.Count);
        Assert.DoesNotContain(f, x => x.SubArtifact == PhoneIndicators.HeuristicSubArtifact); // the unusual path is explained by the indicator
    }

    [Fact]
    public async Task Process_Activity_is_stamped_only_by_runs_at_stock_path_never_by_a_declared_bundle_id()
    {
        using var t = new TempDirectory();
        Fact Flag(Fact r, string v) => r with { Fields = new Dictionary<string, string?>(r.Fields) { ["runs_at_stock_path"] = v } };
        var rows = PowerlogRows(t).Select(r => r.Fields["process_name"] switch { "badproc" => Flag(r, "true"), "daemonx" => Flag(r, "true"), "quietd" => Flag(r, "false"), _ => r }).ToList();
        rows.Add(Phone("Process Activity", ("process_name", "Mappit"), ("bundle_id", "com.apple.Mappit.SnapshotService")));   // a spoofed Apple bundle id and no stock path
        var sidecar = Path.Combine(t.Path, "sc");
        Directory.CreateDirectory(Path.Combine(sidecar, "mobile", "indicators"));
        File.WriteAllText(Path.Combine(sidecar, "mobile", "indicators", "test.stix2"), Bundle);
        var log = new FootprintLog();
        var stamped = NoiseClassifier.Classify(rows, HostOs.MacOS, null, sidecar, log);
        Assert.Equal(new[] { "badproc", "daemonx" }, stamped.Where(r => r.Fields.ContainsKey("noise_class")).Select(r => r.Fields["process_name"]!).OrderBy(x => x, StringComparer.Ordinal));
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("2 iPhone Process Activity rows"));
        var ctx = new AnalysisContext { Facts = stamped, Progress = new ProgressBroadcaster(), Footprint = log, SidecarBaseDirectory = sidecar };
        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        var kept = ScanRunner.DropSystemNoise(stamped.Concat(findings).ToList(), log);
        var names = kept.Where(k => k.SubArtifact == "Process Activity").Select(k => k.Fields["process_name"]!).OrderBy(x => x, StringComparer.Ordinal).ToList();
        Assert.Equal(new[] { "Foo", "Mappit", "badproc", "quietd" }, names);   // daemonx dropped; badproc kept by its hit
        Assert.Contains(kept, k => k.SubArtifact == PhoneIndicators.HitSubArtifact && k.Severity == Severity.High);
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("kept by the process-name key"));
    }

    [Fact]
    public async Task Configuration_profile_indicator_matches_mdm_profile_ids_at_High()
    {
        var (f, _) = await Run(Bundle, Phone("Device", ("mdm_profile_ids", "com.ok.profile; COM.evil.profile")), Phone("Device", ("mdm_profile_ids", "com.ok.profile")));
        var hit = Assert.Single(f, x => x.SubArtifact == PhoneIndicators.HitSubArtifact);
        Assert.Equal(Severity.High, hit.Severity);
        Assert.Equal("configuration-profile:id", hit.Fields["indicatorType"]);
    }

    [Fact]
    public async Task Only_stock_path_class_running_processes_are_stamped_and_a_hit_keeps_its_row_at_CriticalIoc()
    {
        using var t = new TempDirectory();
        Fact Ps(string name, string cls) => Phone("Running Processes", ("process_name", name), ("path_class", cls));
        var rows = new[] { Ps("badproc", "stock"), Ps("launchd", "stock"), Ps("a", "unusual"), Ps("b", "no path"), Ps("c", "third-party app"), Ps("d", "jailbreak") };
        var sidecar = Path.Combine(t.Path, "sc");
        Directory.CreateDirectory(Path.Combine(sidecar, "mobile", "indicators"));
        File.WriteAllText(Path.Combine(sidecar, "mobile", "indicators", "test.stix2"), Bundle);
        var log = new FootprintLog();
        var stamped = NoiseClassifier.Classify(rows, HostOs.MacOS, null, sidecar, log);
        Assert.Equal(new[] { "badproc", "launchd" }, stamped.Where(r => r.Fields.ContainsKey("noise_class")).Select(r => r.Fields["process_name"]!).OrderBy(x => x, StringComparer.Ordinal));
        Assert.All(stamped.Where(r => r.Fields.ContainsKey("noise_class")), r => Assert.Equal("phone-stock-binary", r.Fields["noise_class"]));
        var ctx = new AnalysisContext { Facts = stamped, Progress = new ProgressBroadcaster(), Footprint = log, SidecarBaseDirectory = sidecar };
        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        var kept = ScanRunner.DropSystemNoise(stamped.Concat(findings).ToList(), log);
        var names = kept.Where(k => k.SubArtifact == "Running Processes").Select(k => k.Fields["process_name"]!).OrderBy(x => x, StringComparer.Ordinal).ToList();
        Assert.Equal(new[] { "a", "b", "badproc", "c", "d" }, names);
        Assert.Equal(Severity.CriticalIoc, Assert.Single(kept, k => k.SubArtifact == PhoneIndicators.HitSubArtifact).Severity);
    }
}
