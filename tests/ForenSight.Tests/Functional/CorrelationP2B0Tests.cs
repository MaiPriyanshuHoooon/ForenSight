using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>P2 batch 0: the version-quad and record-range PII false positives, the sidecar disclosure line, and list-only PII on program metadata.</summary>
public sealed class CorrelationP2B0Tests
{
    private const string Exe = @"C:\Program Files\Vendor\app.exe";
    private const string NoDict = "Correlation: no encryptor-process dictionary was supplied; built-in names only.";

    // ---- A.a ----
    [Theory]
    [InlineData("file_version")] [InlineData("display_version")] [InlineData("Product_Version")] [InlineData("target_os_version")]
    public void A_version_field_never_yields_an_ip_address(string field) =>
        Assert.DoesNotContain(PiiEngine.FindMatches(field, "155.0.1.231"), h => h.Kind == PiiKind.IpAddress);

    [Theory]
    [InlineData("title", "connect to 155.0.1.231")]
    [InlineData("command", "http://45.93.20.61:5466/api/h")]
    public void An_address_in_a_field_a_person_wrote_is_still_found(string field, string value) =>
        Assert.Contains(PiiEngine.FindMatches(field, value), h => h.Kind == PiiKind.IpAddress);

    [Fact]
    public async Task Amcache_file_version_quad_produces_no_pii_hit()
    {
        var facts = new List<Fact> { Art("Amcache", ("path", Exe), ("file_version", "155.0.1.231")) };
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" };
        var res = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        Assert.DoesNotContain(res, f => f.SubArtifact == "PII Hit");
    }

    // ---- A.b ----
    [Theory]
    [InlineData("record_number_range")] [InlineData("pf_file")]
    public void Provenance_and_bookkeeping_fields_are_exempt(string field) =>
        Assert.Contains(field, KeywordHashAnalyzerModule.PiiExemptFieldNamesForTest);

    [Fact]
    public async Task A_pii_value_in_non_system_files_sample_is_reported_again()
    {
        Assert.DoesNotContain("non_system_files_sample", KeywordHashAnalyzerModule.PiiExemptFieldNamesForTest);
        var res = await Analyze(new List<Fact> { Art("Prefetch", ("executable", "APP.EXE"), ("non_system_files_sample", "C:\\Users\\x\\notes.txt contact bob@example.org card 4111111111111111")) });
        Assert.Contains(res, f => f.SubArtifact == "PII Hit" && f.Fields["fieldName"] == "non_system_files_sample");
    }

    [Fact]
    public async Task A_record_number_range_gives_no_pii_hit_but_an_operator_regex_still_matches_it()
    {
        const string range = "1234567890-1234567999";
        var facts = new List<Fact> { Mod("windows.mfttimeline", "File Activity Timeline", ("record_number_range", range)) };
        var fp = new FootprintLog();
        var plain = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = fp, SidecarBaseDirectory = "/nonexistent-sidecar" };
        var res = await new KeywordHashAnalyzerModule().AnalyzeAsync(plain, CancellationToken.None);
        Assert.DoesNotContain(res, f => f.SubArtifact == "PII Hit");
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("software-provenance or bookkeeping") && e.Detail.Contains("skipped 1 ") && e.Detail.Contains("record_number_range=1"));

        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords-regex"));
        File.WriteAllText(Path.Combine(sidecar.Path, "keywords-regex", "ranges.txt"), @"\d{10}-\d{10}" + "\n");
        var op = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar.Path };
        var hits = await new KeywordHashAnalyzerModule().AnalyzeAsync(op, CancellationToken.None);
        Assert.Contains(hits, f => f.SubArtifact == "Regex Hit");
    }

    [Fact]
    public async Task The_version_ipv4_skip_is_counted_and_the_line_prints_even_at_zero()
    {
        async Task<string> Line(params Fact[] facts)
        {
            var fp = new FootprintLog();
            await new KeywordHashAnalyzerModule().AnalyzeAsync(new AnalysisContext { Facts = facts.ToList(), Progress = new ProgressBroadcaster(), Footprint = fp, SidecarBaseDirectory = "/nonexistent-sidecar" }, CancellationToken.None);
            return fp.Snapshot().Single(e => e.Detail.Contains("IPv4-shaped values in version fields")).Detail;
        }
        Assert.Contains(" 1 IPv4-shaped values in version fields were not reported as IP addresses.", await Line(Art("Amcache", ("path", Exe), ("file_version", "155.0.1.231"))));
        Assert.Contains(" 0 IPv4-shaped values in version fields were not reported as IP addresses.", await Line(Art("Amcache", ("path", Exe), ("file_version", "1.2.3"))));
    }

    [Fact]
    public void The_list_only_line_prints_with_zero_when_nothing_matched()
    {
        var fp = new FootprintLog();
        Run(DropChain("a.exe"), fp);
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("0 personal-data matches on program metadata were listed and not linked"));
    }

    // ---- A.c ----
    private static int NoDictLines(FootprintLog fp) => fp.Snapshot().Count(e => e.ModuleId == Corr && e.Detail == NoDict);

    [Fact]
    public void An_empty_sidecar_writes_the_built_in_names_only_line()
    {
        using var sidecar = new TempDirectory();
        var fp = new FootprintLog();
        Run(DropChain("a.exe"), fp, sidecar.Path);
        Assert.Equal(1, NoDictLines(fp));
    }

    [Fact]
    public void A_loaded_dictionary_writes_its_own_line_and_not_the_new_one()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "encryption"));
        File.WriteAllText(Path.Combine(sidecar.Path, "encryption", "encryptor-processes.txt"), "crypt\n");
        var fp = new FootprintLog();
        Run(DropChain("a.exe"), fp, sidecar.Path);
        Assert.Equal(0, NoDictLines(fp));
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("encryptor-processes.txt"));
    }

    [Fact]
    public void An_over_cap_dictionary_keeps_its_existing_line_only()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "encryption"));
        File.WriteAllText(Path.Combine(sidecar.Path, "encryption", "encryptor-processes.txt"), new string('x', 1024 * 1024 + 10));
        var fp = new FootprintLog();
        Run(DropChain("a.exe"), fp, sidecar.Path);
        Assert.Equal(0, NoDictLines(fp));
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("exceeded the 1 MB"));
    }

    // ---- A.d ----
    private static Fact Pii(string source, string path = Exe) =>
        Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", path), ("sourceSubArtifact", source), ("matchedValue", "155.0.1.231"), ("matchKind", "pii:IpAddress"));

    private static List<Fact> Laptop(Fact pii) => new()
    {
        pii,
        Bam(Dom + "-1001", "2026-10-02T09:00:00Z", Exe),
        Mod("crossplatform.browser", "Downloads", ("target_path", Exe), ("start_utc", "2026-10-02T08:00:00Z"), ("source_url", "https://example.test/f")),
        Art("Run Keys", ("name", "Updater"), ("hive", "HKCU"), ("executable", Exe), ("command", Exe)),
    };

    [Theory]
    [InlineData("Amcache")] [InlineData("Shimcache")] [InlineData("Prefetch")] [InlineData("Installed Applications")] [InlineData("Binary Integrity")]
    public void A_pii_hit_on_program_metadata_seeds_no_chain_and_is_listed_unlinked(string source)
    {
        var fp = new FootprintLog();
        var all = Run(Laptop(Pii(source)), fp);
        Assert.Empty(Findings(all, "COR-CHAIN-01"));
        Assert.Empty(Findings(all, "COR-SIGNALS-01"));
        Assert.Single(Findings(all, "COR-UNLINKED-01"));
        Assert.Contains(fp.Snapshot(), e => e.ModuleId == Corr && e.Detail.Contains("1 personal-data matches on program metadata were listed and not linked"));
    }

    [Fact]
    public void A_pii_hit_from_a_user_document_still_seeds_a_chain() =>
        Assert.Single(Findings(Run(Laptop(Pii("Notes"))), "COR-CHAIN-01"));

    [Fact]
    public void An_address_in_a_run_key_command_still_seeds_a_chain() =>
        Assert.Single(Findings(Run(Laptop(Pii("Run Keys"))), "COR-CHAIN-01"));

    [Fact]
    public void A_pii_hit_in_an_uninstall_string_still_seeds_a_chain()
    {
        var pii = Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", Exe), ("sourceSubArtifact", "Installed Applications"),
            ("fieldName", "uninstall_string"), ("matchedValue", "155.0.1.231"), ("matchKind", "pii:IpAddress"));
        Assert.Single(Findings(Run(Laptop(pii)), "COR-CHAIN-01"));
    }

    private static Fact PiiIn(string source, string field) =>
        Finding("analyzers.keywordhash", "PII Hit", Severity.Medium, ("path", Exe), ("sourceSubArtifact", source), ("fieldName", field), ("matchedValue", "x"), ("matchKind", "pii:Email"));

    [Theory]
    [InlineData("path")] [InlineData("executable")] [InlineData("raw_entry")]
    public void An_amcache_pii_hit_on_an_object_field_seeds_a_chain(string field) =>
        Assert.Single(Findings(Run(Laptop(PiiIn("Amcache", field))), "COR-CHAIN-01"));

    [Theory]
    [InlineData("publisher")] [InlineData("product_name")] [InlineData("file_version")] [InlineData("non_system_files_sample")]
    public void An_amcache_pii_hit_on_a_metadata_field_stays_list_only(string field)
    {
        var all = Run(Laptop(PiiIn("Amcache", field)));
        Assert.Empty(Findings(all, "COR-CHAIN-01"));
        Assert.Single(Findings(all, "COR-UNLINKED-01"));
    }

    [Fact]
    public void Two_list_only_hits_with_distinct_signals_on_one_path_make_no_signal_group_and_both_are_unlinked()
    {
        const string P = @"C:\Program Files\Vendor	wo.exe";
        Fact H(string module, Severity sev) => Finding(module, "PII Hit", sev, ("path", P), ("sourceSubArtifact", "Amcache"), ("matchedValue", "x"), ("matchKind", "pii:IpAddress"));
        var all = Run(new List<Fact> { H("analyzers.keywordhash", Severity.Medium), H("analyzers.other", Severity.High) });
        Assert.Empty(Findings(all, "COR-SIGNALS-01"));
        Assert.Equal(2, Steps(Findings(all, "COR-UNLINKED-01").Single()).Count);
    }

    // ---- end to end through the real KeywordHash analyzer ----
    private static async Task<IReadOnlyList<Fact>> Analyze(List<Fact> facts) =>
        await new KeywordHashAnalyzerModule().AnalyzeAsync(new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" }, CancellationToken.None);

    private static readonly string[] BookkeepingKinds = { "pii:IpAddress", "pii:Phone", "pii:Passport" };

    [Fact]
    public async Task Version_range_and_prefetch_bookkeeping_fields_yield_no_ip_phone_or_passport_hit()
    {
        var facts = new List<Fact>
        {
            Art("Amcache", ("path", Exe), ("file_version", "155.0.1.231"), ("version", "100.1.7.7")),
            Mod("windows.mfttimeline", "File Activity Timeline", ("record_number_range", "1234567890-1234567999")),
            Art("Prefetch", ("executable", "APP.EXE"), ("pf_file", "APP.EXE-12345678.pf")),
        };
        var res = await Analyze(facts);
        Assert.DoesNotContain(res, f => f.SubArtifact == "PII Hit" && BookkeepingKinds.Contains(f.Fields.GetValueOrDefault("matchKind")));
    }

    [Fact]
    public async Task An_address_in_a_run_key_command_still_produces_a_pii_hit_end_to_end()
    {
        var res = await Analyze(new List<Fact> { Art("Run Keys", ("name", "Updater"), ("hive", "HKCU"), ("command", "http://45.93.20.61:5466/api/h")) });
        Assert.Contains(res, f => f.SubArtifact == "PII Hit" && f.Fields["matchKind"] == "pii:IpAddress");
    }

    // ---- A.d with a named playbook, and determinism ----
    [Fact]
    public void A_list_only_pii_hit_is_never_cited_by_a_playbook_or_any_correlation_finding()
    {
        var facts = AcctChain("svc_backup", 1002, new DateTime(2026, 10, 1, 20, 0, 0, DateTimeKind.Utc));
        facts.AddRange(Laptop(Pii("Amcache", @"C:\Program Files\Vendor\only_listed.exe")).Select(f => f with { Fields = f.Fields.ToDictionary(k => k.Key, k => k.Value is { } v ? v.Replace(Exe, @"C:\Program Files\Vendor\only_listed.exe") : null) }));   // the hit shares its path with a Downloads, BAM and Run Key trail
        var all = Run(facts);
        Assert.NotEmpty(Findings(all, "COR-ACCTABUSE-01"));
        Assert.Empty(Findings(all, "COR-CHAIN-01"));
        Assert.DoesNotContain(Findings(all).Where(f => f.Fields["rule_id"].StartsWith("COR-", StringComparison.Ordinal) && f.Fields["rule_id"] != "COR-UNLINKED-01"),
            f => f.Fields["steps"].Contains("only_listed.exe") || f.Fields["evidence"].Contains("only_listed.exe"));
        Assert.True(string.IsNullOrEmpty(all.Single(f => f.SubArtifact == "PII Hit").Fields.GetValueOrDefault(ReportBudget.FindingRefsField)));   // listed-only: no finding cites it
    }

    [Theory]
    [InlineData(1)] [InlineData(7)] [InlineData(42)] [InlineData(98765)]
    public void A_list_only_pii_hit_keeps_shuffled_output_byte_identical(int seed)
    {
        List<Fact> Input() { var f = Scenario(); f.Add(Pii("Amcache", @"C:\Program Files\Vendor\only_listed.exe")); f.Add(Pii("Prefetch", @"C:\Program Files\Vendor\other_listed.exe")); return f; }
        var baseline = Run(Input());
        var shuffled = Run(Shuffled(Input(), seed));
        Assert.Equal(Dump(baseline), Dump(shuffled));
        Assert.Equal(RefsDump(baseline), RefsDump(shuffled));
    }
}
