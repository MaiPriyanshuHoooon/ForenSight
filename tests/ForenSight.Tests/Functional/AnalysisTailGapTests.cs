using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>6c gap tests: Prepare cancellation/failure parity, batch YARA timeout fallback, timestamp fast path vs operator lists, chunk boundary, digit-run gate.</summary>
[Collection("CarvingSeams")]
public sealed class AnalysisTailGapTests
{
    private static readonly UnixFileMode Exec = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;

    private static (TempDirectory Dir, string Sidecar) Sidecar(string stubBody)
    {
        var dir = new TempDirectory();
        var sidecar = Path.Combine(dir.Path, "sidecar");
        Directory.CreateDirectory(Path.Combine(sidecar, "yara"));
        Directory.CreateDirectory(Path.Combine(sidecar, "yara-rules"));
        Directory.CreateDirectory(Path.Combine(sidecar, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar, "hashsets", "known-bad", "other.txt"), new string('a', 64) + "\n");
        File.WriteAllText(Path.Combine(sidecar, "yara-rules", "rules.yar"), "rule A { condition: false }\n");
        var stub = Path.Combine(sidecar, "yara", "yr");
        File.WriteAllText(stub, stubBody);
        File.SetUnixFileMode(stub, Exec);
        return (dir, sidecar);
    }

    private static List<Fact> Candidates(int n) => Enumerable.Range(0, n).Select(i =>
        new Fact("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = $"/evidence/f{i}.exe", ["size_bytes"] = "10", ["sha256"] = new string((char)('b' + i), 64) })).ToList();

    private sealed class FactsCollector(List<Fact> facts, Func<CancellationToken, Task>? during = null) : ICollectorModule
    {
        public string Id => "crossplatform.filehash";
        public string DisplayName => "Candidate collector";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken ct)
        {
            if (during is not null) await during(ct);
            return facts;
        }
    }

    private static bool Alive(int pid)
    {
        using var p = Process.Start(new ProcessStartInfo("kill") { ArgumentList = { "-0", pid.ToString() }, RedirectStandardError = true, UseShellExecute = false })!;
        p.WaitForExit();
        return p.ExitCode == 0;
    }

    // ---- 1. cancellation while the scan-start compile runs ----
    [Fact]
    public async Task Cancelling_mid_collection_while_the_prepare_compile_runs_kills_the_compiler_and_purges_scratch()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar) = Sidecar("");
        using var _ = dir;
        var pidFile = Path.Combine(dir.Path, "pid.txt");
        File.WriteAllText(Path.Combine(sidecar, "yara", "yr"), $"#!/bin/sh\nif [ \"$1\" = compile ]; then echo $$ > '{pidFile}'; exec sleep 60; fi\nexit 0\n");
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var cts = new CancellationTokenSource();
        var footprint = new FootprintLog();

        var collector = new FactsCollector(Candidates(1), async ct =>
        {
            var clock = Stopwatch.StartNew();
            while (!File.Exists(pidFile) && clock.Elapsed < TimeSpan.FromSeconds(10)) await Task.Delay(20, CancellationToken.None);
            cts.Cancel();
            await Task.Delay(Timeout.Infinite, ct);
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ScanRunner.RunAsync(
            collector, new IAnalyzerModule[] { new KeywordHashAnalyzerModule() }, target.Path, output.Path, labMode: true,
            new ProgressBroadcaster(), footprint, cts.Token, sidecar, licenseGate: UnenforcedLicenseGate.Instance));

        var pid = int.Parse((await File.ReadAllTextAsync(pidFile)).Trim());
        var wait = Stopwatch.StartNew();
        while (Alive(pid) && wait.Elapsed < TimeSpan.FromSeconds(5)) await Task.Delay(50);
        Assert.False(Alive(pid), "yr compile child survived cancellation");
        Assert.Empty(Directory.EnumerateDirectories(output.Path, ".forensight-scratch*", SearchOption.AllDirectories));
        Assert.Empty(Directory.EnumerateFiles(output.Path, "*.yarc", SearchOption.AllDirectories));
        var entries = footprint.Snapshot();
        Assert.Contains(entries, e => e.Detail.Contains("The scan was stopped before it finished"));
        Assert.DoesNotContain(entries, e => e.Detail.Contains("FAILED to delete this run's scratch root"));
        Assert.DoesNotContain(entries, e => e.Detail.Contains("compiled at scan start")); // a killed compile must not claim success
    }

    [Fact]
    public async Task Cancelling_after_the_prepare_compile_finished_leaves_no_compiled_rules_behind()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar) = Sidecar("");
        using var _ = dir;
        var doneFile = Path.Combine(dir.Path, "done.txt");
        File.WriteAllText(Path.Combine(sidecar, "yara", "yr"), $"#!/bin/sh\nif [ \"$1\" = compile ]; then : > \"$3\"; echo x > '{doneFile}'; fi\nexit 0\n");
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var cts = new CancellationTokenSource();
        var footprint = new FootprintLog();
        var collector = new FactsCollector(Candidates(1), async ct =>
        {
            var clock = Stopwatch.StartNew();
            while (!File.Exists(doneFile) && clock.Elapsed < TimeSpan.FromSeconds(10)) await Task.Delay(20, CancellationToken.None);
            await Task.Delay(200, CancellationToken.None);
            cts.Cancel();
            await Task.Delay(Timeout.Infinite, ct);
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ScanRunner.RunAsync(
            collector, new IAnalyzerModule[] { new KeywordHashAnalyzerModule() }, target.Path, output.Path, labMode: true,
            new ProgressBroadcaster(), footprint, cts.Token, sidecar, licenseGate: UnenforcedLicenseGate.Instance));

        Assert.Empty(Directory.EnumerateDirectories(output.Path, ".forensight-scratch*", SearchOption.AllDirectories));
        Assert.Empty(Directory.EnumerateFiles(output.Path, "*.yarc", SearchOption.AllDirectories));
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("The scan was stopped before it finished"));
    }

    // ---- 2. failure at scan start reads the same as the old inline failure ----
    private static string[] YaraLines(FootprintLog fp) =>
        fp.Snapshot().Select(e => e.Detail).Where(d => d.StartsWith("YARA", StringComparison.Ordinal) && !d.StartsWith("YARA timing", StringComparison.Ordinal) && !d.StartsWith("YARA scanned", StringComparison.Ordinal) && !d.StartsWith("YARA rules were prepared", StringComparison.Ordinal))
            .Select(d => Regex.Replace(d.Replace("/sA", "/s").Replace("/sB", "/s"), @"pid \d+", "pid N")).Select(d => Regex.Replace(d, @"forensight-yara-[0-9a-f]+\.yarc|/[^ '""]*\.forensight-scratch[^ '""]*", "<scratch>")).ToArray();

    private static AnalysisContext Ctx(string sidecar, string scratch, List<Fact> facts, FootprintLog fp, bool memo) => new()
    {
        Facts = facts, LabMode = true, Progress = new ProgressBroadcaster(), Footprint = fp, SidecarBaseDirectory = sidecar,
        SidecarDigests = SidecarDigests.StartFor(sidecar), ScratchDirectory = scratch,
        ScanMemo = memo ? new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>>() : null,
    };

    private static async Task<(string[] Yara, string Fingerprint)> RunPreparedOrInline(string sidecar, string scratch, bool prepared)
    {
        var fp = new FootprintLog();
        var analyzer = new KeywordHashAnalyzerModule();
        var ctx = Ctx(sidecar, scratch, Candidates(2), fp, prepared);
        if (prepared)
            analyzer.Prepare(new AnalysisContext
            {
                Facts = Array.Empty<Fact>(), LabMode = true, Progress = ctx.Progress, Footprint = fp, SidecarBaseDirectory = sidecar,
                SidecarDigests = ctx.SidecarDigests, ScratchDirectory = scratch, ScanMemo = ctx.ScanMemo,
            });
        var findings = await analyzer.AnalyzeAsync(ctx, CancellationToken.None);
        if (prepared)
            foreach (var v in ctx.ScanMemo!.Values)
                if (v.IsValueCreated && v.Value is Task t) await t;
        var print = string.Join("\n", findings.Select(f => f.SubArtifact + "|" + f.Severity + "|" + string.Join(";", f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value))));
        return (YaraLines(fp), print);
    }

    [Theory]
    [InlineData("#!/bin/sh\necho 'error: syntax error at line 1' >&2\nexit 1\n", true)]   // compile exits non-zero
    [InlineData("not a program\n", false)]                                              // spawn fails (no exec bit / ENOEXEC shape)
    public async Task A_compile_failure_at_scan_start_gives_the_same_findings_and_yara_wording_as_the_inline_compile(string stub, bool executable)
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar) = Sidecar(stub);
        using var _ = dir;
        if (!executable) File.SetUnixFileMode(Path.Combine(sidecar, "yara", "yr"), UnixFileMode.UserRead | UnixFileMode.UserWrite);

        var inline = await RunPreparedOrInline(sidecar, Path.Combine(dir.Path, "sA"), prepared: false);
        var prepared = await RunPreparedOrInline(sidecar, Path.Combine(dir.Path, "sB"), prepared: true);

        Assert.Equal(inline.Fingerprint, prepared.Fingerprint);
        Assert.Equal(string.Join("\n", inline.Yara), string.Join("\n", prepared.Yara));
        Assert.NotEmpty(prepared.Yara); // a failure was disclosed, not silent
    }

    [Fact]
    public async Task A_Prepare_that_throws_is_contained_disclosed_and_analysis_still_runs()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var fp = new FootprintLog();
        var analyzer = new ThrowingPrepare();
        var result = await ScanRunner.RunAsync(
            new FactsCollector(Candidates(1)), new IAnalyzerModule[] { analyzer }, target.Path, output.Path, labMode: true,
            new ProgressBroadcaster(), fp, CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);
        Assert.True(analyzer.Analyzed);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("could not start its early work") && e.Detail.Contains("InvalidOperationException") && e.Detail.Contains("during analysis instead"));
        Assert.NotNull(result);
    }

    private sealed class ThrowingPrepare : IAnalyzerModule
    {
        public string Id => "test.throwingprepare";
        public string DisplayName => "Throwing prepare";
        public bool Analyzed { get; private set; }
        public void Prepare(AnalysisContext context, CancellationToken cancellationToken = default) => throw new InvalidOperationException("boom");
        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
        {
            Analyzed = true;
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
        }
    }

    // ---- 3. batch (-a) timeout falls back to the per-file loop with identical results ----
    [Fact]
    public async Task Batch_files_the_scan_list_skipped_for_timing_out_fall_back_to_per_file_with_identical_scanned_sets()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var stub = Path.Combine(dir.Path, "yr");
        // Batch mode prints a line for every listed path except *hang* (what yara-x -a does to a file that exceeds the time budget); per-file mode sleeps on *hang*.
        File.WriteAllText(stub,
            "#!/bin/sh\nif [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nbatch=0; for a; do [ \"$a\" = --scan-list ] && batch=1; last=$a; done\n" +
            "emit() { printf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$1\"; }\n" +
            "if [ $batch = 1 ]; then while IFS= read -r p; do case \"$p\" in *hang*) ;; *) emit \"$p\";; esac; done < \"$last\"; exit 0; fi\n" +
            "case \"$last\" in *hang*) sleep 30;; esac\nemit \"$last\"\n");
        File.SetUnixFileMode(stub, Exec);
        var rules = Path.Combine(dir.Path, "r.yar");
        File.WriteAllText(rules, "rule x { condition: false }");
        var candidates = new[] { "/ev/a", "/ev/hang1", "/ev/b", "/ev/c", "/ev/hang2", "/ev/d", "/ev/e" };
        var saved = YaraRunner.PerFileTimeout;
        YaraRunner.PerFileTimeout = TimeSpan.FromSeconds(1);
        try
        {
            var compile = await YaraRunner.CompileAsync(stub, rules, "t", new FootprintLog(), CancellationToken.None, dir.Path);
            var loop = await YaraRunner.ScanCompiledAsync(stub, rules, compile, candidates, "t", new FootprintLog(), CancellationToken.None, dir.Path, useScanList: false);
            var batchFp = new FootprintLog();
            var batch = await YaraRunner.ScanCompiledAsync(stub, rules, compile, candidates, "t", batchFp, CancellationToken.None, dir.Path, useScanList: true);

            Assert.Equal(loop.Hits.Select(h => h.FilePath), batch.Hits.Select(h => h.FilePath));
            Assert.Equal(loop.ScannedPaths.Order(), batch.ScannedPaths.Order());
            Assert.Equal(5, batch.ScannedPaths.Count);
            Assert.DoesNotContain("/ev/hang1", batch.ScannedPaths);
            Assert.DoesNotContain("/ev/hang2", batch.ScannedPaths);
            var footprints = batchFp.Snapshot().Select(e => e.Detail).ToList();
            Assert.Contains(footprints, d => d.Contains("'/ev/hang1' was not scanned"));
            Assert.Contains(footprints, d => d.Contains("YARA scanned 5 of 7 candidate files") && d.Contains("5 through one yara-x process") && d.Contains("2 re-run one yara-x child each"));
            Assert.Empty(Directory.EnumerateFiles(dir.Path, "forensight-yara-list-*"));
        }
        finally { YaraRunner.PerFileTimeout = saved; }
    }

    [Fact]
    public async Task A_batch_process_that_dies_midway_leaves_the_unreported_files_to_the_per_file_loop()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var stub = Path.Combine(dir.Path, "yr");
        // Batch reports only the first two paths then exits 3; per-file reports everything.
        File.WriteAllText(stub,
            "#!/bin/sh\nif [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nbatch=0; for a; do [ \"$a\" = --scan-list ] && batch=1; last=$a; done\n" +
            "emit() { printf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$1\"; }\n" +
            "if [ $batch = 1 ]; then n=0; while IFS= read -r p; do n=$((n+1)); [ $n -gt 2 ] && exit 3; emit \"$p\"; done < \"$last\"; exit 0; fi\nemit \"$last\"\n");
        File.SetUnixFileMode(stub, Exec);
        var rules = Path.Combine(dir.Path, "r.yar");
        File.WriteAllText(rules, "rule x { condition: false }");
        var candidates = Enumerable.Range(0, 9).Select(i => $"/ev/f{i}").ToArray();
        var compile = await YaraRunner.CompileAsync(stub, rules, "t", new FootprintLog(), CancellationToken.None, dir.Path);
        var loop = await YaraRunner.ScanCompiledAsync(stub, rules, compile, candidates, "t", new FootprintLog(), CancellationToken.None, dir.Path, useScanList: false);
        var batch = await YaraRunner.ScanCompiledAsync(stub, rules, compile, candidates, "t", new FootprintLog(), CancellationToken.None, dir.Path, useScanList: true);
        Assert.Equal(candidates, batch.Hits.Select(h => h.FilePath)); // candidate order, nothing lost or duplicated
        Assert.Equal(loop.ScannedPaths.Order(), batch.ScannedPaths.Order());
    }

    // ---- 4. timestamp fast path vs operator lists ----
    private static async Task<IReadOnlyList<Fact>> AnalyzeValues(string sidecar, IEnumerable<(string Field, string Value)> values)
    {
        var facts = values.Select(v => new Fact("test.mod", "Some Artifact", FactClassification.SystemContextMetric, new Dictionary<string, string?> { [v.Field] = v.Value })).ToList();
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar };
        return await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
    }

    [Fact]
    public async Task A_timestamp_the_operator_keyword_or_regex_list_matches_still_produces_the_hit()
    {
        using var sidecar = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords"));
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "keywords-regex"));
        File.WriteAllText(Path.Combine(sidecar.Path, "keywords", "when.substr.txt"), "20:57:53\n");
        File.WriteAllText(Path.Combine(sidecar.Path, "keywords-regex", "frac.txt"), @"53\.1234567Z" + "\n");

        var findings = await AnalyzeValues(sidecar.Path, new[]
        {
            ("first_seen_utc", "2026-09-11T20:57:53Z"), ("first_seen_utc", "2026-09-11T21:00:00.1234567Z"), ("first_seen_utc", "2026-09-11T22:00:00Z"),
        });
        Assert.Single(findings, f => f.SubArtifact == "Keyword Hit" && f.Fields["listName"] == "when" && f.Fields["matchedValue"] == "20:57:53");
        Assert.Empty(findings.Where(f => f.SubArtifact == "Keyword Hit" && f.Fields["contextSnippet"]!.Contains("22:00:00")));
        // the second value matches the regex only at ":00:00.1234567Z" -> "53\.1234567Z" does not occur, so no regex hit; prove the regex path itself with a value that has it
        var f2 = await AnalyzeValues(sidecar.Path, new[] { ("first_seen_utc", "2026-09-11T20:57:53.1234567Z") });
        Assert.Contains(f2, f => f.SubArtifact == "Regex Hit" && f.Fields["listName"] == "frac");
        Assert.Contains(f2, f => f.SubArtifact == "Keyword Hit" && f.Fields["listName"] == "when");
        Assert.DoesNotContain(f2, f => f.SubArtifact == "PII Hit");
    }

    [Theory]
    [InlineData("2026-09-11T20:57:53Z write to bob@example.com")]
    [InlineData(" 2026-09-11T20:57:53Z bob@example.com")]
    [InlineData("2026-09-11T20:57:53Z ")]
    [InlineData("bob@example.com 2026-09-11T20:57:53Z")]
    public async Task A_timestamp_with_surrounding_text_is_not_fast_pathed_and_its_PII_is_still_found(string value)
    {
        Assert.False(KeywordHashAnalyzerModule.IsIsoTimestamp(value));
        using var sidecar = new TempDirectory();
        var findings = await AnalyzeValues(sidecar.Path, new[] { ("note", value) });
        if (value.Contains('@'))
            Assert.Contains(findings, f => f.SubArtifact == "PII Hit" && f.Fields["matchedValue"] == "bob@example.com");
        else
            Assert.Empty(findings);
    }

    [Fact]
    public async Task A_bare_timestamp_alone_yields_no_finding_with_or_without_operator_lists()
    {
        using var empty = new TempDirectory();
        Assert.Empty(await AnalyzeValues(empty.Path, new[] { ("first_seen_utc", "2026-09-11T20:57:53.1234567+05:30") }));
        using var withLists = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(withLists.Path, "keywords"));
        File.WriteAllText(Path.Combine(withLists.Path, "keywords", "nomatch.txt"), "zzzzzz\n");
        Assert.Empty(await AnalyzeValues(withLists.Path, new[] { ("first_seen_utc", "2026-09-11T20:57:53.1234567+05:30") }));
    }

    // ---- 5. chunking across the 20,000-fact boundary ----
    [Fact]
    public async Task Findings_across_a_chunk_boundary_are_complete_and_in_fact_order_with_mixed_long_and_short_values()
    {
        using var sidecar = new TempDirectory();
        const int n = 20_001;
        var filler = new string('x', 60_000);
        var facts = new List<Fact>(n);
        for (var i = 0; i < n; i++)
        {
            var email = $"user{i}@example.com";
            // every 997th is a huge value (scheduled first inside its chunk), a boundary-adjacent few too; the rest are short.
            var big = i % 997 == 0 || i is 19_999 or 20_000;
            facts.Add(new Fact("test.mod", "Some Artifact", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["stamp"] = "2026-09-11T20:57:53Z", ["note"] = big ? filler + " " + email : "contact " + email, ["empty"] = "",
            }));
        }
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar.Path };
        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);

        var emails = findings.Where(f => f.SubArtifact == "PII Hit" && f.Fields["entityType"] == "EMAIL_ADDRESS").Select(f => f.Fields["matchedValue"]).ToList();
        Assert.Equal(Enumerable.Range(0, n).Select(i => $"user{i}@example.com"), emails);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("20,000-fact chunk") || e.Detail.Contains("20.000-fact chunk") || e.Detail.Contains("-artefact chunk"));
    }

    // ---- 6. digit-run gate agrees with the regexes ----
    [Fact]
    public void The_digit_run_gate_never_rejects_a_value_the_BareTen_or_IMEI_regex_accepts()
    {
        var rnd = new Random(2026);
        const string alphabet = "0123456789012345678967896789 -.,+_aZ:/٣９";
        var bare = PiiEngine.BespokeGates.Single(g => g.Name == "BareTenDigitPhone");
        var imeis = PiiPatterns.All.Where(p => p.MinDigitRun > 0).ToList();
        Assert.NotEmpty(imeis);
        var accepted = 0;
        for (var i = 0; i < 200_000; i++)
        {
            var len = rnd.Next(1, 40);
            var sb = new StringBuilder(len);
            for (var k = 0; k < len; k++) sb.Append(alphabet[rnd.Next(alphabet.Length)]);
            var text = sb.ToString();
            PiiEngine.CountDigits(text, out var run);
            if (bare.Rx.IsMatch(text)) { accepted++; Assert.True(run >= bare.MinDigitRun, $"BareTen accepts '{text}' but longest run is {run}"); }
            foreach (var p in imeis)
                if (p.Rx.IsMatch(text)) { accepted++; Assert.True(run >= p.MinDigitRun, $"{p.Kind} accepts '{text}' but longest run is {run}"); }
        }
        Assert.True(accepted > 100, "generator never reached the gated regexes");
    }

    [Theory]
    [InlineData("9876543210", true)]
    [InlineData("98765 43210", false)]       // separated: PhonePattern's job, not BareTen
    [InlineData("98765-43210", false)]
    [InlineData("987654321", false)]
    [InlineData("٩٨٧٦٥٤٣٢١٠", false)]         // [6-9] is ASCII only
    [InlineData("9٨٧٦٥٤٣٢١٠", true)] // ASCII lead + Unicode digits: \d{9} accepts
    [InlineData("98765432101", false)]       // 11-digit run is not a bare 10
    public void BareTen_gate_and_regex_agree_with_the_engine_end_to_end(string text, bool expectPhone)
    {
        var bare = PiiEngine.BespokeGates.Single(g => g.Name == "BareTenDigitPhone");
        Assert.Equal(expectPhone, bare.Rx.IsMatch(text));
        PiiEngine.CountDigits(text, out var run);
        if (bare.Rx.IsMatch(text)) Assert.True(run >= bare.MinDigitRun);
        var hits = PiiEngine.FindMatches("note", text);
        if (expectPhone && text.All(char.IsAscii)) Assert.Contains(hits, h => h.Kind == PiiKind.Phone);
    }

    [Fact]
    public void An_IMEI_split_by_separators_is_not_matched_by_the_bare_IMEI_pattern_or_the_gate()
    {
        var bare15 = PiiPatterns.All.Single(p => p.Kind == PiiKind.Imei && p.MinDigitRun == 15);
        Assert.False(bare15.Rx.IsMatch("35512345 6789012"));
        Assert.True(bare15.Rx.IsMatch("490154203237518"));
        Assert.Contains(PiiEngine.FindMatches("note", "device 490154203237518 seized"), h => h.Kind == PiiKind.Imei);
        Assert.Contains(PiiEngine.FindMatches("note", "imei: 490154203237518"), h => h.Kind == PiiKind.Imei);
    }

    // ---- 7. forensic integrity ----
    [Fact]
    public async Task Prepare_and_the_scan_write_only_under_the_scratch_root_inside_output_and_never_touch_the_target()
    {
        if (OperatingSystem.IsWindows()) return;
        var (dir, sidecar) = Sidecar("#!/bin/sh\nif [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nfor a; do last=$a; done\nprintf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$last\"\n");
        using var _ = dir;
        using var target = new TempDirectory();
        File.WriteAllText(Path.Combine(target.Path, "evidence.bin"), "x");
        using var output = new TempDirectory();
        var sidecarBefore = Snapshot(sidecar);
        var targetBefore = Snapshot(target.Path);
        var seenWrites = new System.Collections.Concurrent.ConcurrentBag<string>();
        using var watcher = new FileSystemWatcher(dir.Path) { IncludeSubdirectories = true, EnableRaisingEvents = true, NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite };
        watcher.Created += (_, e) => seenWrites.Add(e.FullPath);
        watcher.Changed += (_, e) => seenWrites.Add(e.FullPath);

        var fp = new FootprintLog();
        await ScanRunner.RunAsync(new FactsCollector(Candidates(2)), new IAnalyzerModule[] { new KeywordHashAnalyzerModule() }, target.Path, output.Path,
            labMode: true, new ProgressBroadcaster(), fp, CancellationToken.None, sidecar, licenseGate: UnenforcedLicenseGate.Instance);

        Assert.Equal(targetBefore, Snapshot(target.Path));
        Assert.Equal(sidecarBefore, Snapshot(sidecar)); // compile output, list file and rules never land in the sidecar
        Assert.Empty(seenWrites.Where(p => p.StartsWith(Path.GetFullPath(sidecar), StringComparison.Ordinal)));
        Assert.Empty(Directory.EnumerateDirectories(output.Path, ".forensight-scratch*", SearchOption.AllDirectories));
        Assert.Empty(Directory.EnumerateFiles(output.Path, "*.yarc", SearchOption.AllDirectories));
        Assert.Empty(Directory.EnumerateFiles(output.Path, "forensight-yara-list-*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task Live_mode_never_starts_the_yara_compile()
    {
        if (OperatingSystem.IsWindows()) return;
        var log = "";
        var (dir, sidecar) = Sidecar("");
        using var _ = dir;
        log = Path.Combine(dir.Path, "calls.txt");
        File.WriteAllText(Path.Combine(sidecar, "yara", "yr"), $"#!/bin/sh\necho \"$1\" >> '{log}'\nexit 0\n");
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        await ScanRunner.RunAsync(new FactsCollector(Candidates(2)), new IAnalyzerModule[] { new KeywordHashAnalyzerModule() }, target.Path, output.Path,
            labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, sidecar, licenseGate: UnenforcedLicenseGate.Instance);
        Assert.False(File.Exists(log));
    }

    [Fact]
    public void The_yara_runner_and_the_analyzer_open_no_socket_and_spawn_only_with_argument_lists()
    {
        var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../src/ForenSight.Modules/analyzers"));
        if (!Directory.Exists(root)) return;
        foreach (var f in new[] { "YaraRunner.cs", "KeywordHashAnalyzerModule.cs" })
        {
            var src = File.ReadAllText(Path.Combine(root, f));
            Assert.DoesNotMatch(@"System\.Net\.Sockets|HttpClient|WebClient|TcpClient|UdpClient|Socket\(", src);
            Assert.DoesNotMatch(@"UseShellExecute\s*=\s*true|\bsh\s+-c|cmd(\.exe)?\s+/c|Arguments\s*=", src);
        }
    }

    private static string Snapshot(string root) => string.Join("\n", Directory.EnumerateFileSystemEntries(root, "*", SearchOption.AllDirectories).Order(StringComparer.Ordinal)
        .Select(p => p + "|" + (File.Exists(p) ? new FileInfo(p).Length + "|" + File.GetLastWriteTimeUtc(p).Ticks : "d")));
}
