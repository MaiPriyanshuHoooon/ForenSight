using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Focused checks for the consolidated fix round after the Keyword Hits + Hash Matching module's
/// three gates (test-engineer 113/113, code-review ACCEPT-WITH-FIXES, security-audit
/// PASS-WITH-FIXES): B1 (size-less known-bad hashset fallback), H1 (hashset loader entry/size
/// caps), and M3 (a throwing analyzer must not lose already-collected facts or the report).
/// Synthetic fixtures only.
/// </summary>
public sealed class KeywordHashFixRoundTests
{
    // ---- B1: a plain hash-per-line known-bad list (no sizes) can't drive the MAG24 prefilter,
    // so it must fall back to hashing every candidate instead of silently matching nothing. -------

    [Fact]
    public void LoadKnownBadSizeIndex_flags_a_sizeless_known_bad_set_and_stays_a_true_zero_read_when_none_is_loaded()
    {
        using var sidecar = new TempDirectory();
        var footprint = new FootprintLog();

        // No hashsets/known-bad/ folder at all -> the only case that stays a zero-read no-op.
        var none = HashsetLoader.LoadKnownBadSizeIndex(sidecar.Path, "test.filecategory", footprint);
        Assert.False(none.AnySetLoaded);
        Assert.Empty(none.Sizes);
        Assert.False(none.HasSizelessSet);

        var knownBadDir = Path.Combine(sidecar.Path, "hashsets", "known-bad");
        Directory.CreateDirectory(knownBadDir);
        // The common abuse.ch/MalwareBazaar export shape: plain hash per line, no size column.
        File.WriteAllText(Path.Combine(knownBadDir, "malwarebazaar.txt"), new string('a', 64) + "\n");

        var sizeless = HashsetLoader.LoadKnownBadSizeIndex(sidecar.Path, "test.filecategory", footprint);
        Assert.True(sizeless.AnySetLoaded);
        Assert.Empty(sizeless.Sizes); // nothing to prefilter on
        Assert.True(sizeless.HasSizelessSet);
    }

    // A pipe in a temp folder froze a whole --hash-all scan on a real Mac.
    [Fact]
    public async Task A_pipe_is_skipped_and_disclosed_and_never_blocks_hashing()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var pipe = Path.Combine(dir.Path, "clr-debug-pipe"); var file = Path.Combine(dir.Path, "a.bin");
        using (var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo") { ArgumentList = { pipe } })!) mk.WaitForExit();
        File.WriteAllBytes(file, new byte[] { 1, 2, 3 });
        var log = new FootprintLog();
        var context = new CollectionContext { TargetPath = dir.Path, OutputDirectory = dir.Path, HostOs = HostOs.MacOS, Progress = new ProgressBroadcaster(), Footprint = log };
        var facts = await Task.Run(() => FileHashProvider.ComputeHashFacts("test.filehash", new (string, long?)[] { (pipe, 0), (file, 3) }, sizeIndex: null, context)).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal(file, Assert.Single(facts).Fields["path"]);
        Assert.Contains(log.Snapshot(), e => e.Detail.Contains("1 special file(s)", StringComparison.Ordinal));
        Assert.Throws<IOException>(() => ReadOnlyOpen.Open(pipe));
    }

    [Fact]
    public void ComputeHashFacts_with_a_null_sizeIndex_hashes_every_candidate_unconditionally()
    {
        using var dir = new TempDirectory();
        var fileA = Path.Combine(dir.Path, "a.bin");
        var fileB = Path.Combine(dir.Path, "b.bin");
        File.WriteAllBytes(fileA, "candidate A content"u8.ToArray());
        File.WriteAllBytes(fileB, "a totally different length candidate B content here"u8.ToArray());

        var context = new CollectionContext
        {
            TargetPath = dir.Path,
            OutputDirectory = dir.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };

        // No declared size on either candidate (mirrors a size-less fallback candidate list) and
        // NO size index (sizeIndex: null) — the B1 fallback path.
        var candidates = new (string, long?)[] { (fileA, null), (fileB, null) };

        var facts = FileHashProvider.ComputeHashFacts("test.filecategory", candidates, sizeIndex: null, context);

        Assert.Equal(2, facts.Count); // BOTH hashed — no size to prefilter on, so nothing is skipped
        Assert.Contains(facts, f => f.Fields["path"] == fileA);
        Assert.Contains(facts, f => f.Fields["path"] == fileB);
        Assert.All(facts, f => Assert.NotNull(f.Fields["sha256"]));
        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("checked without a size match"));
    }

    // ---- H1: every sidecar hashset format is bounded — a corrupt/hostile file truncates with a
    // footprint-logged warning instead of attempting to buffer everything. -----------------------

    [Fact]
    public void ParseFile_truncates_and_reports_when_the_entry_count_cap_is_hit()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "huge.txt");
        File.WriteAllLines(path, Enumerable.Range(0, 25).Select(i => i.ToString("x64")[..64]));

        var (entries, truncated) = HashsetLoader.ParseFile(path, maxEntries: 10); // lowered so this test stays fast and small

        Assert.True(truncated);
        Assert.Equal(10, entries.Count); // stopped exactly at the (lowered) cap, not silently short or long
    }

    [Fact]
    public void ParseFile_truncates_and_reports_when_the_file_size_cap_is_hit()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "oversized.txt");
        File.WriteAllText(path, new string('a', 64) + "\n");

        var (entries, truncated) = HashsetLoader.ParseFile(path, maxBytes: 16); // a couple of hex hashes already exceed 16 bytes

        Assert.True(truncated);
        Assert.Empty(entries); // whole file skipped, never partially parsed past the size cap
    }

    [Fact]
    public void LoadAll_footprint_logs_truncation_instead_of_silently_under_loading()
    {
        using var sidecar = new TempDirectory();
        var knownBadDir = Path.Combine(sidecar.Path, "hashsets", "known-bad");
        Directory.CreateDirectory(knownBadDir);
        File.WriteAllLines(Path.Combine(knownBadDir, "big.txt"), Enumerable.Range(0, 20).Select(i => i.ToString("x64")[..64]));

        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = Array.Empty<Fact>(),
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path,
        };

        var sets = HashsetLoader.LoadAll(context, "test.keywordhash", maxEntries: 5);

        var loaded = Assert.Single(sets);
        Assert.Equal(5, loaded.Entries.Count); // capped, not the real 20
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("safety cap") && e.Detail.Contains("truncated"));
    }

    // ---- M3: an analyzer that throws must not lose already-collected facts or stop the report ---

    [Fact]
    public async Task ScanRunner_survives_a_throwing_analyzer_keeps_collected_facts_and_still_writes_the_report()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var collector = new OneFactCollectorModule();
        var throwingAnalyzer = new ThrowingAnalyzerModule();
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            collector, new IAnalyzerModule[] { throwingAnalyzer },
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        // The run completes (no exception escapes RunAsync) and the collector's fact survives.
        Assert.Single(result.Facts);
        Assert.Equal("test.onefact", result.Facts[0].ModuleId);

        // The failure is disclosed, not swallowed silently.
        Assert.Contains(footprint.Snapshot(), e =>
            e.ModuleId == throwingAnalyzer.Id && e.Detail.Contains("stopped after an error") && e.Detail.Contains("InvalidOperationException"));

        // ModulesRun records only the collector — the failed analyzer never gets credited as run.
        Assert.DoesNotContain(result.Metadata.ModulesRun, m => m.Id == throwingAnalyzer.Id);

        // The report still gets generated — a downstream analyzer failure must never cost the
        // operator the facts already safely collected.
        Assert.True(File.Exists(result.ReportPath));
        Assert.True(File.Exists(result.FactsPath));
    }

    [Fact]
    public async Task ScanRunner_runs_a_healthy_analyzer_after_a_throwing_one_in_the_same_run()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var collector = new OneFactCollectorModule();
        var throwingAnalyzer = new ThrowingAnalyzerModule();
        var healthyAnalyzer = new HealthyAnalyzerModule();

        var result = await ScanRunner.RunAsync(
            collector, new IAnalyzerModule[] { throwingAnalyzer, healthyAnalyzer },
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        // One analyzer failing must not stop a LATER analyzer in the same run from executing.
        Assert.Contains(result.Facts, f => f.ModuleId == healthyAnalyzer.Id);
        Assert.Contains(result.Metadata.ModulesRun, m => m.Id == healthyAnalyzer.Id);
        Assert.DoesNotContain(result.Metadata.ModulesRun, m => m.Id == throwingAnalyzer.Id);
    }

    // ---- test doubles ---------------------------------------------------------------------------

    private sealed class OneFactCollectorModule : ICollectorModule
    {
        public string Id => "test.onefact";
        public string DisplayName => "One-Fact Collector (test fixture)";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Fixture Fact", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["marker"] = "collected" }),
            });
    }

    private sealed class ThrowingAnalyzerModule : IAnalyzerModule
    {
        public string Id => "test.throwinganalyzer";
        public string DisplayName => "Throwing Analyzer (test fixture — simulates a quarantined/broken sidecar binary)";

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("simulated sidecar failure (e.g. a quarantined yara binary)");
    }

    private sealed class HealthyAnalyzerModule : IAnalyzerModule
    {
        public string Id => "test.healthyanalyzer";
        public string DisplayName => "Healthy Analyzer (test fixture)";

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Fixture Finding", FactClassification.ThreatAnomaly,
                    new Dictionary<string, string?> { ["marker"] = "analyzed" }, Severity.Low),
            });
    }
}
