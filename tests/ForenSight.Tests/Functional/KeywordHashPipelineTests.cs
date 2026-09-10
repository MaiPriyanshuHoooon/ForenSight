using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Fills the pipeline/engine gaps left after analyzer-dev's own 13 self-checks
/// (<see cref="KeywordHashAnalyzerTests"/>): the two-phase <see cref="ScanRunner"/> wiring itself
/// (not just the analyzer called directly), the YARA residue tier's footprint-logged skip when
/// run through the full <see cref="KeywordHashAnalyzerModule.AnalyzeAsync"/> path (not just
/// <see cref="YaraRunner"/> in isolation), and the sidecar filename-convention parsing
/// (`.substr` keyword suffix, `.low`/`.medium`/`.high` hashset severity suffix) that no existing
/// test exercises. Synthetic fixtures only.
/// </summary>
public sealed class KeywordHashPipelineTests
{
    // ---- ScanRunner two-phase wiring: collectors, then analyzers, over an immutable snapshot ----

    [Fact]
    public async Task ScanRunner_runs_analyzers_over_collector_facts_and_analyzers_never_see_each_others_findings()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory(); // no keywords/hashsets provisioned — irrelevant to this test

        var collector = new RecordingCollectorModule();
        var analyzerA = new RecordingAnalyzerModule("test.analyzerA", "Analyzer A");
        var analyzerB = new RecordingAnalyzerModule("test.analyzerB", "Analyzer B");

        var progress = new ProgressBroadcaster();
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            collector, new IAnalyzerModule[] { analyzerA, analyzerB },
            target.Path, output.Path, labMode: false, progress, footprint, CancellationToken.None, sidecar.Path,
            licenseGate: UnenforcedLicenseGate.Instance);

        // Phase ordering: both analyzers ran AFTER the collector and each saw exactly the
        // collector's one fact — never their own or each other's emitted findings, proving the
        // "immutable snapshot taken once before the analyzer loop" implementation.
        Assert.Equal(1, analyzerA.FactsSeenCount);
        Assert.Equal(1, analyzerB.FactsSeenCount);
        Assert.Contains("test.collector", analyzerA.ModuleIdsSeen);
        Assert.DoesNotContain("test.analyzerA", analyzerB.ModuleIdsSeen);
        Assert.DoesNotContain("test.analyzerB", analyzerA.ModuleIdsSeen);

        // All three facts (1 collector + 2 analyzer findings) land in the SAME store/result.
        Assert.Equal(3, result.Facts.Count);
        Assert.Contains(result.Facts, f => f.ModuleId == "test.collector");
        Assert.Contains(result.Facts, f => f.ModuleId == "test.analyzerA");
        Assert.Contains(result.Facts, f => f.ModuleId == "test.analyzerB");

        // ModulesRun records the collector followed by both analyzers, in registration order.
        Assert.Equal(
            new[] { "test.collector", "test.analyzerA", "test.analyzerB" },
            result.Metadata.ModulesRun.Select(m => m.Id));
    }

    [Fact]
    public async Task ScanRunner_runs_multiple_collectors_into_one_store_with_one_ModuleRun_entry_each()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        // Two distinct collectors, each emitting one fact tagged with its own id.
        var collectorA = new MarkerCollectorModule("test.collectorA", "Collector A");
        var collectorB = new MarkerCollectorModule("test.collectorB", "Collector B");

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { collectorA, collectorB }, Array.Empty<IAnalyzerModule>(),
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        // Both collectors' facts land in the SAME store / result.
        Assert.Equal(2, result.Facts.Count);
        Assert.Contains(result.Facts, f => f.ModuleId == "test.collectorA");
        Assert.Contains(result.Facts, f => f.ModuleId == "test.collectorB");

        // One ModuleRun entry per collector, in registry order — the report lists both modules.
        Assert.Equal(
            new[] { "test.collectorA", "test.collectorB" },
            result.Metadata.ModulesRun.Select(m => m.Id));

        // The written report.html actually carries both module runs. Read through the island decoder:
        // the payload is gzip+base64, so grepping the raw HTML would find nothing either way.
        var island = ReportIsland.Json(await File.ReadAllTextAsync(result.ReportPath));
        Assert.Contains("Collector A", island);
        Assert.Contains("Collector B", island);
    }

    // ---- collector containment: mirrors the M3 per-analyzer containment (see
    // KeywordHashFixRoundTests) one layer earlier — a collector throwing mid multi-collector run
    // must not lose facts already collected by ITS SIBLINGS, must not stop a LATER collector in
    // the same run, must be footprint-disclosed (not swallowed), and gets no ModuleRun credit. ----

    [Fact]
    public async Task ScanRunner_contains_a_throwing_collector_footprint_logs_it_and_keeps_running_the_rest()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var before = new MarkerCollectorModule("test.before", "Before Collector");
        var throwing = new ThrowingCollectorModule();
        var after = new MarkerCollectorModule("test.after", "After Collector");
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { before, throwing, after }, Array.Empty<IAnalyzerModule>(),
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        // Both the collector BEFORE and the collector AFTER the failure ran and contributed facts
        // to the SAME store — one collector throwing does not take out its siblings on either side.
        Assert.Equal(2, result.Facts.Count);
        Assert.Contains(result.Facts, f => f.ModuleId == "test.before");
        Assert.Contains(result.Facts, f => f.ModuleId == "test.after");

        // The failure is disclosed to the footprint log, not swallowed silently.
        Assert.Contains(footprint.Snapshot(), e =>
            e.ModuleId == throwing.Id && e.Detail.Contains("failed and was skipped") && e.Detail.Contains("InvalidOperationException"));

        // ModulesRun credits both healthy collectors, in registry order, but never the failed one.
        Assert.Equal(
            new[] { "test.before", "test.after" },
            result.Metadata.ModulesRun.Select(m => m.Id));
        Assert.DoesNotContain(result.Metadata.ModulesRun, m => m.Id == throwing.Id);

        // The report still generates — a mid-run collector failure must never cost the operator
        // the facts already safely collected by the rest of the run.
        Assert.True(File.Exists(result.ReportPath));
        Assert.True(File.Exists(result.FactsPath));
    }

    [Fact]
    public async Task ScanRunner_still_runs_the_analysis_phase_over_facts_from_collectors_that_survived_a_sibling_failure()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var throwing = new ThrowingCollectorModule();
        var after = new MarkerCollectorModule("test.after", "After Collector");
        var analyzer = new RecordingAnalyzerModule("test.analyzer", "Analyzer");

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { throwing, after }, new IAnalyzerModule[] { analyzer },
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        // The analyzer phase still runs and sees exactly the surviving collector's fact — a
        // collector failure earlier in the run must not skip analysis entirely.
        Assert.Equal(1, analyzer.FactsSeenCount);
        Assert.Contains("test.after", analyzer.ModuleIdsSeen);
        Assert.Contains(result.Metadata.ModulesRun, m => m.Id == analyzer.Id);
    }

    [Fact]
    public async Task ScanRunner_skips_the_analysis_phase_cleanly_when_no_analyzers_are_registered()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();

        var collector = new RecordingCollectorModule();
        var result = await ScanRunner.RunAsync(
            collector, Array.Empty<IAnalyzerModule>(),
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        Assert.Single(result.Facts);
        Assert.Single(result.Metadata.ModulesRun); // collector only — no analyzer phase entries
    }

    // ---- YARA residue tier through the FULL AnalyzeAsync path, not YaraRunner in isolation ----

    [Fact]
    public async Task AnalyzeAsync_treats_unresolved_hash_residue_as_a_yara_candidate_and_footprint_logs_the_skip_when_the_sidecar_binary_is_absent()
    {
        using var sidecar = new TempDirectory();
        var knownBadDir = Path.Combine(sidecar.Path, "hashsets", "known-bad");
        Directory.CreateDirectory(knownBadDir);
        // An unrelated known-bad entry — just enough for HashMatcher.HasAnySets to be true; it
        // must NOT match the residue fact below (that's the point: residue = neither known-good
        // nor known-bad, only then does it become a YARA candidate).
        var unrelatedHash = new string('a', 64);
        File.WriteAllText(Path.Combine(knownBadDir, "other.txt"), unrelatedHash + "\n");

        var residueHash = new string('b', 64);
        var facts = new List<Fact>
        {
            new("crossplatform.filehash", "File Hash", FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["path"] = "/evidence/unresolved.exe", // scannable extension per YaraCandidateExtensions
                    ["size_bytes"] = "1024",
                    ["sha256"] = residueHash,
                }),
        };

        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = facts,
            LabMode = true, // YARA is Lab-only; without this the run skips at the Lab gate, not the absent-binary branch
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            SidecarBaseDirectory = sidecar.Path, // no yara/ or yara-rules/ folders -> binary absent
        };

        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);

        // No spurious finding for the residue file — it matched neither hash tier, and YARA
        // never ran (binary absent), so it produces nothing, not a crash and not a false High.
        Assert.DoesNotContain(findings, f => f.Fields.GetValueOrDefault("path") == "/evidence/unresolved.exe");

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("unresolved by the hash tiers") && e.Detail.Contains("YARA tier skipped"));
    }

    // ---- sidecar filename-convention parsing --------------------------------------------------

    [Fact]
    public void KeywordListLoader_substr_suffix_enables_substring_mode_and_plain_txt_defaults_to_whole_word()
    {
        using var sidecar = new TempDirectory();
        var keywordsDir = Path.Combine(sidecar.Path, "keywords");
        Directory.CreateDirectory(keywordsDir);
        File.WriteAllText(Path.Combine(keywordsDir, "brand.txt"), "acme\n");
        File.WriteAllText(Path.Combine(keywordsDir, "leaked.substr.txt"), "acme\n");

        var context = new AnalysisContext
        {
            Facts = Array.Empty<Fact>(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
        };

        var lists = KeywordListLoader.LoadKeywordLists(context, "test.keywordhash");

        var wholeWordList = Assert.Single(lists, l => l.Name == "brand");
        Assert.True(wholeWordList.WholeWord);
        Assert.Empty(wholeWordList.FindMatches("acmesuffix")); // embedded, not whole-word -> no match

        var substringList = Assert.Single(lists, l => l.Name == "leaked");
        Assert.False(substringList.WholeWord);
        Assert.Single(substringList.FindMatches("acmesuffix")); // same text, substring mode DOES match
    }

    [Fact]
    public void HashsetLoader_low_medium_high_suffix_overrides_default_severity_and_strips_from_the_name()
    {
        using var sidecar = new TempDirectory();
        var knownBadDir = Path.Combine(sidecar.Path, "hashsets", "known-bad");
        Directory.CreateDirectory(knownBadDir);

        var lowHash = new string('1', 64);
        var mediumHash = new string('2', 64);
        var plainHash = new string('3', 64); // no suffix -> falls back to known-bad's High default

        File.WriteAllText(Path.Combine(knownBadDir, "watchlist.low.txt"), lowHash + "\n");
        File.WriteAllText(Path.Combine(knownBadDir, "watchlist.medium.txt"), mediumHash + "\n");
        File.WriteAllText(Path.Combine(knownBadDir, "watchlist.txt"), plainHash + "\n");

        var context = new AnalysisContext
        {
            Facts = Array.Empty<Fact>(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            SidecarBaseDirectory = sidecar.Path,
        };

        var sets = HashsetLoader.LoadAll(context, "test.keywordhash");

        Assert.Equal(3, sets.Count);
        var lowSet = Assert.Single(sets, s => s.Name == "watchlist" && s.Entries.Any(e => e.Hash[0] == 0x11));
        Assert.Equal(Severity.Low, lowSet.DefaultSeverity);

        var mediumSet = Assert.Single(sets, s => s.Name == "watchlist" && s.Entries.Any(e => e.Hash[0] == 0x22));
        Assert.Equal(Severity.Medium, mediumSet.DefaultSeverity);

        var plainSet = Assert.Single(sets, s => s.Name == "watchlist" && s.Entries.Any(e => e.Hash[0] == 0x33));
        Assert.Equal(Severity.High, plainSet.DefaultSeverity); // known-bad default, no suffix override
    }

    // ---- test doubles ---------------------------------------------------------------------------

    private sealed class RecordingCollectorModule : ICollectorModule
    {
        public string Id => "test.collector";
        public string DisplayName => "Recording Collector (test fixture)";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Fixture Fact", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["marker"] = "collected" }),
            });
    }

    /// <summary>A minimal collector emitting exactly one fact tagged with its own id — used to
    /// prove several collectors feed one shared store, each credited once in ModulesRun.</summary>
    private sealed class MarkerCollectorModule : ICollectorModule
    {
        public MarkerCollectorModule(string id, string displayName)
        {
            Id = id;
            DisplayName = displayName;
        }

        public string Id { get; }
        public string DisplayName { get; }
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Marker Fact", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["marker"] = Id }),
            });
    }

    /// <summary>A collector that always throws — simulates a broken per-OS query (e.g. a missing
    /// native binary) mid multi-collector run, to prove ScanRunner contains it the same way it
    /// contains a throwing analyzer (M3, see KeywordHashFixRoundTests).</summary>
    private sealed class ThrowingCollectorModule : ICollectorModule
    {
        public string Id => "test.throwingcollector";
        public string DisplayName => "Throwing Collector (test fixture — simulates a broken per-OS query)";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            throw new InvalidOperationException("simulated collector failure (e.g. a missing native query binary)");
    }

    /// <summary>Records how many facts it saw and which module ids they came from, then emits one
    /// finding fact tagged with its own module id — so a SECOND analyzer's recorded view proves
    /// (or disproves) whether it could see the first analyzer's output.</summary>
    private sealed class RecordingAnalyzerModule : IAnalyzerModule
    {
        public RecordingAnalyzerModule(string id, string displayName)
        {
            Id = id;
            DisplayName = displayName;
        }

        public string Id { get; }
        public string DisplayName { get; }

        public int FactsSeenCount { get; private set; }
        public IReadOnlyList<string> ModuleIdsSeen { get; private set; } = Array.Empty<string>();

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
        {
            FactsSeenCount = context.Facts.Count;
            ModuleIdsSeen = context.Facts.Select(f => f.ModuleId).ToList();

            return Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Fixture Finding", FactClassification.ThreatAnomaly,
                    new Dictionary<string, string?> { ["marker"] = "analyzed" }, Severity.Low),
            });
        }
    }
}
