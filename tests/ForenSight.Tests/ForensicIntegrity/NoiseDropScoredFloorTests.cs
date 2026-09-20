using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// FINDING-SCORED-FLOOR. `DropSystemNoise` removes every `noise_class`-stamped fact unless something
/// scored it, and its disclosure has always promised that "anything an analyzer scored Medium or above
/// survives wherever it sat". That promise could not be kept: a collector emits Severity = null by hard
/// rule, an analyzer never writes a severity back onto its source, and every analyzer builds a NEW fact
/// for its finding — so the stamped COLLECTOR row was always dropped while the finding describing it
/// survived. Measured on a real Linux sweep: of 900 facts the floor would have saved, 893 came from
/// analyzers.keywordhash, 6 from analyzers.liveioc, 1 from analyzers.posture, and ZERO from a collector.
///
/// The fix keys the rescue on path — the only reference a finding carries back to its source, since
/// `Fact` has no identity field. These pin both halves: a scored path rescues the row that shares it,
/// and a PATHLESS finding rescues nothing (otherwise one such finding would exempt every pathless
/// stamped row in the run, which would quietly disable the whole noise drop).
/// </summary>
public sealed class NoiseDropScoredFloorTests
{
    private const string NoiseClass = "noise_class";

    private sealed class StubCollector : ICollectorModule
    {
        private readonly IReadOnlyList<Fact> _facts;
        public StubCollector(IReadOnlyList<Fact> facts) => _facts = facts;

        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Scored Floor";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken ct) =>
            Task.FromResult(_facts);
    }

    /// <summary>Stands in for the real analyzers: emits findings as SEPARATE facts carrying the
    /// severity, exactly as `BuildHashFinding` / `BuildYaraFinding` do. That shape is the whole cause.</summary>
    private sealed class StubAnalyzer : IAnalyzerModule
    {
        private readonly IReadOnlyList<Fact> _findings;
        public StubAnalyzer(IReadOnlyList<Fact> findings) => _findings = findings;

        public string Id => "analyzers.keywordhash";
        public string DisplayName => "Scored Floor Analyzer";

        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken ct) =>
            Task.FromResult(_findings);
    }

    private static Fact StampedRow(string subArtifact, string? path) =>
        new("crossplatform.osmetrics", subArtifact, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["path"] = path,
                [NoiseClass] = "system-noise",
                ["noise_reason"] = "stock OS tree",
            });

    /// <summary>M-FINDING-2. A LOW finding must not exempt anything. CLAUDE.md §2a sets the floor at
    /// "Medium or above", and the footprint disclosure repeats that promise verbatim — but the rescue
    /// was built from Scored(), whose ThreatAnomaly arm is true for EVERY analyzer finding including
    /// Low ones. That arm is there so a finding is never dropped, which is a different question from
    /// which findings exempt a collector row. On the macOS M0 sweep the conflation drove 11 of 14
    /// rescues off Low hits alone.</summary>
    [Fact]
    public async Task A_low_severity_finding_does_not_rescue_the_row_it_names()
    {
        const string path = "/Users/x/Library/Caches/com.microsoft.Word/uls/log.txt";

        var facts = await RunAsync(
            new[] { StampedRow("Files", path) },
            new[] { ScoredFinding(path) with { Severity = Severity.Low } });

        // The finding itself still ships -- an analyzer's output is never dropped.
        Assert.Contains(facts, f => f.ModuleId == "analyzers.keywordhash");
        // ...but it must NOT drag the stamped collector row through with it.
        Assert.DoesNotContain(facts, f =>
            f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == path);
    }

    private static Fact ScoredFinding(string? path) =>
        new("analyzers.keywordhash", "Hash Match", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = "crossplatform.osmetrics",
                ["sourceSubArtifact"] = "Files",
                ["path"] = path,
                ["sha256"] = "deadbeef",
            },
            Severity.High);

    private static async Task<IReadOnlyList<Fact>> RunAsync(
        IReadOnlyList<Fact> collected, IReadOnlyList<Fact> findings)
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        Directory.CreateDirectory(target);

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new StubCollector(collected) },
            new IAnalyzerModule[] { new StubAnalyzer(findings) },
            target, Path.Combine(scratch.Path, "out"), labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, caseNumber: "2026-CF-0001");
        return result.Facts;
    }

    [Fact]
    public async Task A_stamped_row_survives_when_a_scored_finding_names_the_same_path()
    {
        const string bad = @"C:\Users\x\AppData\Local\Temp\dropper.exe";

        var facts = await RunAsync(
            new[] { StampedRow("Files", bad), StampedRow("Files", @"C:\Windows\System32\churn.log") },
            new[] { ScoredFinding(bad) });

        // The row the finding describes keeps its OWN fact -- name, timestamps, record number all
        // travel on it, and none of that is on the finding.
        var survivor = Assert.Single(facts, f =>
            f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == bad);
        Assert.Equal("system-noise", survivor.Fields[NoiseClass]);

        // The unrelated stamped row is still dropped -- the rescue must not disable the noise drop.
        Assert.DoesNotContain(facts, f =>
            f.Fields.GetValueOrDefault("path") == @"C:\Windows\System32\churn.log");
    }

    [Fact]
    public async Task Without_a_scored_finding_the_same_row_is_still_dropped()
    {
        const string path = @"C:\Users\x\AppData\Local\Temp\dropper.exe";

        var facts = await RunAsync(new[] { StampedRow("Files", path) }, Array.Empty<Fact>());

        Assert.DoesNotContain(facts, f => f.Fields.GetValueOrDefault("path") == path);
    }

    /// <summary>The guard that keeps the rescue from swallowing the whole policy: a finding with no
    /// path must rescue NOTHING. Without it, every pathless stamped row in the run would be exempted
    /// by a single pathless finding -- and an unlocated deleted record is exactly that shape.</summary>
    [Fact]
    public async Task A_pathless_scored_finding_rescues_no_pathless_row()
    {
        var facts = await RunAsync(
            new[] { StampedRow("Deleted", null), StampedRow("Deleted", "") },
            new[] { ScoredFinding(null), ScoredFinding("") });

        Assert.DoesNotContain(facts, f => f.ModuleId == "crossplatform.osmetrics");
    }

    /// <summary>Several modules legitimately describe one object (timeline, deleted, content walk), so
    /// the rescue is deliberately NOT narrowed by module or sub-artifact: over-keeping is the safe
    /// direction when the alternative is deleting an artifact a rule already recognised.</summary>
    [Fact]
    public async Task The_rescue_is_not_narrowed_to_the_findings_own_sub_artifact()
    {
        const string bad = "/home/x/Downloads/payload.bin";

        var facts = await RunAsync(
            new[] { StampedRow("Files", bad), StampedRow("A Different Sub-Artifact", bad) },
            new[] { ScoredFinding(bad) });

        // Count only the COLLECTOR rows -- the finding carries the same path and is never dropped anyway.
        Assert.Equal(2, facts.Count(f =>
            f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == bad));
    }
}
