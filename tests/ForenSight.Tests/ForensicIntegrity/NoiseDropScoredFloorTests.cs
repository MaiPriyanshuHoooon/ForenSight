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
/// analyzers.keywordhash, 6 from analyzers.liveioc, 1 from analyzers.posture (since retired), and ZERO from a collector.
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
    public async Task A_path_only_in_alsoFoundAt_stays_dropped_but_scoredAt_rescues_it()
    {
        const string listed = "/Users/x/Library/Caches/a/log.txt", scored = "/Users/x/Library/Caches/b/log.txt";
        var finding = ScoredFinding("/Users/x/Documents/head.pdf") with
        {
            Fields = new Dictionary<string, string?> { ["path"] = "/Users/x/Documents/head.pdf", ["alsoFoundAt"] = listed + "; " + scored, ["scoredAt"] = scored },
        };
        var facts = await RunAsync(new[] { StampedRow("Files", listed), StampedRow("Files", scored) }, new[] { finding });
        Assert.DoesNotContain(facts, f => f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == listed);
        Assert.Contains(facts, f => f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == scored);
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

    /// <summary>D-RESCUE-VENDOR (2026-09-21). The rescue must NOT fire for a row stamped as VENDOR
    /// PAYLOAD, because CLAUDE.md §1 scopes these findings to "user files and non-system directories"
    /// and a vendor payload root is neither.
    ///
    /// MEASURED cause on the W15 real-host run: W-VENDORROOT stamped 425 Document Content rows and 93
    /// survived, rescued by 178 Medium PII hits that were every one an EMAIL ADDRESS IN A COPYRIGHT
    /// HEADER inside software Git ships — 'kenw@sybase.com' (Unicode Inc., 1999) in antiword's ISO-8859
    /// tables, the Vim maintainers in vim91/doc. The engine was right that those are email addresses;
    /// they are the vendor's notices, and they were resurrecting exactly the bundled documentation the
    /// rule exists to remove.</summary>
    [Fact]
    public async Task A_scored_finding_does_not_rescue_a_vendor_payload_row()
    {
        const string path = @"C:\Program Files\Git\mingw64\share\antiword\8859-10.txt";
        var vendorRow = StampedRow("Document Content", path);
        var fields = new Dictionary<string, string?>(vendorRow.Fields)
        {
            ["noise_reason"] = "under Program Files, Program Files (x86) or ProgramData — Windows' own "
                               + "reserved vendor-payload roots (W-VENDORROOT).",
        };

        var facts = await RunAsync(new[] { vendorRow with { Fields = fields } }, new[] { ScoredFinding(path) });

        // The finding still ships — an analyzer's output is never dropped.
        Assert.Contains(facts, f => f.ModuleId == "analyzers.keywordhash");
        // The vendor row it names does not.
        Assert.DoesNotContain(facts, f =>
            f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == path);
    }

    /// <summary>The half that matters more, and the one §2a exists for: a SUSPECT-WRITABLE bucket is
    /// classified rather than hard-excluded precisely so a scored hit inside it still surfaces. If this
    /// ever fails, the vendor carve-out above has been widened into the net itself.</summary>
    [Fact]
    public async Task A_scored_finding_still_rescues_a_suspect_writable_row()
    {
        const string path = @"C:\Users\suspect\AppData\Local\Temp\payload.txt";
        var facts = await RunAsync(new[] { StampedRow("Files", path) }, new[] { ScoredFinding(path) });

        Assert.Contains(facts, f =>
            f.ModuleId == "crossplatform.osmetrics" && f.Fields.GetValueOrDefault("path") == path);
    }

    // ---- W-FINDING-2: the rescue must reach a row that has no path at all ------------------------

    /// <summary>The artifact this floor was most needed on cannot use it: 2,586 of 3,563 deleted $MFT
    /// records carry NO resolved path, because the directory that held them was deleted too. A
    /// known-bad hash on a deleted, unallocated executable is exactly the case the floor exists for,
    /// and a path-keyed rescue can never reach one. The content hash is the correlator that can.</summary>
    [Fact]
    public async Task A_scored_hash_rescues_a_PATHLESS_row_carrying_the_same_content()
    {
        const string sha = "aa11bb22cc33dd44ee55ff6677889900aa11bb22cc33dd44ee55ff6677889900";

        var pathless = new Fact("crossplatform.osmetrics", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["path"] = null,                      // the parent chain is gone -- the whole problem
                ["file_name"] = "payload.exe",
                ["sha256"] = sha,
                [NoiseClass] = "system-noise",
                ["noise_reason"] = "OS self-maintenance, content still addressable",
            });
        var finding = ScoredFinding(null) with
        {
            Fields = new Dictionary<string, string?> { ["sha256"] = sha, ["path"] = null },
        };

        var facts = await RunAsync(new[] { pathless }, new[] { finding });

        Assert.Contains(facts, f =>
            f.SubArtifact == "NTFS $MFT (Deleted)" && f.Fields.GetValueOrDefault("file_name") == "payload.exe");
    }

    /// <summary>The other half, so the hash correlator cannot quietly disable the noise drop the way a
    /// pathless PATH match would: a row whose hash nothing scored is still removed.</summary>
    [Fact]
    public async Task A_pathless_row_whose_hash_nothing_scored_is_still_dropped()
    {
        var pathless = new Fact("crossplatform.osmetrics", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["path"] = null,
                ["file_name"] = "ordinary.tmp",
                ["sha256"] = "1111111111111111111111111111111111111111111111111111111111111111",
                [NoiseClass] = "system-noise",
                ["noise_reason"] = "OS self-maintenance, content still addressable",
            });
        var finding = ScoredFinding(null) with
        {
            Fields = new Dictionary<string, string?>
            {
                ["sha256"] = "2222222222222222222222222222222222222222222222222222222222222222",
            },
        };

        var facts = await RunAsync(new[] { pathless }, new[] { finding });

        Assert.DoesNotContain(facts, f =>
            f.SubArtifact == "NTFS $MFT (Deleted)" && f.Fields.GetValueOrDefault("file_name") == "ordinary.tmp");
    }

    /// <summary>A LOW hash finding must not rescue either — the Medium+ bar applies to the hash
    /// correlator exactly as M-FINDING-2 established it applies to the path one.</summary>
    [Fact]
    public async Task A_low_severity_hash_finding_does_not_rescue_a_pathless_row()
    {
        const string sha = "bb11bb22cc33dd44ee55ff6677889900aa11bb22cc33dd44ee55ff6677889900";

        var pathless = new Fact("crossplatform.osmetrics", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["path"] = null,
                ["file_name"] = "low.bin",
                ["sha256"] = sha,
                [NoiseClass] = "system-noise",
                ["noise_reason"] = "OS self-maintenance",
            });
        var finding = ScoredFinding(null) with
        {
            Fields = new Dictionary<string, string?> { ["sha256"] = sha },
            Severity = Severity.Low,
        };

        var facts = await RunAsync(new[] { pathless }, new[] { finding });

        Assert.DoesNotContain(facts, f =>
            f.SubArtifact == "NTFS $MFT (Deleted)" && f.Fields.GetValueOrDefault("file_name") == "low.bin");
    }

    /// <summary>Correlation engine §3.8 keep-cited: a stamped row a correlated finding cites survives, and the keep is disclosed.</summary>
    [Fact]
    public void A_cited_noise_row_is_kept_and_an_uncited_one_still_drops()
    {
        var cited = Cite(StampedRow("Files", "/var/log/cited.log"), "corr-0001");
        var uncited = StampedRow("Files", "/var/log/uncited.log");
        var fp = new FootprintLog();

        var kept = ScanRunner.DropSystemNoise(new[] { cited, uncited }, fp);

        Assert.Single(kept);
        Assert.Equal("/var/log/cited.log", kept[0].Fields["path"]);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("1 classified fact(s) were KEPT because a correlated finding cites"));
    }

    private static Fact Cite(Fact f, string refs) =>
        f with { Fields = new Dictionary<string, string?>(f.Fields) { [ReportBudget.FindingRefsField] = refs } };

    /// <summary>A whitespace finding_refs is not a citation; the row still drops.</summary>
    [Fact]
    public void A_blank_finding_refs_does_not_keep_a_noise_row()
    {
        var row = Cite(StampedRow("Files", "/var/log/blank.log"), " ");

        Assert.Empty(ScanRunner.DropSystemNoise(new[] { row }, new FootprintLog()));
    }

    /// <summary>A byte-identical copy in a classified bucket is rescued by the Medium+ hit on its content: through alsoFoundAt, and past its cap through same_content_as.</summary>
    [Fact]
    public void A_copy_named_by_a_medium_hit_is_rescued()
    {
        var listed = StampedRow("Document Content", "/Users/x/Library/Caches/a.txt");
        var pastCap = StampedRow("Document Content", "/Users/x/.cache/a.txt") is var r
            ? r with { Fields = new Dictionary<string, string?>(r.Fields) { ["same_content_as"] = "/Users/x/Documents/a.txt" } } : r;
        var unrelated = StampedRow("Document Content", "/Users/x/.cache/b.txt");
        var hit = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Documents/a.txt", ["matchKind"] = "pii:Email", ["alsoFoundAt"] = "/Users/x/Library/Caches/a.txt", ["scoredAt"] = "/Users/x/Library/Caches/a.txt" }) { Severity = Severity.Medium };

        var kept = ScanRunner.DropSystemNoise(new[] { listed, pastCap, unrelated, hit }, new FootprintLog());

        Assert.Contains(kept, f => f.Fields.GetValueOrDefault("path") == "/Users/x/Library/Caches/a.txt");
        Assert.Contains(kept, f => f.Fields.GetValueOrDefault("path") == "/Users/x/.cache/a.txt");
        Assert.DoesNotContain(kept, f => f.Fields.GetValueOrDefault("path") == "/Users/x/.cache/b.txt");
    }
}
