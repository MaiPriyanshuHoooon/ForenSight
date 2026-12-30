using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #19 (docs/decisions/triage-noise-reduction.md). The invariant every test here defends is
/// the one the gateway was written around: **noise reduction must never lose evidence.** The
/// classifier only ever tags, and the report budget can only ever drop facts nothing flagged.
/// </summary>
public sealed class NoiseAndBudgetTests
{
    private static Fact Fact(string sub, string path, Severity? severity = null, string? timestamp = null)
    {
        var fields = new Dictionary<string, string?> { ["path"] = path };
        if (timestamp is not null)
            fields["modified_utc"] = timestamp;
        return new Fact("windows.artifacts", sub,
            severity is null ? FactClassification.SystemContextMetric : FactClassification.ThreatAnomaly,
            fields, severity);
    }

    // ---- classifier ----

    [Fact]
    public void Classifier_tags_high_churn_paths_and_never_drops_a_fact()
    {
        var facts = new[]
        {
            Fact("Prefetch", @"C:\Windows\WinSxS\amd64_something\file.dll"),
            Fact("Prefetch", @"C:\Users\suspect\Documents\ledger.xlsx"),
        };
        var result = NoiseClassifier.Classify(facts, HostOs.Windows, null, "/nonexistent-sidecar", new FootprintLog());

        Assert.Equal(2, result.Count); // nothing removed — the whole point
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
        Assert.Contains("win-winsxs", result[0].Fields[NoiseClassifier.NoiseReasonField]);
        Assert.False(result[1].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void Classifier_never_classifies_a_flagged_fact_as_noise()
    {
        // The anti-forensics case the gateway names: something hidden in a temp directory that an
        // analyzer scored. It must stay visible by default, noise rule or not.
        var facts = new[] { Fact("Keyword Hits", @"C:\Windows\Temp\evidence.jpg", Severity.High) };
        var result = NoiseClassifier.Classify(facts, HostOs.Windows, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData(null, true)]                    // finished: a document with no match is excluded
    [InlineData("Analyser failed", false)]      // crashed: "no match" was never established, so the document stays
    public void Documents_with_no_match_are_excluded_only_when_matching_finished(string? incomplete, bool excluded)
    {
        var doc = new Fact("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = "/Users/x/Documents/letter.pdf", ["text_content"] = "A plain letter about the weather." });
        var runs = new[] { new ModuleRun("analyzers.keywordhash", "Keyword Matches", incomplete, IsAnalyzer: true) };
        var result = AnalysisPostPass.Apply(new[] { doc }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog(), modulesRun: runs);
        var kept = result.Single(f => f.SubArtifact == "Document Content");
        Assert.Equal(excluded, kept.Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void Recency_is_off_unless_a_cutoff_is_supplied_and_never_classifies_an_undated_fact()
    {
        var old = Fact("Prefetch", @"C:\Users\x\a.txt", timestamp: "2001-01-01T00:00:00Z");
        var undated = Fact("Prefetch", @"C:\Users\x\b.txt");

        var off = NoiseClassifier.Classify(new[] { old }, HostOs.Windows, null, "/nope", new FootprintLog());
        Assert.False(off[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));

        var cutoff = DateTimeOffset.UtcNow.AddDays(-30);
        var on = NoiseClassifier.Classify(new[] { old, undated }, HostOs.Windows, cutoff, "/nope", new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassStale, on[0].Fields[NoiseClassifier.NoiseClassField]);
        // "we could not date it" must never read as "it is old".
        Assert.False(on[1].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void Recency_reads_the_mft_walks_own_timestamp_names()
    {
        // The $MFT deleted-entry walk is the biggest fact source on a full-system scan and names its
        // timestamps after STANDARD_INFORMATION, not the generic 'modified_utc'. If this regresses,
        // --since silently skips 200,000 records and still looks like it worked.
        var mftRecord = new Fact("crossplatform.deletedfiles", "NTFS $MFT (Deleted)",
            FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["file_name"] = "old.txt", ["si_modified_utc"] = "2001-01-01T00:00:00Z" });
        var result = NoiseClassifier.Classify(
            new[] { mftRecord }, HostOs.Windows, DateTimeOffset.UtcNow.AddDays(-30), "/nope", new FootprintLog());
        Assert.Equal(NoiseClassifier.ClassStale, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    [Fact]
    public void Rules_are_os_gated()
    {
        var facts = new[] { Fact("Prefetch", @"C:\Windows\WinSxS\x\y.dll") };
        var onMac = NoiseClassifier.Classify(facts, HostOs.MacOS, null, "/nope", new FootprintLog());
        Assert.False(onMac[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    // ---- §10.8: the 13 new macOS "Document Content"-scoped vendor-path rules -------------------

    [Theory]
    [InlineData(@"/Users/x/Library/Containers/com.macosgame.iwallpaper/Data/Documents/Images/a.png")]
    [InlineData(@"/Library/Audio/Plug-Ins/VST3/mvMeter2.vst3/Contents/Resources/x.png")]
    [InlineData(@"/Library/Application Support/Avid/Audio/Plug-Ins/LALA.aaxplugin/Contents/Resources/x.png")]
    [InlineData(@"/Library/Application Support/MeldaProduction/LICENCE.TXT")]
    [InlineData(@"/Library/Application Support/Line 6/Helix Native/res/HX_ModelCatalog.json")]
    [InlineData(@"/Library/Application Support/GForce/Axxess/Patches/Sad Sax.xml")]
    [InlineData(@"/Users/x/Library/Containers/com.apple.AMPArtworkAgent/Data/Documents/artwork/a.jpeg")]
    [InlineData(@"/Library/Application Support/iZotope/RX 11 Audio Editor/Presets/x.xml")]
    [InlineData(@"/Users/x/Library/Logs/NGL/NGLClient_CCLibrary13.14 2021-12-01.log")]
    [InlineData(@"/Library/Application Support/iLifeMediaBrowser/Plug-Ins/x.ilmbplugin/Contents/Resources/x.tiff")]
    [InlineData(@"/Users/x/Library/Application Support/com.apple.wallpaper/aerials/thumbnails/a.png")]
    [InlineData(@"/Users/x/Library/Safari/Touch Icons Cache/Images/a.png")]
    [InlineData(@"/Users/x/Library/Logs/com.spitfireaudio/spitfireaudio2025-05-14.log")]
    public void Document_content_vendor_rules_classify_on_macos(string path)
    {
        var facts = new[] { Fact("Document Content", path) };
        var result = NoiseClassifier.Classify(facts, HostOs.MacOS, null, "/nope", new FootprintLog());

        Assert.True(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField), $"expected '{path}' to classify");
        Assert.Equal(NoiseClassifier.ClassSystemChurn, result[0].Fields[NoiseClassifier.NoiseClassField]);
    }

    [Fact]
    public void Document_content_vendor_rules_never_drop_the_fact()
    {
        var facts = new[] { Fact("Document Content", "/Library/Application Support/GForce/Axxess/Patches/x.xml") };
        var result = NoiseClassifier.Classify(facts, HostOs.MacOS, null, "/nope", new FootprintLog());
        Assert.Single(result); // classified, never removed — the one invariant this whole file defends
    }

    [Fact]
    public void Document_content_vendor_rules_are_sub_scoped_not_applied_to_other_artifacts()
    {
        // §10.8: these are the FIRST "sub"-scoped macOS rules. A path shaped like a vendor plugin
        // tree must not be hidden on some OTHER sub-artifact that happens to share the same path
        // field — only Document Content is in scope.
        var facts = new[] { Fact("Persistence", "/Library/Application Support/GForce/Axxess/Patches/x.xml") };
        var result = NoiseClassifier.Classify(facts, HostOs.MacOS, null, "/nope", new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Fact]
    public void Document_content_vendor_rules_are_os_gated_to_macos()
    {
        var facts = new[] { Fact("Document Content", "/Library/Application Support/GForce/Axxess/Patches/x.xml") };
        var result = NoiseClassifier.Classify(facts, HostOs.Windows, null, "/nope", new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField));
    }

    [Theory]
    [InlineData(@"/Users/x/Dropbox/Mac/Downloads/report.pdf")]
    [InlineData(@"/Users/x/Dropbox/Mac/Desktop/Me/Stolen memories/Mishri/photo.jpg")]
    [InlineData(@"/Users/x/Library/Mobile Documents/com~apple~CloudDocs/Mishri/note.txt")]
    [InlineData(@"/Users/x/Desktop/Me/College Memories/Photos/img.jpg")]
    [InlineData(@"/Users/x/Downloads/invoice.pdf")]
    public void Document_content_vendor_rules_never_touch_a_genuine_user_content_path(string path)
    {
        // §10.8's own false-positive check, pinned as a regression test: every one of these markers
        // was explicitly verified to have zero overlap with the 13 rules on the real baseline host.
        var facts = new[] { Fact("Document Content", path) };
        var result = NoiseClassifier.Classify(facts, HostOs.MacOS, null, "/nope", new FootprintLog());
        Assert.False(result[0].Fields.ContainsKey(NoiseClassifier.NoiseClassField), $"'{path}' must never classify as noise");
    }

    [Theory]
    [InlineData("**/Windows/Temp/**", "c:/windows/temp/a.txt", true)]
    [InlineData("**/Windows/Temp/**", "c:/windows/temporary/a.txt", false)]
    [InlineData("**/Library/Caches/**", "/users/x/library/caches/deep/nested/f", true)]
    [InlineData("**/proc/**", "/home/user/procmail/x", false)]
    public void Glob_spans_separators_only_for_double_star(string glob, string path, bool expected)
    {
        Assert.Equal(expected, NoiseClassifier.GlobMatches(glob, path));
    }

    // ---- report budget ----

    [Fact]
    public void Budget_gives_flagged_facts_first_claim_but_the_cap_is_absolute()
    {
        // 10 unflagged + 5 High, cap of 3. Findings take every slot before anything unflagged does —
        // but the cap holds at 3, it is not overshot. Operator decision 2026-09-13, after a real sweep
        // rendered an 8,102-row "PII Hit" table under a 5,000 cap because every row was a finding.
        var facts = new List<Fact>();
        for (var i = 0; i < 10; i++)
            facts.Add(Fact("NTFS $MFT (Deleted)", $@"C:\x\{i}.txt"));
        for (var i = 0; i < 5; i++)
            facts.Add(Fact("NTFS $MFT (Deleted)", $@"C:\evidence\{i}.jpg", Severity.High));

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 3);

        Assert.Equal(3, carried.Count);
        Assert.Equal(3, carried.Count(f => f.Severity == Severity.High)); // findings won every slot
        Assert.Single(truncations);
        Assert.Equal(15, truncations[0].Total);
        Assert.Equal(3, truncations[0].Carried);
    }

    [Fact]
    public void Budget_trims_the_floor_from_its_least_severe_end()
    {
        // A table whose findings alone exceed the cap keeps the most severe: Critical, then High,
        // then Medium. What it drops is always the least severe of them, never an arbitrary slice.
        var facts = new List<Fact>
        {
            Fact("PII Hit", "m1", Severity.Medium),
            Fact("PII Hit", "h1", Severity.High),
            Fact("PII Hit", "m2", Severity.Medium),
            Fact("PII Hit", "c1", Severity.CriticalIoc),
            Fact("PII Hit", "m3", Severity.Medium),
        };

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 2);

        Assert.Equal(2, carried.Count);
        Assert.Contains(carried, f => f.Severity == Severity.CriticalIoc);
        Assert.Contains(carried, f => f.Severity == Severity.High);
        Assert.DoesNotContain(carried, f => f.Severity == Severity.Medium);
        Assert.Equal(5, truncations[0].Total);
    }

    // The cap is absolute for EVERY sub-artifact — no table anywhere in the exhibit exceeds it,
    // whatever mix of severities and classifications feeds it.
    [Fact]
    public void No_sub_artifact_ever_exceeds_the_cap()
    {
        var facts = new List<Fact>();
        foreach (var sub in new[] { "PII Hit", "Document Content", "macOS FSEvents" })
            for (var i = 0; i < 400; i++)
                facts.Add(Fact(sub, $"{sub}-{i}", i % 3 == 0 ? Severity.High : i % 3 == 1 ? Severity.Medium : null));

        var (carried, _) = ReportBudget.Apply(facts, perSubArtifactCap: 100);

        foreach (var group in carried.GroupBy(f => f.SubArtifact))
            Assert.True(group.Count() <= 100, $"{group.Key} carried {group.Count()}");
    }

    [Fact]
    public void Budget_drops_noise_before_unclassified_facts()
    {
        var clean = Fact("Prefetch", @"C:\Users\x\real.txt");
        var noisy = Fact("Prefetch", @"C:\Windows\WinSxS\x.dll");
        var classified = NoiseClassifier.Classify(new[] { noisy, clean }, HostOs.Windows, null, "/nope", new FootprintLog());

        var (carried, _) = ReportBudget.Apply(classified, perSubArtifactCap: 1);
        Assert.Single(carried);
        Assert.Equal(@"C:\Users\x\real.txt", carried[0].Fields["path"]);
    }

    [Fact]
    public void Budget_is_a_no_op_below_the_cap_and_preserves_order()
    {
        var facts = new List<Fact> { Fact("Prefetch", "a"), Fact("Prefetch", "b"), Fact("Prefetch", "c") };
        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 5000);
        Assert.Empty(truncations);
        Assert.Equal(new[] { "a", "b", "c" }, carried.Select(f => f.Fields["path"]));
    }

    [Fact]
    public void Footprint_wording_states_the_outcome_either_way()
    {
        Assert.Contains("not reached", ReportBudget.DescribeForFootprint(Array.Empty<FactTruncation>(), 5000, 12));
        var trimmed = new[] { new FactTruncation("m", "NTFS $MFT (Deleted)", 5000, 200000) };
        var text = ReportBudget.DescribeForFootprint(trimmed, 5000, 203411);
        Assert.Contains("facts.json", text);
        Assert.Contains("195000", text.Replace(",", ""));
    }

    // ---- document/non-document partitioning (the real-report "PII Hit" banner bug) ----

    private static Fact AnalyzerHit(string sub, string path, bool documentHit, Severity severity = Severity.Medium) =>
        new("crossplatform.piianalyzer", sub, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["path"] = path,
                ["matchKind"] = "pii:Email",
                ["sourceModuleId"] = documentHit ? ReportBudget.ContentExtractionModuleId : "windows.artifacts",
            }, severity);

    [Fact]
    public void Document_and_non_document_hits_in_one_sub_artifact_are_capped_and_reported_separately()
    {
        // The measured shape: 13,219 document hits (found inside an extracted file), 129 found
        // elsewhere — same numbers docs/manual/12-data-formats.md's bug report cites, cap 5,000.
        var facts = new List<Fact>();
        for (var i = 0; i < 13219; i++) facts.Add(AnalyzerHit("PII Hit", $"doc-{i}", documentHit: true));
        for (var i = 0; i < 129; i++) facts.Add(AnalyzerHit("PII Hit", $"rest-{i}", documentHit: false));

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 5000);

        // Non-document partition is under the cap: carried whole, no truncation for it.
        Assert.Equal(129, carried.Count(f => f.Fields["sourceModuleId"] != ReportBudget.ContentExtractionModuleId));
        // Document partition is over the cap: trimmed to exactly 5,000, on its own truncation record.
        Assert.Equal(5000, carried.Count(f => f.Fields["sourceModuleId"] == ReportBudget.ContentExtractionModuleId));

        var docTruncation = Assert.Single(truncations);
        Assert.Equal("document", docTruncation.View);
        Assert.Equal("PII Hit", docTruncation.SubArtifact);
        Assert.Equal(5000, docTruncation.Carried);
        Assert.Equal(13219, docTruncation.Total);

        // The rest partition never appears in truncations at all -- it was never trimmed, so a
        // consumer keying a banner off (ModuleId, SubArtifact, View: null) finds nothing and shows
        // no banner, which is correct: nothing was dropped from that view.
        Assert.DoesNotContain(truncations, t => t.View is null);
    }

    [Fact]
    public void Both_partitions_can_be_trimmed_independently_with_their_own_cap()
    {
        var facts = new List<Fact>();
        for (var i = 0; i < 8000; i++) facts.Add(AnalyzerHit("PII Hit", $"doc-{i}", documentHit: true));
        for (var i = 0; i < 6000; i++) facts.Add(AnalyzerHit("PII Hit", $"rest-{i}", documentHit: false));

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 5000);

        Assert.Equal(10000, carried.Count); // 5,000 + 5,000, each partition capped on its own
        Assert.Equal(2, truncations.Count);
        var doc = Assert.Single(truncations, t => t.View == "document");
        var rest = Assert.Single(truncations, t => t.View is null);
        Assert.Equal((5000, 8000), (doc.Carried, doc.Total));
        Assert.Equal((5000, 6000), (rest.Carried, rest.Total));
    }

    [Fact]
    public void A_sub_artifact_with_no_document_hits_is_unaffected_by_partitioning()
    {
        var facts = Enumerable.Range(0, 7000).Select(i => AnalyzerHit("PII Hit", $"p-{i}", documentHit: false)).ToList();
        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 5000);

        Assert.Equal(5000, carried.Count);
        var only = Assert.Single(truncations);
        Assert.Null(only.View);
        Assert.Equal(7000, only.Total);
    }

    private static Fact ContentBody(string path) =>
        new(ReportBudget.ContentExtractionModuleId, "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path });

    [Fact]
    public void Content_facts_are_budgeted_as_no_findings_and_files_with_surviving_hits_are_not_carried()
    {
        // 30 files, hits on the first 10 (all carried); cap 15 -> 20 no-findings files trimmed to 15.
        var facts = new List<Fact>();
        for (var i = 0; i < 30; i++) facts.Add(ContentBody($"f-{i}"));
        for (var i = 0; i < 10; i++) facts.Add(AnalyzerHit("PII Hit", $"f-{i}", documentHit: true));

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 15);

        var content = carried.Where(f => f.ModuleId == ReportBudget.ContentExtractionModuleId).ToList();
        var noFindings = Assert.Single(truncations, t => t.View == "no-findings");
        Assert.Equal((15, 20), (noFindings.Carried, noFindings.Total));
        Assert.Equal(noFindings.Carried, content.Count); // shown == banner Carried
        Assert.DoesNotContain(content, f => int.Parse(f.Fields["path"]!.Split('-')[1]) < 10);
        var withHits = Assert.Single(truncations, t => t.View == "with-hits");
        Assert.Equal((0, 10), (withHits.Carried, withHits.Total));
    }

    [Fact]
    public void A_file_whose_hits_were_all_trimmed_counts_as_no_findings_like_the_front_end_sees_it()
    {
        var facts = new List<Fact> { ContentBody("a"), ContentBody("b"), ContentBody("c"), ContentBody("d") };
        facts.Add(AnalyzerHit("PII Hit", "a", documentHit: true, Severity.High));
        facts.Add(AnalyzerHit("PII Hit", "b", documentHit: true, Severity.Medium));

        var (carried, _) = ReportBudget.Apply(facts, perSubArtifactCap: 3);

        // Cap 3 keeps a's hit and... content group is 4 > 3, so only files without a CARRIED hit remain.
        var paths = carried.Where(f => f.ModuleId == ReportBudget.ContentExtractionModuleId).Select(f => f.Fields["path"]).ToList();
        Assert.Equal(new[] { "c", "d" }, paths);
    }

    /// <summary>Correlation engine §3.8: a cited fact is floor, so it wins a slot over uncited rows under the cap.</summary>
    [Fact]
    public void Budget_counts_a_cited_fact_as_floor()
    {
        var facts = new List<Fact>();
        for (var i = 0; i < 10; i++)
            facts.Add(Fact("NTFS $MFT (Deleted)", $@"C:\x\{i}.txt"));
        var cited = Fact("NTFS $MFT (Deleted)", @"C:\cited.txt");
        facts.Add(cited with { Fields = new Dictionary<string, string?>(cited.Fields) { [ReportBudget.FindingRefsField] = "corr-0001" } });

        var (carried, _) = ReportBudget.Apply(facts, perSubArtifactCap: 1);

        Assert.Equal(@"C:\cited.txt", Assert.Single(carried).Fields["path"]);
    }
}
