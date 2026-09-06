using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #19 (docs/gateways/triage-noise-reduction.md). The invariant every test here defends is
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
    public void Budget_carries_every_flagged_fact_regardless_of_the_cap()
    {
        // 10 unflagged + 5 High, cap of 3. The floor must survive in full; only unflagged facts are
        // allowed to be dropped. This is the property that makes the cap defensible at all.
        var facts = new List<Fact>();
        for (var i = 0; i < 10; i++)
            facts.Add(Fact("NTFS $MFT (Deleted)", $@"C:\x\{i}.txt"));
        for (var i = 0; i < 5; i++)
            facts.Add(Fact("NTFS $MFT (Deleted)", $@"C:\evidence\{i}.jpg", Severity.High));

        var (carried, truncations) = ReportBudget.Apply(facts, perSubArtifactCap: 3);

        Assert.Equal(5, carried.Count(f => f.Severity == Severity.High));
        Assert.Single(truncations);
        Assert.Equal(15, truncations[0].Total);
        Assert.Equal(carried.Count, truncations[0].Carried);
        Assert.True(carried.Count < facts.Count);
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
        Assert.Contains("NOT reached", ReportBudget.DescribeForFootprint(Array.Empty<FactTruncation>(), 5000, 12));
        var trimmed = new[] { new FactTruncation("m", "NTFS $MFT (Deleted)", 5000, 200000) };
        var text = ReportBudget.DescribeForFootprint(trimmed, 5000, 203411);
        Assert.Contains("facts.json", text);
        Assert.Contains("195000", text.Replace(",", ""));
    }
}
