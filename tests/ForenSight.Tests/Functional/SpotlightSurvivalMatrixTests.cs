using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Survival matrix for the mac-sp-* (S1-S9) noise rules: every rule fires on its own tree, and none of them eats a near-miss user path.</summary>
public sealed class SpotlightSurvivalMatrixTests
{
    private const string Sub = "Spotlight Store";

    private static Fact Row(string path, Severity? severity = null, string sub = Sub) =>
        new("macos.artifacts.lab", sub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["reconstructed_path"] = path, ["file_name"] = Path.GetFileName(path), ["open_count"] = "1" /* isolates the path rules from S10 */ }) { Severity = severity };

    private static bool IsNoise(Fact f) =>
        NoiseClassifier.Classify(new[] { f }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog())[0]
            .Fields.ContainsKey(NoiseClassifier.NoiseClassField);

    private static IReadOnlyList<NoiseRule> SpotlightRules() =>
        NoiseClassifier.LoadRules("/nonexistent-sidecar").Set.Rules.Where(r => r.Id.StartsWith("mac-sp-", StringComparison.Ordinal)).ToList();

    /// <summary>A concrete path the glob must match: wildcards replaced by plain names, a file placed under the trailing /**.</summary>
    private static string PositiveFor(string glob) =>
        ("/Users/u/" + glob[3..]).Replace("/**/", "/mid/").Replace("/**", "/f.txt").Replace("?*", "a").Replace("*", "mid");

    public static IEnumerable<object[]> RuleIds() => SpotlightRules().Select(r => new object[] { r.Id });

    private static NoiseRule Rule(string id) => SpotlightRules().Single(r => r.Id == id);

    [Fact]
    public void The_embedded_set_carries_all_eight_groups_scoped_to_the_spotlight_store()
    {
        var rules = SpotlightRules();
        Assert.Equal(75, rules.Count); // matches the plan build-status block
        Assert.All(rules, r => { Assert.Equal("Spotlight Store", r.Sub); Assert.Equal("MacOS", r.Os); Assert.StartsWith("**/", r.Glob); });
        for (int s = 1; s <= 9; s++) Assert.Contains(rules, r => r.Id.StartsWith($"mac-sp-s{s}-", StringComparison.Ordinal));
        Assert.Equal(rules.Count, rules.Select(r => r.Id).Distinct().Count());
    }

    [Theory, MemberData(nameof(RuleIds))]
    public void Every_rule_fires_on_its_own_tree(string id)
    {
        var path = PositiveFor(Rule(id).Glob);
        Assert.True(IsNoise(Row(path)), $"{id}: {Rule(id).Glob} did not classify {path}");
    }

    [Theory, MemberData(nameof(RuleIds))]
    public void Every_rule_spares_the_container_row_itself(string id)
    {
        var tree = PositiveFor(Rule(id).Glob);
        var own = tree[..tree.LastIndexOf('/')]; // the directory the rule is about, with nothing under it
        if (own.Contains("/Library/Logs/")) return; // its own row sits under S4's Library/Logs/**
        Assert.False(IsNoise(Row(own)), $"{id}: {Rule(id).Glob} classified the container row {own}");
    }

    [Theory, MemberData(nameof(RuleIds))]
    public void Every_rule_yields_to_a_medium_or_higher_score_but_not_to_low(string id)
    {
        var path = PositiveFor(Rule(id).Glob);
        Assert.False(IsNoise(Row(path, Severity.Medium)), id);
        Assert.False(IsNoise(Row(path, Severity.High)), id);
        Assert.False(IsNoise(Row(path, Severity.CriticalFde)), id);
        Assert.False(IsNoise(Row(path, Severity.CriticalIoc)), id);
        Assert.True(IsNoise(Row(path, Severity.Low)), id);
    }

    [Theory, MemberData(nameof(RuleIds))]
    public void Every_rule_is_inert_on_other_sub_artifacts(string id)
    {
        var path = PositiveFor(Rule(id).Glob);
        // FSEvents and Document Content carry their own scoped copies of some trees, so only subs with none are probed.
        // Premise corrected: an unscoped rule may legitimately match a non-Spotlight row's path, so the probe asks only whether THIS Spotlight-scoped rule fired.
        foreach (var sub in new[] { "Browsing History", "" })
        {
            var f = NoiseClassifier.Classify(new[] { Row(path, sub: sub) }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog())[0];
            var reason = f.Fields.GetValueOrDefault(NoiseClassifier.NoiseReasonField) ?? "";
            Assert.DoesNotContain($"[{id}]", reason, StringComparison.Ordinal);
        }
    }

    [Theory, MemberData(nameof(RuleIds))]
    public void Every_rule_with_a_literal_folder_name_spares_a_lookalike_folder(string id)
    {
        var segs = Rule(id).Glob.Split('/').Where(s => s != "**").ToArray();
        if (segs.Any(s => s.Contains('*') || s.Contains('?'))) return; // wildcard rules have hand-written near-misses below
        if (segs[..^1].Contains("Logs")) return; // sub-trees of Library/Logs are S4 noise through their parent
        var last = segs[^1];
        foreach (var lookalike in new[] { last + "x", "x" + last, last + "-notes", last.TrimStart('.') + ".txt" })
        {
            var path = "/Users/u/Documents/" + string.Join('/', segs[..^1].Append(lookalike)) + "/report.docx";
            Assert.False(IsNoise(Row(path)), $"{id}: {Rule(id).Glob} classified lookalike {path}");
        }
    }

    [Theory]
    // S1: names that merely contain the package-tree word
    [InlineData("/Users/u/Documents/node_modules_backup/notes.txt")]
    [InlineData("/Users/u/Documents/my-venv/notes.txt")]
    [InlineData("/Users/u/Documents/site-packages.txt")]
    [InlineData("/Users/u/Documents/pycache/a.py")]
    [InlineData("/Users/u/Documents/venv.docx")]
    [InlineData("/Users/u/Documents/.venv")]
    // S2: wildcard and spaced browser-storage names
    [InlineData("/Users/u/Documents/Dawn story/ch1.docx")]
    [InlineData("/Users/u/Documents/MyGPUCache/a.txt")]
    [InlineData("/Users/u/Documents/Cache Data/a.txt")]
    [InlineData("/Users/u/Documents/Code Cache notes/a.txt")]
    [InlineData("/Users/u/Library/Application Support/App/Partitions")]
    [InlineData("/Users/u/Library/Application Support/Partitions.txt")]
    [InlineData("/Users/u/Documents/Local Storage Report.pdf")]
    // S3: extension code only, not the id/version rows or a user folder with the same name
    [InlineData("/Users/u/Library/Application Support/Google/Chrome/Default/Extensions/abcd/1.0")]
    [InlineData("/Users/u/Library/Application Support/Extensions/abcd")]
    [InlineData("/Users/u/Documents/Extensions/id/1.0/contract.pdf")]
    // S4: logs
    [InlineData("/Users/u/Library/Logs")]
    [InlineData("/Users/u/Library/Logsheet/a.txt")]
    [InlineData("/Users/u/Documents/Logs/diary.txt")]
    [InlineData("/Users/u/Library/Log/a.txt")]
    // S5: vendor trees
    [InlineData("/Users/u/Library/Application Support/GForceX/a.txt")]
    [InlineData("/Users/u/Library/Application Support/Ableton Projects/song.als")]
    [InlineData("/Users/u/Library/Audio/Sounds/clip.wav")]
    [InlineData("/Users/u/Library/Audio/Plug-Ins-backup/x.txt")]
    [InlineData("/Users/u/Documents/GForce notes/a.txt")]
    [InlineData("/Users/u/Library/Containers/com.apple.AMPArtworkAgentX/a.txt")]
    // S6: toolchains
    [InlineData("/Users/u/Documents/.rustup-notes/a.txt")]
    [InlineData("/Users/u/Documents/anaconda3-notes/a.txt")]
    [InlineData("/Users/u/Documents/dotnet/a.txt")]
    [InlineData("/Users/u/Library/Java/Notes/a.txt")]
    [InlineData("/Users/u/.cargo")]
    // S7: bundles
    [InlineData("/Users/u/Documents/.app/a.txt")]
    [InlineData("/Users/u/Documents/Foo.apple/a.txt")]
    [InlineData("/Users/u/Documents/Foo.application/a.txt")]
    [InlineData("/Users/u/Documents/My App/a.txt")]
    [InlineData("/Users/u/Documents/archive.framework.zip")]
    [InlineData("/Users/u/Documents/Foo.xpc")]
    [InlineData("/Users/u/Documents/.xpc/a.txt")]
    // S9: build output and bundled runtimes, not user folders that share a word
    [InlineData("/Users/u/Documents/obj-notes.txt")]
    [InlineData("/Users/u/Desktop/bin/Release notes.pdf")]
    [InlineData("/Users/u/Documents/Debug/report.docx")]
    [InlineData("/Users/u/Documents/bin/Debug")]
    [InlineData("/Users/u/Documents/matplotlib-notes/a.txt")]
    [InlineData("/Users/u/Documents/Python.framework.zip")]
    [InlineData("/Users/u/Documents/_rels-backup/a.xml")]
    // S8: caches
    [InlineData("/Users/u/Library/Caches")]
    [InlineData("/Users/u/Library/Cachesx/a.txt")]
    [InlineData("/Users/u/Documents/Caches/a.txt")]
    [InlineData("/Users/u/Library/Cache/a.txt")]
    // ordinary user material in the places users actually work
    [InlineData("/Users/u/Desktop/Screenshot 2026-10-09 at 8.57.53 PM.png")]
    [InlineData("/Users/u/Downloads/installer.dmg")]
    [InlineData("/Users/u/Documents/Taxes/2025/return.pdf")]
    [InlineData("/Users/u/Library/Mobile Documents/com~apple~CloudDocs/notes.txt")]
    public void Near_miss_user_paths_survive(string path) => Assert.False(IsNoise(Row(path)), path);

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("/")]
    [InlineData("//")]
    [InlineData("\\Users\\u\\node_modules\\x.js")]    // a backslash path is normalised, and still matches
    public void Degenerate_paths_never_throw(string path) => _ = IsNoise(Row(path));

    [Fact]
    public void A_missing_reconstructed_path_is_never_classified()
    {
        var f = new Fact("m", Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["file_name"] = "node_modules" });
        Assert.False(IsNoise(f));
    }

    [Fact]
    public void A_backslash_form_of_a_package_tree_is_still_noise_and_a_lookalike_is_not()
    {
        Assert.True(IsNoise(Row("\\Users\\u\\proj\\node_modules\\x.js")));
        Assert.False(IsNoise(Row("\\Users\\u\\proj\\node_modules_x\\x.js")));
    }

    [Fact]
    public void Glob_matching_is_not_exponential_on_a_long_path_with_repeated_literal_segments()
    {
        // ponytail: a 4-wildcard rule over 400 repeated segments; the bound is wall time, not a count.
        var path = "/Users/u/" + string.Concat(Enumerable.Repeat("Application Support/Extensions/id/", 400)) + "z.txt";
        var sw = Stopwatch.StartNew();
        _ = IsNoise(Row(path));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"classifying one long path took {sw.Elapsed}");

        var miss = "/Users/u/" + string.Concat(Enumerable.Repeat("Application Support/", 400)) + "z.txt";
        sw.Restart();
        _ = IsNoise(Row(miss));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10), $"classifying one non-matching long path took {sw.Elapsed}");
    }

    [Fact]
    public void A_two_thousand_row_mixed_batch_is_stable_and_order_independent()
    {
        var noisy = Enumerable.Range(0, 1000).Select(i => Row($"/Users/u/proj{i}/node_modules/p/i.js"));
        var user = Enumerable.Range(0, 1000).Select(i => Row($"/Users/u/Documents/proj{i}/node_modules_x/i.js"));
        var facts = noisy.Concat(user).ToList();
        var forward = NoiseClassifier.Classify(facts, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        var backward = NoiseClassifier.Classify(facts.AsEnumerable().Reverse().ToList(), HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.Equal(1000, forward.Count(f => f.Fields.ContainsKey(NoiseClassifier.NoiseClassField)));
        Assert.Equal(1000, backward.Count(f => f.Fields.ContainsKey(NoiseClassifier.NoiseClassField)));
        Assert.All(forward.Take(1000), f => Assert.True(f.Fields.ContainsKey(NoiseClassifier.NoiseClassField)));
        Assert.All(forward.Skip(1000), f => Assert.False(f.Fields.ContainsKey(NoiseClassifier.NoiseClassField)));
    }
}
