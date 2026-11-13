using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Global content identity (docs/PLAN-CONTENT-IDENTITY.md): hash once, extract one file per content, link copies by SHA-256.</summary>
[Collection("RealWindowsVolume")]
public sealed class ContentIdentityTests
{
    private static CollectionContext NewContext(string target) => new()
    {
        TargetPath = target,
        OutputDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-fake-output-" + Guid.NewGuid().ToString("N")),
        Progress = new ProgressBroadcaster(),
        Footprint = new FootprintLog(),
        HostOs = HostOsDetector.Current,
        LabMode = true,
        ContentExtractionEnabled = true,
        OcrEnabled = false,
        SidecarBaseDirectory = Path.Combine(Path.GetTempPath(), "forensight-tests-empty-sidecar-" + Guid.NewGuid().ToString("N")),
    };

    // ---- the service ----

    [Fact]
    public async Task One_file_is_read_once_under_concurrency()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "a.txt");
        File.WriteAllText(path, "same bytes");
        var identity = ContentIdentity.For(NewContext(dir.Path));
        var shas = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => identity.Sha256Async(path, CancellationToken.None)));
        Assert.All(shas, s => Assert.Equal(shas[0], s));
        Assert.Equal(64, shas[0]!.Length);
        Assert.Equal(1, identity.Counters().Hashed);
    }

    [Fact]
    public async Task A_changed_size_or_mtime_is_hashed_again_and_an_unreadable_file_is_null()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "a.txt");
        File.WriteAllText(path, "one");
        var identity = ContentIdentity.For(NewContext(dir.Path));
        var first = await identity.Sha256Async(path, CancellationToken.None);
        File.WriteAllText(path, "three");   // size moved
        var second = await identity.Sha256Async(path, CancellationToken.None);
        Assert.NotEqual(first, second);
        File.WriteAllText(path, "other");   // same size as "three", new mtime
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddHours(-3));
        var third = await identity.Sha256Async(path, CancellationToken.None);
        Assert.NotEqual(second, third);
        Assert.Equal(3, identity.Counters().Hashed);
        Assert.Null(await identity.Sha256Async(Path.Combine(dir.Path, "missing.txt"), CancellationToken.None));
    }

    [Fact]
    public async Task The_leader_is_the_first_copy_in_candidate_order_and_unique_sizes_are_never_hashed()
    {
        using var dir = new TempDirectory();
        string Make(string name, string body) { var p = Path.Combine(dir.Path, name); File.WriteAllText(p, body); return p; }
        var a = Make("a.txt", "twin-body");
        var unique = Make("unique.txt", "a body of a size nobody else has");
        var b = Make("b.txt", "twin-body");
        var c = Make("c.txt", "twin-body");
        var differentSameSize = Make("d.txt", "twin-bod!");
        var identity = ContentIdentity.For(NewContext(dir.Path));
        var plan = await identity.PlanAsync(new[] { c, a, unique, b, differentSameSize }, (_, _) => true, workers: 4, CancellationToken.None);
        Assert.Equal(c, plan.LeaderOf[a]);   // candidate order decides, not the alphabet
        Assert.Equal(c, plan.LeaderOf[b]);
        Assert.False(plan.LeaderOf.ContainsKey(c));
        Assert.False(plan.LeaderOf.ContainsKey(differentSameSize));   // same size, different bytes: not a copy
        Assert.Equal(1, plan.UniqueSizeSkipped);
        Assert.Equal(4, identity.Counters().Hashed);   // the unique-size file was never read
    }

    // ---- the module ----

    [Fact]
    public async Task A_sweep_of_100_documents_and_100_copies_extracts_each_content_once_and_keeps_every_path()
    {
        using var dir = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(dir.Path, "Documents"));
        Directory.CreateDirectory(Path.Combine(dir.Path, "Downloads"));
        for (var i = 0; i < 100; i++)
        {
            var body = $"report number {i} for the quarterly review, owner contact desk{i}@example-corp.com";
            File.WriteAllText(Path.Combine(dir.Path, "Documents", $"doc{i:D3}.txt"), body);
            File.WriteAllText(Path.Combine(dir.Path, "Downloads", $"doc{i:D3} (1).txt"), body);
        }
        var context = NewContext(dir.Path);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);
        var rows = facts.Where(f => f.SubArtifact == "Document Content" && f.Fields.ContainsKey("source_doc_sha256")).ToList();
        Assert.Equal(200, rows.Count);   // every path still has its own row
        var withText = rows.Where(f => !string.IsNullOrEmpty(f.Fields.GetValueOrDefault("text_content"))).ToList();
        var copies = rows.Where(ContentExtraction.IsCopyFact).ToList();
        Assert.Equal(100, withText.Count);
        Assert.Equal(100, copies.Count);
        Assert.All(copies, c =>
        {
            Assert.Null(c.Fields.GetValueOrDefault("text_content"));
            Assert.Equal(ContentExtraction.CopyExtractionMethod, c.Fields["extraction_method"]);
            Assert.False(string.IsNullOrEmpty(c.Fields["source_root"]));   // per-path provenance survives
            Assert.Null(c.Severity);
            var leader = Assert.Single(withText, w => w.Fields["path"] == c.Fields["same_content_as"]);
            Assert.Equal(leader.Fields["source_doc_sha256"], c.Fields["source_doc_sha256"]);
        });
        var line = Assert.Single(context.Footprint.Snapshot(), e => e.Detail.Contains("content identity"));
        Assert.Contains("100 byte-identical copy file(s) were not re-extracted", line.Detail);
        Assert.Contains("(100 reported as a light row", line.Detail);
    }

    [Fact]
    public async Task A_leader_whose_extraction_failed_does_not_pass_its_failure_to_its_copies()
    {
        using var dir = new TempDirectory();
        var truncated = new byte[400];
        new Random(7).NextBytes(truncated);
        Array.Copy("%PDF-1.4\n"u8.ToArray(), truncated, 9);
        File.WriteAllBytes(Path.Combine(dir.Path, "a.pdf"), truncated);
        File.WriteAllBytes(Path.Combine(dir.Path, "b.pdf"), truncated);
        var context = NewContext(dir.Path);
        var facts = await new ContentExtractionModule().CollectAsync(context, CancellationToken.None);
        Assert.DoesNotContain(facts, ContentExtraction.IsCopyFact);
        Assert.Equal(2, facts.Count(f => f.Fields.GetValueOrDefault("extraction_error") is { Length: > 0 }));   // each read its own body
        Assert.Contains("1 read in full because the first copy's extraction did not complete cleanly", Assert.Single(context.Footprint.Snapshot(), e => e.Detail.Contains("content identity")).Detail);
    }

    [Fact]
    public void The_textless_filter_keeps_a_copy_row()
    {
        var copy = ContentExtraction.BuildCopyFact("m", "/x/b.txt", "text", new string('a', 64), "/x/a.txt");
        Assert.True(new ContentExtractionModule.TextlessFilter().Keep(copy));
    }

    // ---- analyzer fold ----

    [Fact]
    public async Task A_hit_in_the_first_copys_text_lists_every_copy_path_on_the_one_finding()
    {
        var sha = new string('c', 64);
        var text = "contact owner@example-corp.com";
        var leader = new Fact("crossplatform.contentextraction", "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Documents/a.txt", ["format"] = "text", ["text_content"] = text, ["source_doc_sha256"] = sha });
        var copyA = ContentExtraction.BuildCopyFact("crossplatform.contentextraction", "/Users/x/Downloads/a (1).txt", "text", sha, "/Users/x/Documents/a.txt");
        var copyB = ContentExtraction.BuildCopyFact("crossplatform.contentextraction", "/Users/x/Desktop/a.txt", "text", sha, "/Users/x/Documents/a.txt");
        var ctx = new AnalysisContext { Facts = new[] { leader, copyA, copyB }, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = "/nonexistent-sidecar" };
        var hits = (await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None)).Where(h => h.Fields.GetValueOrDefault("matchKind") == "pii:Email").ToList();
        var hit = Assert.Single(hits);
        Assert.Equal("3", hit.Fields["pathCount"]);
        Assert.Contains("/Users/x/Downloads/a (1).txt", hit.Fields["alsoFoundAt"]);
        Assert.Contains("/Users/x/Desktop/a.txt", hit.Fields["alsoFoundAt"]);
    }

    [Fact]
    public void A_copy_row_is_noise_only_when_its_first_copy_had_no_hit()
    {
        const string module = "crossplatform.contentextraction";
        Fact Leader(string path) => new(module, "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path, ["format"] = "text", ["text_content"] = "plain prose with nothing to match" });
        var hit = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly, new Dictionary<string, string?> { ["path"] = "/Users/x/Documents/a.txt", ["matchKind"] = "pii:Email" });
        var withHit = NoiseClassifier.Classify(new[] { Leader("/Users/x/Documents/a.txt"), ContentExtraction.BuildCopyFact(module, "/Users/x/Desktop/a.txt", "text", new string('a', 64), "/Users/x/Documents/a.txt"), hit }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.All(withHit.Where(f => f.SubArtifact == "Document Content"), f => Assert.Equal("yes", f.Fields[NoiseClassifier.EntityHitsField]));
        var noHit = NoiseClassifier.Classify(new[] { Leader("/Users/x/Documents/b.txt"), ContentExtraction.BuildCopyFact(module, "/Users/x/Desktop/b.txt", "text", new string('b', 64), "/Users/x/Documents/b.txt") }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.All(noHit, f => Assert.Equal(NoiseClassifier.ClassSystemNoise, f.Fields[NoiseClassifier.NoiseClassField]));
    }

    // ---- correlation join ----

    [Fact]
    public void The_sha256_normaliser_accepts_only_a_real_64_digit_digest_and_folds_case()
    {
        var lower = new string('a', 64);
        Assert.Equal(lower, JoinKeys.Sha256(lower.ToUpperInvariant()));
        Assert.Equal(lower, JoinKeys.Sha256("  " + lower + " "));
        Assert.Null(JoinKeys.Sha256(new string('0', 64)));
        Assert.Null(JoinKeys.Sha256(new string('a', 40)));   // a SHA-1 is not a SHA-256
        Assert.Null(JoinKeys.Sha256(new string('g', 64)));
        Assert.Null(JoinKeys.Sha256(null));
    }

    [Fact]
    public void File_hash_and_document_content_rows_join_through_the_sha256_slot()
    {
        foreach (var (module, sub) in new[] { ("crossplatform.filecategory", "File Hash"), ("crossplatform.contentextraction", "Document Content") })
        {
            var proj = Assert.Single(CorrelationTable.Projections[(module, sub)]);
            Assert.Contains(proj.Keys!, k => k.Kind == JoinKind.Sha1 && k.Norm == Norm.Sha256);
        }
        Assert.Equal(CorrelationTable.Coverage.Projected, CorrelationTable.StatusOf("Document Content"));
    }
}
