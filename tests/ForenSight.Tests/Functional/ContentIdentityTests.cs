using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Global content identity (docs/manual/13-architecture.md §13.7a): hash once, extract one file per content, link copies by SHA-256.</summary>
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
        Assert.Equal(1, identity.Counters().UniqueSizeSkipped);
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
        Assert.Contains("1 read in full instead (first copy did not extract without error: 1)", Assert.Single(context.Footprint.Snapshot(), e => e.Detail.Contains("content identity")).Detail);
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
        Fact Leader(string path, string sha) => new(module, "Document Content", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path, ["format"] = "text", ["text_content"] = "plain prose with nothing to match", ["source_doc_sha256"] = sha });
        var hit = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly, new Dictionary<string, string?> { ["path"] = "/Users/x/Documents/a.txt", ["matchKind"] = "pii:Email" });
        var withHit = NoiseClassifier.Classify(new[] { Leader("/Users/x/Documents/a.txt", new string('a', 64)), ContentExtraction.BuildCopyFact(module, "/Users/x/Desktop/a.txt", "text", new string('a', 64), "/Users/x/Documents/a.txt"), hit }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.All(withHit.Where(f => f.SubArtifact == "Document Content"), f => Assert.Equal("yes", f.Fields[NoiseClassifier.EntityHitsField]));
        var noHit = NoiseClassifier.Classify(new[] { Leader("/Users/x/Documents/b.txt", new string('b', 64)), ContentExtraction.BuildCopyFact(module, "/Users/x/Desktop/b.txt", "text", new string('b', 64), "/Users/x/Documents/b.txt") }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.All(noHit, f => Assert.Equal(NoiseClassifier.ClassSystemNoise, f.Fields[NoiseClassifier.NoiseClassField]));
    }

    // ---- review fixes (round 7) ----

    [Fact]
    public void A_copy_carries_its_leaders_concealment_signals_and_is_never_no_signal()
    {
        const string module = "crossplatform.contentextraction";
        var sha = new string('e', 64);
        var leader = new Fact(module, "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Documents/vault.pdf", ["format"] = "pdf", ["extraction_error"] = "password-protected", ["content_class"] = "BINARY / ENCRYPTED_BLOB", ["content_class_reason"] = "high entropy", ["source_doc_sha256"] = sha });
        var copy = ContentExtraction.BuildCopyFact(module, "/Users/x/Desktop/vault.pdf", "pdf", sha, "/Users/x/Documents/vault.pdf", leader);
        Assert.Equal("password-protected", copy.Fields["extraction_error"]);
        Assert.Equal("BINARY / ENCRYPTED_BLOB", copy.Fields["content_class"]);
        Assert.Equal("high entropy", copy.Fields["content_class_reason"]);
        var classified = NoiseClassifier.Classify(new[] { leader, copy }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.All(classified, f => Assert.False(f.Fields.ContainsKey(NoiseClassifier.NoiseClassField)));
    }

    [Fact]
    public async Task A_copy_of_a_ciphertext_file_keeps_the_content_class_through_the_module()
    {
        using var dir = new TempDirectory();
        var blob = new byte[4096];
        new Random(11).NextBytes(blob);
        File.WriteAllBytes(Path.Combine(dir.Path, "a.txt"), blob);
        File.WriteAllBytes(Path.Combine(dir.Path, "b.txt"), blob);
        var facts = await new ContentExtractionModule().CollectAsync(NewContext(dir.Path), CancellationToken.None);
        var copy = Assert.Single(facts, ContentExtraction.IsCopyFact);
        Assert.Equal("BINARY / ENCRYPTED_BLOB", copy.Fields.GetValueOrDefault("content_class"));
    }

    [Theory]
    [InlineData(null, "p", "p", "unreadable at copy time")]
    [InlineData("p", "p", null, "first copy did not extract without error")]
    [InlineData("q", "p", "q", "copy changed since the identity pass")]
    [InlineData("p", "p", "q", "first copy's recorded digest differs")]
    [InlineData("p", "p", "p", null)]
    public void A_copy_borrows_its_leaders_result_only_when_every_digest_agrees(string? current, string planned, string? leaderSha, string? expected)
    {
        var outcome = leaderSha is null ? null : new ContentExtractionModule.LeaderOutcome(ContentExtractionModule.LeaderOutcomeKind.Kept, false, null, null, leaderSha);
        Assert.Equal(expected, ContentExtractionModule.CopyFallbackReason(current, planned, outcome));
    }

    [Fact]
    public void A_leader_that_produced_no_rows_is_transient_so_its_copies_extract_themselves()
    {
        var outcome = ContentExtractionModule.LeaderOutcome.Of("/x/a.txt", Array.Empty<Fact>(), Array.Empty<Fact>());
        Assert.Equal(ContentExtractionModule.LeaderOutcomeKind.Transient, outcome.Kind);
        Assert.Equal("first copy did not extract without error", ContentExtractionModule.CopyFallbackReason("p", "p", outcome));
    }

    [Fact]
    public void A_copy_whose_digest_differs_from_its_leaders_inherits_neither_its_hit_nor_its_text()
    {
        const string module = "crossplatform.contentextraction";
        var leader = new Fact(module, "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Documents/a.txt", ["format"] = "text", ["text_content"] = "owner@example-corp.com", ["source_doc_sha256"] = new string('a', 64) });
        var stale = ContentExtraction.BuildCopyFact(module, "/Users/x/Desktop/a.txt", "text", new string('b', 64), "/Users/x/Documents/a.txt");
        var hit = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly, new Dictionary<string, string?> { ["path"] = "/Users/x/Documents/a.txt", ["matchKind"] = "pii:Email" });
        var classified = NoiseClassifier.Classify(new[] { leader, stale, hit }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.Equal("none", classified.Single(f => f.Fields.GetValueOrDefault("path") == "/Users/x/Desktop/a.txt" && f.SubArtifact == "Document Content").Fields[NoiseClassifier.EntityHitsField]);
        Assert.Empty(ForenSight.Modules.Search.ContentIndexModel.LeaderTexts(new[] { leader, stale }));
        var good = ContentExtraction.BuildCopyFact(module, "/Users/x/Downloads/a.txt", "text", new string('a', 64), "/Users/x/Documents/a.txt");
        var texts = ForenSight.Modules.Search.ContentIndexModel.LeaderTexts(new[] { leader, good });
        Assert.Equal("owner@example-corp.com", texts[ForenSight.Modules.Search.ContentIndexModel.CopyKey(good)!.Value]);
    }

    [Fact]
    public void A_copy_listed_in_alsoFoundAt_counts_as_a_path_with_a_finding()
    {
        const string module = "crossplatform.contentextraction";
        var row = new Fact(module, "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Desktop/copy-a.txt", ["format"] = "text", ["text_content"] = "nothing to see" });
        var hit = new Fact("analyzers.keywordhash", "PII Hit", FactClassification.ThreatAnomaly, new Dictionary<string, string?>
            { ["path"] = "/Users/x/Documents/a.txt", ["matchKind"] = "pii:Email", ["alsoFoundAt"] = "/Users/x/Desktop/copy-a.txt; and 3 more" });
        var classified = NoiseClassifier.Classify(new[] { row, hit }, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
        Assert.Equal("yes", classified.Single(f => f.SubArtifact == "Document Content").Fields[NoiseClassifier.EntityHitsField]);
        Assert.Equal(new[] { "/a", "/b" }, ScanRunner.AlsoFoundAtPaths("/a; /b; and 2 more"));   // the trailing count is not a path
    }

    [Fact]
    public async Task A_cancelled_caller_does_not_leave_a_cancelled_hash_cached()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "a.txt");
        File.WriteAllText(path, "bytes");
        var identity = ContentIdentity.For(NewContext(dir.Path));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => identity.Sha256Async(path, cancelled.Token));
        Assert.Equal(64, (await identity.Sha256Async(path, CancellationToken.None))!.Length);
    }

    [Fact]
    public async Task The_leader_prefers_a_copy_under_a_user_document_root()
    {
        using var dir = new TempDirectory();
        string Make(string name) { var p = Path.Combine(dir.Path, name); File.WriteAllText(p, "twin-body"); return p; }
        var cache = Make("cache.txt");
        var user = Make("user.txt");
        var later = Make("later.txt");
        var plan = await ContentIdentity.For(NewContext(dir.Path)).PlanAsync(new[] { cache, user, later }, (_, _) => true, 2, CancellationToken.None, preferLeader: p => p != cache);
        Assert.Equal(user, plan.LeaderOf[cache]);
        Assert.Equal(user, plan.LeaderOf[later]);   // first preferred in candidate order, not the last
        Assert.Equal(plan.ShaOf[cache], plan.ShaOf[user]);
    }

    [Fact]
    public void File_hash_records_only_files_content_extraction_will_open()
    {
        using var dir = new TempDirectory();
        var image = Path.Combine(dir.Path, "a.png");
        var text = Path.Combine(dir.Path, "a.txt");
        File.WriteAllBytes(image, new byte[] { 0, 0xFE, 1, 2, 3, 4, 5 });   // not the format's own header, so File Hash does not skip it as inert
        File.WriteAllBytes(text, new byte[] { 0, 0xFE, 1, 2, 3, 4, 5, 6 });
        var context = NewContext(dir.Path);   // OcrEnabled = false: Content Extraction never opens the image
        FileHashProvider.ComputeHashFacts("test.filehash", new (string, long?)[] { (image, null), (text, null) }, sizeIndex: null, context);
        var identity = ContentIdentity.For(context);
        var before = identity.Counters().Hashed;
        _ = identity.Sha256Async(text, CancellationToken.None).Result;
        Assert.Equal(before, identity.Counters().Hashed);      // served from the memo
        _ = identity.Sha256Async(image, CancellationToken.None).Result;
        Assert.Equal(before + 1, identity.Counters().Hashed);  // never recorded, so hashed now
    }

    [Fact]
    public void Yara_folds_only_on_the_facts_sha256_never_on_md5()
    {
        var sha = new string('a', 64);
        var leaders = KeywordHashAnalyzerModule.YaraLeaderOf(new (string, string, HashAlgoKind, string?)[]
        {
            ("/a", "m1", HashAlgoKind.Md5, null), ("/b", "m1", HashAlgoKind.Md5, null),   // same MD5, no SHA-256: scanned separately
            ("/c", sha, HashAlgoKind.Sha256, sha), ("/d", "m2", HashAlgoKind.Md5, sha.ToUpperInvariant()),
        });
        Assert.Equal(new Dictionary<string, string> { ["/d"] = "/c" }, leaders);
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

    // ---- a read that never returns (the 2026-11-14 freeze) ----

    private static string MakeFifo(string dir, string name)
    {
        var fifo = Path.Combine(dir, name);
        var psi = new System.Diagnostics.ProcessStartInfo("mkfifo") { UseShellExecute = false };
        psi.ArgumentList.Add(fifo);
        using (var mk = System.Diagnostics.Process.Start(psi)!) mk.WaitForExit();
        return fifo;
    }

    // Releases a reader parked in open(2) on the FIFO, so the test leaves no blocked thread behind.
    private static void Unblock(string fifo) =>
        Task.Run(() => { try { using var w = File.OpenHandle(fifo, FileMode.Open, FileAccess.Write, FileShare.ReadWrite); } catch (IOException) { } }).Wait(TimeSpan.FromSeconds(5));

    [Fact]
    public async Task A_hash_whose_read_never_returns_is_bounded_and_the_file_is_treated_as_unique()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var a = MakeFifo(dir.Path, "a.txt");
        var b = MakeFifo(dir.Path, "b.txt");   // same size (0) as a, so both are pre-hashed, and opening either blocks until a writer appears
        var identity = new ContentIdentity { Deadline = TimeSpan.FromSeconds(1) };
        try
        {
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var plan = await identity.PlanAsync(new[] { a, b }, (_, _) => true, workers: 2, CancellationToken.None);
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(15), $"PlanAsync took {watch.Elapsed}");
            Assert.Empty(plan.LeaderOf);   // neither is a copy: each goes to the extractor as unique
            Assert.Empty(plan.ShaOf);
            Assert.Equal(OperatingSystem.IsLinux() ? 0 : 2, identity.Counters().TimedOut);   // Linux ReadOnlyOpen refuses a FIFO at open (O_NONBLOCK + S_IFREG), so nothing blocks
            watch.Restart();
            Assert.Null(await identity.Sha256Async(a, CancellationToken.None));   // the next caller is not parked behind the blocked read
            Assert.True(watch.Elapsed < TimeSpan.FromSeconds(1), $"second caller waited {watch.Elapsed}");
        }
        finally { Unblock(a); Unblock(b); }
    }

    [Fact]
    public void A_fifo_candidate_is_never_read_and_the_skip_is_disclosed()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var doc = Path.Combine(dir.Path, "doc.txt");
        File.WriteAllText(doc, "words");
        var fifo = MakeFifo(dir.Path, "pipe.txt");
        var footprint = new FootprintLog();
        var kept = ContentExtractionModule.ReadableCandidates(new List<string> { fifo, doc }, footprint, "crossplatform.contentextraction", workers: 2);
        Assert.Equal(new[] { doc }, kept);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("1 special file(s) were not read", StringComparison.Ordinal));
        if (OperatingSystem.IsMacOS())
            Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("0 cloud-only file(s) were not read", StringComparison.Ordinal));
    }

    [Fact]
    public void Dataless_detection_reads_st_flags_and_a_local_file_is_not_cloud_only()
    {
        using var dir = new TempDirectory();
        var local = Path.Combine(dir.Path, "local.pdf");
        File.WriteAllBytes(local, new byte[4096]);
        Assert.False(HostFileStat.IsDataless(local));
        Assert.False(HostFileStat.IsDataless(Path.Combine(dir.Path, "missing.pdf")));
        Assert.True(ContentExtraction.WillBeOpened(local, 4096, ocrEnabled: false));   // the dataless gate does not shut out a local document
        if (OperatingSystem.IsMacOS())
            Assert.True(HostFileStat.TryGetDarwinFlags(local, out _, out var size) && size == 4096);
        else
            Assert.False(HostFileStat.TryGetDarwinFlags(local, out _, out _));   // no st_flags off macOS: never reported dataless
    }
}
