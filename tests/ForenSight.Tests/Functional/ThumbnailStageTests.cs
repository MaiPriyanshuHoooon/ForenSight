using System.Diagnostics;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Tests.ForensicIntegrity;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.Formats.Gif;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #16 (docs/gateways/critical-hits-thumbnails.md §5 Option B / §6.1) — the post-analyzer
/// thumbnail pass, exercised directly against a synthetic <see cref="Fact"/> list (§4.8's contained
/// alternative to driving a whole CLI scan). Everything under test is on a generated scratch
/// directory: no real case data, no real image ever leaves a fixture.
/// </summary>
public sealed class ThumbnailStageTests : IDisposable
{
    // No test here is about the 10 s render watchdog, and a loaded osx runner took 17 s on one GIF frame (v0.9.10 run 1).
    private readonly TimeSpan _deadline = ThumbnailStage.RenderDeadline;
    public ThumbnailStageTests() => ThumbnailStage.RenderDeadline = TimeSpan.FromSeconds(120);
    public void Dispose() => ThumbnailStage.RenderDeadline = _deadline;

    private static Fact Flagged(string path, Severity severity = Severity.High) =>
        new("test.module", "Hash Set Match", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["path"] = path, ["reason"] = "synthetic", ["sourceModuleId"] = "crossplatform.filecategory" }, severity);

    private static string WritePng(string dir, string name, int w, int h, bool alpha)
    {
        var path = Path.Combine(dir, name);
        if (alpha)
        {
            using var img = new Image<Rgba32>(w, h, new Rgba32(10, 200, 255, 128));
            img.SaveAsPng(path);
        }
        else
        {
            using var img = new Image<Rgb24>(w, h, new Rgb24(10, 200, 255));
            img.SaveAsJpeg(path);
        }
        return path;
    }

    [Fact]
    public void FlaggedImage_GetsBoundedThumbnail_AndDisclosesTheRead()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "evidence.jpg", 900, 450, alpha: false);
        var footprint = new FootprintLog();

        var result = ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, footprint);

        Assert.Contains(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        var thumb = result[0].Fields[ThumbnailStage.ThumbnailField];
        Assert.False(string.IsNullOrWhiteSpace(thumb));
        Assert.Equal("image/jpeg", result[0].Fields[ThumbnailStage.MimeField]);
        // The original fields survive — this stage adds, never replaces.
        Assert.Equal(path, result[0].Fields["path"]);

        // ≤640px longest edge, verified by decoding what we actually emitted.
        using var decoded = Image.Load(Convert.FromBase64String(thumb!));
        Assert.True(Math.Max(decoded.Width, decoded.Height) <= 640,
            $"thumbnail is {decoded.Width}x{decoded.Height}, over the 640px cap");
        Assert.Equal(2.0, (double)decoded.Width / decoded.Height, precision: 1); // aspect ratio preserved

        // §4.5: the extra target read is disclosed, never silent.
        Assert.Contains(footprint.Snapshot(),
            e => e.ModuleId == ThumbnailStage.ModuleId && e.Detail.Contains("evidence.jpg"));
    }

    [Fact]
    public void SourceWithAlpha_IsReEncodedAsPng()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "alpha.png", 300, 300, alpha: true);

        var result = ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, new FootprintLog());

        Assert.Equal("image/png", result[0].Fields[ThumbnailStage.MimeField]);
    }

    [Fact]
    public void NonQualifyingFacts_AreNeverTouched()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "low.jpg", 300, 300, alpha: false);

        // A Low fact with a perfectly good image path is out of scope — severity gates this, not path
        // validity (amended 2026-11-12: the floor is now Medium). A Medium hit on a NON-image file is
        // also never opened: it has no picture to preview.
        var textPath = Path.Combine(dir.Path, "notes.txt");
        File.WriteAllText(textPath, "synthetic");
        var mediumSeverity = Flagged(textPath, Severity.Medium);
        var lowSeverity = Flagged(path, Severity.Low);
        // ...as is a collector fact with no severity at all...
        var unscored = new Fact("test.module", "Volumes", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path });
        // ...as is a CriticalFde OR CriticalIoc volume/process-level fact with NO path field at all
        // (§0.1: correct, not a gap — nothing to read, so nothing is ever attempted).
        var volumeLevel = new Fact("test.module", "Active Full-Disk Encryption", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["volume"] = "/dev/disk1" }, Severity.CriticalFde);
        var iocNoPath = new Fact("test.module", "Established Outbound Connection", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["remote"] = "203.0.113.7:443" }, Severity.CriticalIoc);

        var footprint = new FootprintLog();
        var result = ThumbTestHarness.AttachAndInline(
            new[] { mediumSeverity, lowSeverity, unscored, volumeLevel, iocNoPath }, footprint);

        Assert.All(result, f => Assert.DoesNotContain(ThumbnailStage.ThumbnailField, f.Fields.Keys));
        Assert.All(result, f => Assert.DoesNotContain(ThumbnailStage.FileField, f.Fields.Keys));
        // No thumbnail attempt means no read at all — only the run summary is recorded, no per-file
        // "opened" line. Load-bearing proof that a path-less Critical fact is never opened.
        Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("READ-ONLY"));
    }

    [Fact]
    public void SourceOverTheSizeCap_IsSkipped_WithoutDecoding()
    {
        using var dir = new TempDirectory();
        // §4.6 belt 1 / §6.1.4: 25MB source-size cap, checked on stream.Length BEFORE any decode
        // attempt — so this fixture doesn't need to be a valid image at all, just over the ceiling.
        var path = Path.Combine(dir.Path, "oversized.jpg");
        File.WriteAllBytes(path, new byte[25 * 1024 * 1024 + 1]);

        var footprint = new FootprintLog();
        var result = ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, footprint);

        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.MimeField, result[0].Fields.Keys);
        // Still disclosed as an attempted-and-skipped read, distinct from the "never attempted"
        // non-qualifying-fact case above — the file WAS opened (to stat its length), just not decoded.
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("source-size window"));
    }

    [Fact]
    public void UndecodableAndMissingFiles_LeaveTheFactUnmodified_WithoutThrowing()
    {
        using var dir = new TempDirectory();
        // Hostile-input shapes (§4.6 belt 3): an image extension over non-image bytes (the §0.1
        // encrypted-file case), an empty file, and a path whose file no longer exists.
        var notAnImage = Path.Combine(dir.Path, "encrypted.jpg");
        File.WriteAllBytes(notAnImage, new byte[] { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33 });
        var empty = Path.Combine(dir.Path, "empty.png");
        File.WriteAllBytes(empty, Array.Empty<byte>());
        var missing = Path.Combine(dir.Path, "gone.png");
        var good = WritePng(dir.Path, "good.jpg", 400, 400, alpha: false);

        var facts = new[] { Flagged(notAnImage), Flagged(empty), Flagged(missing), Flagged(good) };
        var result = ThumbTestHarness.AttachAndInline(facts, new FootprintLog());

        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, result[1].Fields.Keys);
        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, result[2].Fields.Keys);
        // Per-FILE containment, not per-batch: the good file after three bad ones still gets its thumbnail.
        Assert.Contains(ThumbnailStage.ThumbnailField, result[3].Fields.Keys);
    }

    [Fact]
    public void DecompressionBomb_IsRejectedFromTheHeader_WithoutDecoding()
    {
        using var dir = new TempDirectory();
        // A real bomb: a tiny single-colour PNG declaring a canvas far past the 40MP cap. Written via
        // ImageSharp itself so the header is genuinely valid — the guard must reject it on the DECLARED
        // dimensions, not on a malformed-file exception.
        var path = Path.Combine(dir.Path, "bomb.png");
        using (var img = new Image<Rgb24>(7000, 7000, new Rgb24(0, 0, 0)))
            img.SaveAsPng(path);
        Assert.True(new FileInfo(path).Length < 1024 * 1024, "fixture should be small on disk, like a real bomb");

        var footprint = new FootprintLog();
        var result = ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, footprint);

        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("decompression-bomb guard"));
    }

    /// <summary>Security-audit gate (Gateway #16 round 2, blocking finding #1) regression test: a
    /// multi-frame GIF whose SINGLE-frame declared canvas clears the 40MP cap, but whose TOTAL
    /// across all frames would not, must decode in bounded time and memory — proof the fix (forcing
    /// first-frame-only decoding, not merely re-checking a declared count) actually took effect,
    /// not just that a cap exists somewhere. The auditor's own PoC (60 frames of 6000x6000) took
    /// 12.5s/1.5GB RSS pre-fix and 209ms post-fix; this uses a smaller fixture for test-suite speed
    /// but the SAME shape (single frame well under the cap, frame count high enough that decoding
    /// every frame would be orders of magnitude slower than decoding one).</summary>
    [Fact]
    public void MultiFrameGif_OnlyDecodesTheFirstFrame_NotEveryDeclaredFrame()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "animated.gif");
        const int frameCount = 40;
        const int side = 2000; // 4,000,000px/frame — comfortably under the 40MP single-frame cap
        using (var img = new Image<Rgb24>(side, side, new Rgb24(10, 200, 255)))
        {
            for (var i = 1; i < frameCount; i++)
                img.Frames.CreateFrame();
            Assert.Equal(frameCount, img.Frames.Count); // the fixture really is 40 frames
            img.SaveAsGif(path, new GifEncoder());
        }

        var footprint = new FootprintLog();
        var result = ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, footprint);

        Assert.Contains(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        // The property, counted rather than timed. This used to assert "< 3s" as a proxy for "one
        // frame", and a loaded win-x64 runner took 6.8s decoding the ONE frame — a stopwatch on
        // shared CI measures the runner, not the code. The fixture has 40 frames; the
        // configuration the stage decodes with must yield exactly one.
        using var decoded = Image.Load(ThumbnailStage.FirstFrameOnly, path);
        Assert.Equal(1, decoded.Frames.Count);
    }

    /// <summary>Security-audit gate (Gateway #16 round 2, medium finding #4): once the total embedded
    /// base64 across a scan crosses the budget, remaining qualifying facts fall back to badge-only
    /// (no thumbnail attempted for them) rather than growing the report/facts.json unboundedly.</summary>
    [Fact]
    public void TotalEmbeddedBytesBudget_StopsAttachingFurtherThumbnails_OnceExceeded()
    {
        using var dir = new TempDirectory();
        var originalBudget = ThumbnailStage.MaxTotalEmbeddedBytes;
        // Lowered so this test stays fast and small — same test-seam idiom as
        // HashsetLoader.MaxHashsetEntries in KeywordHashFixRoundTests. A handful of small thumbnails
        // easily clears a tiny budget without needing dozens of MB of real fixture images.
        ThumbnailStage.MaxTotalEmbeddedBytes = 40_000;
        try
        {
            var facts = new List<Fact>();
            for (var i = 0; i < 10; i++)
                facts.Add(Flagged(WritePng(dir.Path, $"evidence-{i}.jpg", 500, 500, alpha: false)));

            var footprint = new FootprintLog();
            var result = ThumbTestHarness.AttachAndInline(facts, footprint);

            var withThumbnail = result.Count(f => f.Fields.ContainsKey(ThumbnailStage.ThumbnailField));
            var withoutThumbnail = result.Count - withThumbnail;
            // Some got a thumbnail, some didn't — proves the budget actually bit partway through a
            // real scan rather than either never engaging or blocking everything from the start.
            Assert.True(withThumbnail > 0, "expected at least the first fact to get a thumbnail before the tiny budget was reached");
            Assert.True(withoutThumbnail > 0, "expected the budget to actually cut off later facts — every fact got a thumbnail, so the budget never engaged");
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("embedded-thumbnail budget"));
        }
        finally
        {
            ThumbnailStage.MaxTotalEmbeddedBytes = originalBudget;
        }
    }

    /// <summary>Security-audit gate (Gateway #16 round 2, blocking finding #2): the disclosure must
    /// not assert a timestamp guarantee the read path cannot actually make — a plain FileStream read
    /// has no O_NOATIME-equivalent, so atime MAY move depending on OS/mount policy. The old wording
    /// ("no timestamp mutation") was flatly false on a strictatime/relatime mount; this pins the
    /// corrected wording so the claim can't quietly regress back to the false one.</summary>
    [Fact]
    public void FootprintDisclosure_DoesNotClaimAtimeIsNeverMutated()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "disclosure.jpg", 200, 200, alpha: false);
        var footprint = new FootprintLog();

        ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, footprint);

        var entry = Assert.Single(footprint.Snapshot(), e => e.Detail.Contains("disclosure.jpg"));
        Assert.DoesNotContain("no timestamp mutation", entry.Detail);
        Assert.Contains("mtime/ctime", entry.Detail); // the part of the old claim that IS true stays stated
    }

    /// <summary>§4.8 CLI-first: the stage is actually WIRED into the shared scan path, so a real
    /// <c>triage scan --output</c> lands ThumbnailBase64 in facts.json — not just in a unit test that
    /// calls the stage by hand. Uses the same in-process ScanRunner harness as
    /// <see cref="KeywordHashPipelineTests"/> (the CLI is a thin shell over exactly this call).</summary>
    [Fact]
    public async Task ScanRunner_writes_thumb_files_and_references_and_inlines_only_into_the_report()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var flaggedImage = WritePng(target.Path, "hit.jpg", 800, 400, alpha: false);
        var unflaggedImage = WritePng(target.Path, "boring.jpg", 800, 400, alpha: false);

        var result = await ScanRunner.RunAsync(
            new PathEmittingCollector(unflaggedImage), new IAnalyzerModule[] { new FlaggingAnalyzer(flaggedImage) },
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance, volumeRule: MountBoundary.PathRule);

        var flagged = Assert.Single(result.Facts, f => f.ModuleId == "test.flagger");
        // facts.json carries the thumbs/ reference, never the base64 (amendment 2026-11-12).
        var rel = flagged.Fields[ThumbnailStage.FileField]!;
        Assert.StartsWith("thumbs/", rel);
        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, flagged.Fields.Keys);
        var caseDir = Path.GetDirectoryName(result.FactsPath)!;
        Assert.True(File.Exists(Path.Combine(caseDir, rel)), "the referenced preview file must exist inside the output folder");

        // A collector fact with an equally valid image path but no severity is untouched — the stage
        // is severity-scoped, not "thumbnail every image on the target".
        var unflagged = Assert.Single(result.Facts, f => f.ModuleId == "test.paths");
        Assert.DoesNotContain(ThumbnailStage.FileField, unflagged.Fields.Keys);

        // facts.json holds the reference only; report.html holds the inlined copy.
        var json = await File.ReadAllTextAsync(result.FactsPath);
        Assert.Contains(ThumbnailStage.FileField, json);
        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, json);
        Assert.Contains(ThumbnailStage.ThumbnailField, await File.ReadAllTextAsync(result.ReportPath));
    }

    private sealed class PathEmittingCollector(string path) : ICollectorModule
    {
        public string Id => "test.paths";
        public string DisplayName => "Path Emitter";
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new[]
            {
                new Fact(Id, "Files", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["path"] = path }),
            });
    }

    /// <summary>Stands in for KeywordHashAnalyzerModule's hash/YARA hit — the shape that matters here
    /// is only "an analyzer emitted Severity.High with a path", not how it decided that.</summary>
    private sealed class FlaggingAnalyzer(string path) : IAnalyzerModule
    {
        public string Id => "test.flagger";
        public string DisplayName => "Flagger";
        public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Fact>>(new[]
            {
                new Fact(Id, "Hash Set Match", FactClassification.ThreatAnomaly,
                    new Dictionary<string, string?> { ["path"] = path, ["sourceModuleId"] = "crossplatform.filecategory" }, Severity.High),
            });
    }

    [Fact]
    public void ReadingForAThumbnail_DoesNotMutateTimestamps()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "timestamps.jpg", 500, 250, alpha: false);

        // Real `stat`-sourced size/atime/mtime/ctime (FileStat — shared with the ForensicIntegrity
        // CLI suite, e.g. EncryptionFileTriageCliIntegrityTests), not the BCL's File.GetXxxTimeUtc:
        // .NET's "CreationTime" is not Unix ctime, and this keeps the assertion consistent with every
        // other read-only-pillar test in the repo.
        var before = FileStat.Capture(path);

        var result = ThumbTestHarness.AttachAndInline(new[] { Flagged(path) }, new FootprintLog());
        Assert.Contains(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);

        var after = FileStat.Capture(path);

        // A read must never write: size/mtime/ctime are hard-asserted unconditionally, same as this
        // codebase's other forensic-integrity checks (e.g.
        // EncryptionFileTriageCliIntegrityTests.Flag_on_promoted_read_never_mutates_mtime_or_ctime_of_the_sampled_file).
        Assert.Equal(before.SizeBytes, after.SizeBytes);
        Assert.Equal(before.MtimeEpoch, after.MtimeEpoch);
        Assert.Equal(before.CtimeEpoch, after.CtimeEpoch);

        // atime is deliberately NOT hard-asserted here, matching that same precedent: whether a plain
        // read bumps atime is an OS/mount policy decision (strictatime vs relatime vs noatime), not
        // something this stage's application code controls — FileStream.Read has no atime-suppression
        // switch equivalent to O_NOATIME. On this dev host (and most default-mounted CI runners) it in
        // fact stays unchanged, so this is recorded for visibility rather than silently dropped.
        Assert.True(after.AtimeEpoch >= before.AtimeEpoch,
            "atime moved backwards, which would indicate something stranger than a normal read.");
    }

    // ---- R3-9: the downscale helper the OCR screening pass rides on ------------------------------

    /// <summary>The happy path: an oversized image becomes a long-edge-capped PNG, aspect preserved.</summary>
    [Fact]
    public void TryDownscale_caps_the_long_edge_and_preserves_aspect_ratio()
    {
        using var dir = new TempDirectory();
        var src = WritePng(dir.Path, "big.png", 5000, 2500, alpha: false);
        var dest = Path.Combine(dir.Path, "proxy.png");

        Assert.True(ThumbnailStage.TryDownscale(src, 2000, dest, out var note));

        using var got = Image.Load(dest);
        Assert.Equal(2000, got.Width);
        Assert.Equal(1000, got.Height);
        Assert.Contains("5000x2500", note);
    }

    /// <summary>An image already inside the cap is REFUSED, not copied. The OCR screen uses this
    /// refusal as its gate — a screen of an image that is already small buys nothing and would spend
    /// a tesseract spawn to learn it.</summary>
    [Fact]
    public void TryDownscale_refuses_an_image_already_within_the_cap()
    {
        using var dir = new TempDirectory();
        var src = WritePng(dir.Path, "small.png", 1200, 800, alpha: false);
        var dest = Path.Combine(dir.Path, "proxy.png");

        Assert.False(ThumbnailStage.TryDownscale(src, 2000, dest, out var note));
        Assert.False(File.Exists(dest));
        Assert.Contains("already within", note);
    }

    /// <summary>Non-image bytes behind an image extension are an ordinary shape for seized media: a
    /// refusal with a reason, never a throw, so the caller falls back to the original and loses
    /// nothing.</summary>
    [Fact]
    public void TryDownscale_refuses_undecodable_bytes_without_throwing()
    {
        using var dir = new TempDirectory();
        var src = Path.Combine(dir.Path, "not-really.jpg");
        File.WriteAllBytes(src, new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04 });
        var dest = Path.Combine(dir.Path, "proxy.png");

        Assert.False(ThumbnailStage.TryDownscale(src, 2000, dest, out var note));
        Assert.False(string.IsNullOrWhiteSpace(note));
    }

    /// <summary>The decompression-bomb cap is shared with the thumbnail path, and must still apply
    /// here — the OCR screen feeds this method raw seized bytes exactly as the thumbnail pass does.</summary>
    [Fact]
    public void TryDownscale_refuses_a_canvas_over_the_decode_pixel_cap()
    {
        using var dir = new TempDirectory();
        var src = WritePng(dir.Path, "bomb.png", 7000, 7000, alpha: false); // 49MP > the 40MP cap
        var dest = Path.Combine(dir.Path, "proxy.png");

        Assert.False(ThumbnailStage.TryDownscale(src, 2000, dest, out var note));
        Assert.Contains("decompression-bomb guard", note);
        Assert.False(File.Exists(dest));
    }
}
