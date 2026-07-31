using ForenSight.Core;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #16 (docs/gateways/critical-hits-thumbnails.md §5 Option B / §6.1) — the post-analyzer
/// thumbnail pass, exercised directly against a synthetic <see cref="Fact"/> list (§4.8's contained
/// alternative to driving a whole CLI scan). Everything under test is on a generated scratch
/// directory: no real case data, no real image ever leaves a fixture.
/// </summary>
public sealed class ThumbnailStageTests
{
    private static Fact Flagged(string path, Severity severity = Severity.High) =>
        new("test.module", "Hash Set Match", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["path"] = path, ["reason"] = "synthetic" }, severity);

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

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, footprint, CancellationToken.None);

        Assert.Contains(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        var thumb = result[0].Fields[ThumbnailStage.ThumbnailField];
        Assert.False(string.IsNullOrWhiteSpace(thumb));
        Assert.Equal("image/jpeg", result[0].Fields[ThumbnailStage.MimeField]);
        // The original fields survive — this stage adds, never replaces.
        Assert.Equal(path, result[0].Fields["path"]);

        // ≤200px longest edge (§6.1.3), verified by decoding what we actually emitted.
        using var decoded = Image.Load(Convert.FromBase64String(thumb!));
        Assert.True(Math.Max(decoded.Width, decoded.Height) <= 200,
            $"thumbnail is {decoded.Width}x{decoded.Height}, over the 200px cap");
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

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);

        Assert.Equal("image/png", result[0].Fields[ThumbnailStage.MimeField]);
    }

    [Fact]
    public void NonQualifyingFacts_AreNeverTouched()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "low.jpg", 300, 300, alpha: false);

        // A Medium/Low fact with a perfectly good image path is out of scope (§0.1)...
        var lowSeverity = Flagged(path, Severity.Medium);
        // ...as is a collector fact with no severity at all...
        var unscored = new Fact("test.module", "Volumes", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["path"] = path });
        // ...as is a CriticalFde volume-level fact with NO path field (§0.1: correct, not a gap).
        var volumeLevel = new Fact("test.module", "Active Full-Disk Encryption", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["volume"] = "/dev/disk1" }, Severity.CriticalFde);

        var footprint = new FootprintLog();
        var result = ThumbnailStage.Attach(new[] { lowSeverity, unscored, volumeLevel }, footprint, CancellationToken.None);

        Assert.All(result, f => Assert.DoesNotContain(ThumbnailStage.ThumbnailField, f.Fields.Keys));
        // No thumbnail attempt means no read at all — nothing to disclose.
        Assert.Empty(footprint.Snapshot());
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
        var result = ThumbnailStage.Attach(facts, new FootprintLog(), CancellationToken.None);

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
        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, footprint, CancellationToken.None);

        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("decompression-bomb guard"));
    }

    /// <summary>§4.8 CLI-first: the stage is actually WIRED into the shared scan path, so a real
    /// <c>triage scan --output</c> lands ThumbnailBase64 in facts.json — not just in a unit test that
    /// calls the stage by hand. Uses the same in-process ScanRunner harness as
    /// <see cref="KeywordHashPipelineTests"/> (the CLI is a thin shell over exactly this call).</summary>
    [Fact]
    public async Task ScanRunner_writes_thumbnails_into_factsjson_after_analyzers_and_not_onto_unflagged_facts()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var flaggedImage = WritePng(target.Path, "hit.jpg", 800, 400, alpha: false);
        var unflaggedImage = WritePng(target.Path, "boring.jpg", 800, 400, alpha: false);

        var result = await ScanRunner.RunAsync(
            new PathEmittingCollector(unflaggedImage), new IAnalyzerModule[] { new FlaggingAnalyzer(flaggedImage) },
            target.Path, output.Path, labMode: false, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance);

        var flagged = Assert.Single(result.Facts, f => f.ModuleId == "test.flagger");
        Assert.Contains(ThumbnailStage.ThumbnailField, flagged.Fields.Keys);

        // A collector fact with an equally valid image path but no severity is untouched — the stage
        // is severity-scoped, not "thumbnail every image on the target".
        var unflagged = Assert.Single(result.Facts, f => f.ModuleId == "test.paths");
        Assert.DoesNotContain(ThumbnailStage.ThumbnailField, unflagged.Fields.Keys);

        // And it survives serialization into facts.json with no Fact/JsonContext schema change.
        var json = await File.ReadAllTextAsync(result.FactsPath);
        Assert.Contains(ThumbnailStage.ThumbnailField, json);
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
                    new Dictionary<string, string?> { ["path"] = path }, Severity.High),
            });
    }

    [Fact]
    public void ReadingForAThumbnail_DoesNotMutateTimestamps()
    {
        using var dir = new TempDirectory();
        var path = WritePng(dir.Path, "timestamps.jpg", 500, 250, alpha: false);
        var before = (File.GetLastWriteTimeUtc(path), File.GetCreationTimeUtc(path));

        var result = ThumbnailStage.Attach(new[] { Flagged(path) }, new FootprintLog(), CancellationToken.None);
        Assert.Contains(ThumbnailStage.ThumbnailField, result[0].Fields.Keys);

        Assert.Equal(before, (File.GetLastWriteTimeUtc(path), File.GetCreationTimeUtc(path)));
    }
}
