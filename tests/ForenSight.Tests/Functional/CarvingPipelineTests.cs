using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

[CollectionDefinition("CarvingSeams", DisableParallelization = true)]
public sealed class CarvingSeamsCollection;

/// <summary>Chunk 2 pipeline: relevance chain, hash rules, dedupe, encrypted surface, kept-only caps, disclosure balance.</summary>
[Collection("CarvingSeams")]
public sealed class CarvingPipelineTests : IDisposable
{
    private readonly int _files = CarvingModule.MaxFiles;
    private readonly long _stop = CarvingModule.EncryptedStopAfterBytes;
    private readonly int _samples = CarvingModule.EncryptedMinSamples;

    public void Dispose()
    {
        CarvingModule.MaxFiles = _files;
        CarvingModule.EncryptedStopAfterBytes = _stop;
        CarvingModule.EncryptedMinSamples = _samples;
    }

    private static string Hex(byte[] b) => Convert.ToHexString(SHA256.HashData(b)).ToLowerInvariant();

    /// <summary>Bodies laid end to end, each starting on a 512-byte boundary (the no-map probe stride).</summary>
    private static byte[] Lay(params byte[][] bodies)
    {
        var parts = new List<byte[]> { CarveFixtures.Noise(512) };
        foreach (var b in bodies) { parts.Add(b); parts.Add(CarveFixtures.PadTo(b.Length, 512)); parts.Add(CarveFixtures.Noise(512)); }
        return CarveFixtures.Concat(parts.ToArray());
    }

    private static async Task<(List<Fact> Facts, CollectionContext Ctx, string Out)> RunAsync(
        byte[] surface, TempDirectory output, string? sidecar = null)
    {
        using var target = new TempDirectory();
        var img = Path.Combine(target.Path, "evidence.img");
        await File.WriteAllBytesAsync(img, surface);
        var ctx = new CollectionContext
        {
            TargetPath = img, OutputDirectory = output.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            HostOs = HostOs.Linux, LabMode = true, CarveUnallocatedOptIn = true,
            SidecarBaseDirectory = sidecar ?? output.Path + "-no-sidecar",
        };
        var facts = (await new CarvingModule().CollectAsync(ctx, CancellationToken.None)).ToList();
        return (facts, ctx, output.Path);
    }

    private static List<Fact> Kept(IEnumerable<Fact> f) => f.Where(x => x.SubArtifact.StartsWith("Recovered ")).ToList();

    [Fact]
    public async Task Relevance_chain_keeps_real_pictures_and_drops_thumbnails_and_icons_by_pixels()
    {
        using var output = new TempDirectory();
        var surface = Lay(
            CarveFixtures.Jpeg(64, 1),                    // under 80 px
            CarveFixtures.Png(128, alpha: true, seed: 2), // transparent square icon
            CarveFixtures.Png(150, alpha: false, seed: 3),// Windows icon size
            CarveFixtures.Jpeg(256, 4),                   // JPEG is exempt from the icon rule: avatar, kept
            CarveFixtures.Png(300, alpha: true, seed: 5));// not an icon size: kept
        var (facts, ctx, outDir) = await RunAsync(surface, output);

        var pics = Kept(facts);
        Assert.Equal(2, pics.Count);
        Assert.All(pics, f => Assert.Equal("Recovered Pictures", f.SubArtifact));
        Assert.Equal(new[] { "256 × 256", "300 × 300" }, pics.Select(f => f.Fields["dimensions"]!).OrderBy(x => x).ToArray());
        Assert.Equal(2, Directory.GetFiles(Path.Combine(outDir, "carved")).Length);

        var fp = ctx.Footprint.Snapshot().Select(e => e.Detail).ToList();
        Assert.Contains(fp, d => d.Contains("JPEG image:") && d.Contains("picture under 80 px"));
        Assert.Contains(fp, d => d.Contains("PNG image:") && d.Contains("icon (transparent square)") && d.Contains("icon (Windows icon size)"));

        // found = Σ drops + kept, for every format (100% of removals disclosed).
        foreach (var row in facts.Where(f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("format")))
        {
            int N(string k) => int.Parse(row.Fields[k]!);
            Assert.Equal(N("headers_found"), N("failed_validation") + N("not_relevant") + N("duplicates") + N("kept"));
        }
        Assert.All(facts, f => Assert.Null(f.Severity));
        Assert.All(pics, f => Assert.False(f.Fields.ContainsKey("validated") || f.Fields.ContainsKey("extension") || f.Fields.ContainsKey("source")));
    }

    [Fact]
    public async Task Known_good_hash_is_dropped_unwritten_and_known_bad_overrides_the_icon_rule()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var good = CarveFixtures.Jpeg(200, 11);
        var badIcon = CarveFixtures.Png(32, alpha: true, seed: 12);
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "hashsets", "known-good"));
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar.Path, "hashsets", "known-good", "nsrl-test.txt"), Hex(good) + "\n");
        File.WriteAllText(Path.Combine(sidecar.Path, "hashsets", "known-bad", "vic-test.txt"), Hex(badIcon) + "\n");

        var (facts, ctx, outDir) = await RunAsync(Lay(good, badIcon), output, sidecar.Path);

        var kept = Assert.Single(Kept(facts));
        Assert.Equal(Hex(badIcon), kept.Fields["sha256"]);
        Assert.Equal("vic-test", kept.Fields["hash_match"]);
        Assert.Single(Directory.GetFiles(Path.Combine(outDir, "carved")));
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("known-good hash (nsrl-test)"));
    }

    [Fact]
    public async Task The_same_picture_at_three_offsets_is_one_fact_one_file_and_a_copy_count()
    {
        using var output = new TempDirectory();
        var png = CarveFixtures.Png(300, alpha: true, seed: 21);
        var (facts, ctx, outDir) = await RunAsync(Lay(png, png, png), output);

        var kept = Assert.Single(Kept(facts));
        Assert.Equal("3", kept.Fields["occurrence_count"]);
        Assert.Equal(2, kept.Fields["other_offsets"]!.Split(", ").Length);
        Assert.Single(Directory.GetFiles(Path.Combine(outDir, "carved")));
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("PNG image:") && e.Detail.Contains("2 duplicate"));
    }

    [Fact]
    public async Task Jpeg_with_exif_carries_camera_and_capture_time()
    {
        using var output = new TempDirectory();
        var jpeg = CarveFixtures.JpegWithExif(200, "TestCam", "Model 9", "2024:05:01 10:22:11");
        var (facts, _, _) = await RunAsync(Lay(jpeg), output);

        var kept = Assert.Single(Kept(facts));
        Assert.Equal("TestCam Model 9", kept.Fields["camera"]);
        Assert.StartsWith("2024-05-01 10:22:11", kept.Fields["taken"]);
    }

    [Fact]
    public async Task An_output_write_failure_publishes_what_was_kept_and_leaves_no_partial_body()
    {
        using var output = new TempDirectory();
        var jpeg = CarveFixtures.Jpeg(300, 31);
        var png = CarveFixtures.Png(300, alpha: true, seed: 32);
        // Block the PNG's output name with a directory so the write throws; the JPEG (earlier) is written fine.
        long pngOffset = 512 + (jpeg.Length + 511) / 512 * 512 + 512;
        var blocker = Path.Combine(output.Path, "carved", $"{pngOffset:x}_PNG_image.png");
        Directory.CreateDirectory(blocker);

        var (facts, ctx, outDir) = await RunAsync(Lay(jpeg, png), output);

        var kept = Assert.Single(Kept(facts));
        Assert.Equal("JPEG image", kept.Fields["format"]);
        var surface = facts.Single(f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("surface_verdict"));
        Assert.Contains("output write failed", surface.Fields["detail"]);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Carving STOPPED: output write failed"));
        Assert.Equal(new[] { kept.Fields["relative_path"] }, Directory.GetFileSystemEntries(Path.Combine(outDir, "carved")).Where(p => File.Exists(p))
            .Select(p => Path.GetRelativePath(outDir, p)).ToArray());
    }

    [Fact]
    public async Task Random_surface_is_reported_encrypted_with_zero_carves_and_an_early_stop()
    {
        CarvingModule.EncryptedStopAfterBytes = 1 << 20;
        CarvingModule.EncryptedMinSamples = 16;
        using var output = new TempDirectory();
        var surface = new byte[24 << 20];
        new Random(5).NextBytes(surface);
        var (facts, ctx, outDir) = await RunAsync(surface, output);

        Assert.Empty(Kept(facts));
        var row = Assert.Single(facts, f => f.Fields.ContainsKey("surface_verdict"));
        Assert.Equal("encrypted", row.Fields["surface_verdict"]);
        Assert.True(double.Parse(row.Fields["swept_percent"]!, System.Globalization.CultureInfo.InvariantCulture) < 100);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("reads as ciphertext") && e.Detail.Contains("stopped at"));
        Assert.Empty(Directory.GetFiles(Path.Combine(outDir, "carved")));
    }

    [Fact]
    public async Task All_zero_surface_is_reported_mostly_zeros_not_a_scan_failure()
    {
        using var output = new TempDirectory();
        var (facts, ctx, _) = await RunAsync(new byte[1 << 20], output);

        var row = Assert.Single(facts, f => f.Fields.ContainsKey("surface_verdict"));
        Assert.Equal("mostly zeros", row.Fields["surface_verdict"]);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("consistent with TRIM"));
    }

    [Fact]
    public async Task Random_surface_holding_valid_jpegs_is_not_called_encrypted()
    {
        CarvingModule.EncryptedStopAfterBytes = 1 << 20;
        CarvingModule.EncryptedMinSamples = 16;
        using var output = new TempDirectory();
        var surface = new byte[24 << 20];
        new Random(6).NextBytes(surface);
        var lay = Lay(CarveFixtures.Jpeg(160, 31), CarveFixtures.Jpeg(160, 32), CarveFixtures.Jpeg(160, 33));
        lay.AsSpan(0, Math.Min(lay.Length, 1 << 20)).CopyTo(surface);   // planted up front, before the first early-stop check
        var (facts, _, _) = await RunAsync(surface, output);

        Assert.Equal(3, Kept(facts).Count);
        Assert.NotEqual("encrypted", Assert.Single(facts, f => f.Fields.ContainsKey("surface_verdict")).Fields["surface_verdict"]);
    }

    [Fact]
    public async Task Caps_bill_kept_objects_only_so_dropped_candidates_never_spend_them()
    {
        CarvingModule.MaxFiles = 2;
        using var output = new TempDirectory();
        var small = CarveFixtures.Jpeg(32, 41);                       // 50 candidates, all dropped as under 80 px
        var bodies = Enumerable.Repeat(small, 50).Concat(new[] { CarveFixtures.Jpeg(160, 42), CarveFixtures.Jpeg(160, 43) }).ToArray();
        var (facts, _, _) = await RunAsync(Lay(bodies), output);

        Assert.Equal(2, Kept(facts).Count);
    }

    [Fact]
    public async Task A_run_that_recovers_nothing_still_states_the_surface_verdict()
    {
        using var output = new TempDirectory();
        var (facts, _, _) = await RunAsync(CarveFixtures.Noise(64 * 1024), output);

        Assert.Empty(Kept(facts));
        Assert.Contains(facts, f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("surface_verdict"));
    }

    [Theory]
    [InlineData("jpg", "Recovered Pictures")]
    [InlineData("pdf", "Recovered Documents")]
    [InlineData("docx", "Recovered Documents")]
    [InlineData("zip", "Recovered Archives")]
    [InlineData("gz", "Recovered Archives")]
    [InlineData("7z", "Recovered Archives")]
    [InlineData("sqlite", "Recovered Databases")]
    [InlineData("wav", "Recovered Media")]
    public void Formats_map_to_the_investigator_groups(string ext, string group) => Assert.Equal(group, CarvingModule.GroupFor(ext));
}
