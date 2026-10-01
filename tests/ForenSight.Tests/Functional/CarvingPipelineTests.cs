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
            CarveFixtures.Png(301, alpha: true, seed: 5));// not an icon/tile size: kept
        var (facts, ctx, outDir) = await RunAsync(surface, output);

        var pics = Kept(facts);
        Assert.Equal(2, pics.Count);
        Assert.All(pics, f => Assert.Equal("Recovered Pictures", f.SubArtifact));
        Assert.Equal(new[] { "256 × 256", "301 × 301" }, pics.Select(f => f.Fields["dimensions"]!).OrderBy(x => x).ToArray());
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
    public async Task App_tile_sizes_drop_only_when_transparent()
    {
        using var output = new TempDirectory();
        var (facts, ctx, outDir) = await RunAsync(Lay(
            CarveFixtures.PngRect(620, 300, true, 31),   // MSIX wide tile: dropped
            CarveFixtures.PngRect(300, 300, true, 32),   // MSIX square: dropped
            CarveFixtures.PngRect(300, 300, false, 33),  // opaque photo at a tile size: kept
            CarveFixtures.PngRect(301, 300, true, 34))   // not a tile size: kept
            , output);
        Assert.Equal(new[] { "300 × 300", "301 × 300" }, Kept(facts).Select(f => f.Fields["dimensions"]!).OrderBy(x => x).ToArray());
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("PNG image:") && e.Detail.Contains("2 app tile/logo (Windows Store asset size)"));
    }

    [Fact]
    public async Task Contact_monogram_tiles_are_dropped_and_listed_but_photos_and_logos_are_kept()
    {
        using var output = new TempDirectory();
        var purple = CarveFixtures.TileJpeg(96, new(110, 50, 160, 255), new(255, 255, 255, 255));
        var (facts, ctx, outDir) = await RunAsync(Lay(
            purple,                                                                              // monogram: dropped
            CarveFixtures.TileJpeg(96, new(255, 255, 255, 255), new(0, 0, 0, 255)),               // white backdrop logo: kept
            CarveFixtures.Jpeg(96, 41),                                                          // noisy photo-like: kept
            CarveFixtures.TileJpeg(300, new(110, 50, 160, 255), new(255, 255, 255, 255)))        // over 256: kept
            , output);
        Assert.Equal(new[] { "300 × 300", "96 × 96", "96 × 96" }, Kept(facts).Select(f => f.Fields["dimensions"]!).OrderBy(x => x).ToArray());
        Assert.Equal(3, Directory.GetFiles(Path.Combine(outDir, "carved")).Length);
        var fp = ctx.Footprint.Snapshot().Select(e => e.Detail).ToList();
        Assert.Contains(fp, d => d.Contains("JPEG image:") && d.Contains("1 generated letter tile (contact monogram)"));
        Assert.Contains(fp, d => d.Contains("1 generated letter tile(s)") && d.Contains("1 of 1 listed"));
        Assert.Contains(fp, d => d.Contains("monogram tile at 0x") && d.Contains("96 × 96") && d.Contains("background #") && d.Contains("sha256 " + Hex(purple)));
    }

    [Fact]
    public async Task Known_bad_hash_keeps_a_monogram_and_an_app_tile()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var mono = CarveFixtures.TileJpeg(96, new(110, 50, 160, 255), new(255, 255, 255, 255));
        var tile = CarveFixtures.PngRect(620, 300, true, 51);
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar.Path, "hashsets", "known-bad", "vic-test.txt"), Hex(mono) + "\n" + Hex(tile) + "\n");
        var (facts, _, _) = await RunAsync(Lay(mono, tile), output, sidecar.Path);
        Assert.Equal(2, Kept(facts).Count);
    }

    private static byte[] Txt(string t) => System.Text.Encoding.UTF8.GetBytes(t);

    [Fact]
    public async Task Gzip_web_cache_is_dropped_but_named_or_binary_gzip_is_kept()
    {
        using var output = new TempDirectory();
        var (facts, ctx, _) = await RunAsync(Lay(
            CarveFixtures.Gzip(Txt("{\"a\":" + string.Concat(Enumerable.Repeat("1,", 300)) + "0}")),   // no FNAME, JSON: dropped
            CarveFixtures.Gzip(Array.Empty<byte>()),                                                     // no FNAME, empty: dropped
            CarveFixtures.Gzip(CarveFixtures.Jpeg(64, 5)),                                               // no FNAME, binary: kept
            CarveFixtures.Gzip(Txt(string.Concat(Enumerable.Repeat("notes ", 200))), fname: "notes.txt")), output);   // FNAME: kept
        var kept = Kept(facts);
        Assert.Equal(2, kept.Count);
        Assert.Contains(kept, f => f.Fields.GetValueOrDefault("name_inside_file") == "notes.txt");
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("2 web response / script cache (gzip, no stored name)"));
    }

    [Fact]
    public async Task Zip_component_packages_are_dropped_but_executables_documents_and_user_zips_are_kept()
    {
        using var output = new TempDirectory();
        var (facts, ctx, _) = await RunAsync(Lay(
            CarveFixtures.Zip(new[] { ("manifest.json", Txt("{\"name\":\"x\"}")), ("a.json", Txt("{\"k\":1}")), ("icon.png", CarveFixtures.Png(32, seed: 61)) }),   // dropped
            CarveFixtures.Zip(new[] { ("skin.wms", Txt("<theme/>")), ("a.bmp", CarveFixtures.Bmp(16, 62)) }),                                           // dropped
            CarveFixtures.Zip(new[] { ("manifest.json", Txt("{\"name\":\"y\"}")), ("bin/run.exe", Txt("MZ payload one")) }),                          // exe: kept
            CarveFixtures.Zip(new[] { ("source/AresInst.cmd", Txt("@echo off")), ("source/wlanBroker.exe", Txt("MZ payload two")) }),                    // exe: kept
            CarveFixtures.Docx(),                                                                                                                        // kept
            CarveFixtures.Zip(new[] { ("holiday/a.jpg", CarveFixtures.Jpeg(64, 63)), ("holiday/b.jpg", CarveFixtures.Jpeg(64, 64)) }, stored: true)), output);   // kept
        var kept = Kept(facts);
        Assert.Equal(4, kept.Count);
        Assert.Contains(kept, f => f.Fields.GetValueOrDefault("executables_inside") == "source/AresInst.cmd, source/wlanBroker.exe");
        Assert.Contains(kept, f => f.Fields.GetValueOrDefault("executables_inside") == "bin/run.exe");
        Assert.Contains(kept, f => f.Fields["contents"]!.StartsWith("Word document"));
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("2 application component package"));
        Assert.All(kept, f => Assert.Null(f.Severity));
    }

    [Fact]
    public async Task Wav_under_three_seconds_is_dropped_and_five_seconds_kept()
    {
        using var output = new TempDirectory();
        var (facts, ctx, _) = await RunAsync(Lay(CarveFixtures.Wav(16000), CarveFixtures.Wav(80000)), output);
        Assert.Single(Kept(facts));
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("1 UI sound (under 3 s)"));
    }

    [Fact]
    public async Task Known_bad_hash_keeps_a_component_zip()
    {
        using var output = new TempDirectory();
        using var sidecar = new TempDirectory();
        var pkg = CarveFixtures.Zip(new[] { ("manifest.json", Txt("{\"name\":\"z\"}")), ("a.json", Txt("{}")) });
        Directory.CreateDirectory(Path.Combine(sidecar.Path, "hashsets", "known-bad"));
        File.WriteAllText(Path.Combine(sidecar.Path, "hashsets", "known-bad", "vic-test.txt"), Hex(pkg) + "\n");
        var (facts, _, _) = await RunAsync(Lay(pkg), output, sidecar.Path);
        Assert.Single(Kept(facts));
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
        var png = CarveFixtures.Png(301, alpha: true, seed: 21);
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

    private static long SecondBodyOffset(byte[] first) => 512 + (first.Length + 511) / 512 * 512 + 512;

    [Fact]
    public async Task An_output_write_failure_publishes_what_was_kept_and_leaves_no_partial_body()
    {
        if (OperatingSystem.IsWindows()) return;
        using var output = new TempDirectory();
        var jpeg = CarveFixtures.Jpeg(300, 31);
        var png = CarveFixtures.Png(300, alpha: true, seed: 32);
        // carved/ becomes read-only once the JPEG is written, via a hook-free trick: make the directory unwritable up front
        // and let the module's own CreateDirectory succeed on the existing folder; the FIRST write then fails.
        var carved = Directory.CreateDirectory(Path.Combine(output.Path, "carved")).FullName;
        File.SetUnixFileMode(carved, UnixFileMode.UserRead | UnixFileMode.UserExecute);
        try
        {
            try { File.WriteAllText(Path.Combine(carved, ".probe"), "x"); File.Delete(Path.Combine(carved, ".probe")); return; }   // running as root: directory modes do not bind
            catch (UnauthorizedAccessException) { }

            var (facts, ctx, _) = await RunAsync(Lay(jpeg, png), output);

            Assert.Empty(Kept(facts));
            var surface = facts.Single(f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("surface_verdict"));
            Assert.Contains("output write failed", surface.Fields["detail"]);
            Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Carving STOPPED: output write failed"));
            Assert.Empty(Directory.GetFileSystemEntries(carved));
        }
        finally { File.SetUnixFileMode(carved, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
    }

    [Fact]
    public async Task A_planted_link_or_stale_file_at_the_output_name_is_never_followed_or_overwritten()
    {
        if (OperatingSystem.IsWindows()) return;
        using var output = new TempDirectory();
        using var elsewhere = new TempDirectory();
        var jpeg = CarveFixtures.Jpeg(300, 41);
        var png = CarveFixtures.Png(300, alpha: true, seed: 42);
        var victim = Path.Combine(elsewhere.Path, "victim.txt");
        File.WriteAllText(victim, "precious");
        var carved = Directory.CreateDirectory(Path.Combine(output.Path, "carved")).FullName;
        File.CreateSymbolicLink(Path.Combine(carved, "200_JPEG_image.jpg"), victim);          // planted link at the JPEG's name
        var stale = Path.Combine(carved, $"{SecondBodyOffset(jpeg):x}_PNG_image.png");
        File.WriteAllText(stale, "stale");                                                     // stale file at the PNG's name

        var (facts, ctx, _) = await RunAsync(Lay(jpeg, png), output);

        Assert.Equal("precious", File.ReadAllText(victim));
        Assert.Equal("stale", File.ReadAllText(stale));
        Assert.Empty(Kept(facts));
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("output name already existed"));
        foreach (var row in facts.Where(f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("format")))
        {
            int N(string k) => int.Parse(row.Fields[k]!);
            Assert.Equal(N("headers_found"), N("failed_validation") + N("not_relevant") + N("duplicates") + N("kept"));
        }
    }

    [Fact]
    public async Task An_exhausted_validator_budget_stops_the_sweep_and_discloses_it()
    {
        var mult = CarvingModule.ValidatorBudgetMultiplier; var floor = CarvingModule.ValidatorBudgetFloorBytes;
        try
        {
            CarvingModule.ValidatorBudgetMultiplier = 0; CarvingModule.ValidatorBudgetFloorBytes = 4_000;
            using var output = new TempDirectory();
            var (facts, ctx, _) = await RunAsync(Lay(CarveFixtures.Jpeg(300, 51), CarveFixtures.Jpeg(300, 52), CarveFixtures.Jpeg(300, 53), CarveFixtures.Jpeg(300, 54)), output);

            var surface = facts.Single(f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("surface_verdict"));
            Assert.Contains("validator read budget exhausted", surface.Fields["detail"]);
            Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Carving STOPPED: validator read budget exhausted"));
            Assert.True(Kept(facts).Count < 4);
        }
        finally { CarvingModule.ValidatorBudgetMultiplier = mult; CarvingModule.ValidatorBudgetFloorBytes = floor; }
    }

    [Fact]
    public async Task A_cancelled_carve_still_publishes_its_summary_verdict_and_footprint_before_rethrowing()
    {
        using var output = new TempDirectory();
        using var target = new TempDirectory();
        var img = Path.Combine(target.Path, "evidence.img");
        await File.WriteAllBytesAsync(img, Lay(CarveFixtures.Jpeg(300, 61)));
        var published = new List<Fact>();
        var ctx = new CollectionContext
        {
            TargetPath = img, OutputDirectory = output.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            HostOs = HostOs.Linux, LabMode = true, CarveUnallocatedOptIn = true, SidecarBaseDirectory = output.Path + "-no-sidecar",
            PublishFacts = f => published.AddRange(f),
        };
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new CarvingModule().CollectAsync(ctx, cts.Token));

        var surface = Assert.Single(published, f => f.SubArtifact == "Carving Summary" && f.Fields.ContainsKey("surface_verdict"));
        Assert.Contains("cancelled", surface.Fields["detail"]);
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Carving STOPPED: cancelled"));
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
