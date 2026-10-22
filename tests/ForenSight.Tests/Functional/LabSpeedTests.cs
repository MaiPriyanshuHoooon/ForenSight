using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Synthetic checks for the Windows Lab speed work: OCR reuse/stdin/timing, parallel YARA order, carving buffer reuse.</summary>
[Collection("CarvingSeams")]
public sealed class LabSpeedTests
{
    private const string FakeTsv =
        "printf 'level\\tpage_num\\tblock_num\\tpar_num\\tline_num\\tword_num\\tleft\\ttop\\twidth\\theight\\tconf\\ttext\\n'\n" +
        "printf '5\\t1\\t1\\t1\\t1\\t1\\t0\\t0\\t1\\t1\\t90\\tHELLO\\n'\n";

    // A POSIX stand-in tesseract that logs its first argument (and stdin byte count); `mode` file = nostdin makes stdin spawns fail.
    private static (CollectionContext Ctx, string Calls, string Scratch) FakeOcr(TempDirectory root)
    {
        var sidecar = Path.Combine(root.Path, "sidecar");
        var dir = Path.Combine(sidecar, "ocr", OcrSidecarRunner.PlatformSidecarDirectories()[0]);
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(Path.Combine(sidecar, "ocr", "tessdata"));
        File.WriteAllText(Path.Combine(sidecar, "ocr", "tessdata", "eng.traineddata"), "x");
        var calls = Path.Combine(dir, "calls.log");
        var exe = Path.Combine(dir, "tesseract");
        File.WriteAllText(exe,
            "#!/bin/bash\nd=\"$(dirname \"$0\")\"\necho \"$1\" >> \"$d/calls.log\"\n" +
            "if [ \"$1\" = stdin ]; then\n  if [ -f \"$d/mode\" ]; then exit 1; fi\n  wc -c >> \"$d/stdin.log\"\nfi\n" + FakeTsv);
        File.SetUnixFileMode(exe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var output = Path.Combine(root.Path, "out");
        var ctx = new CollectionContext
        {
            TargetPath = root.Path, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            HostOs = HostOsDetector.Current, SidecarBaseDirectory = sidecar,
        };
        var scratch = ctx.ScratchDirectory;
        Directory.CreateDirectory(scratch);
        return (ctx, calls, scratch);
    }

    private static string[] Calls(string log) => File.Exists(log) ? File.ReadAllLines(log) : Array.Empty<string>();

    [Fact]
    public async Task Identical_files_are_OCRd_once_and_the_repeat_is_disclosed_with_the_first_path()
    {
        if (OperatingSystem.IsWindows()) return;
        using var root = new TempDirectory();
        var (ctx, calls, _) = FakeOcr(root);
        var a = Path.Combine(root.Path, "a.png"); var b = Path.Combine(root.Path, "b.png"); var c = Path.Combine(root.Path, "c.png");
        File.WriteAllBytes(a, new byte[] { 1, 2, 3, 4 }); File.WriteAllBytes(b, new byte[] { 1, 2, 3, 4 }); File.WriteAllBytes(c, new byte[] { 9, 9 });

        var r1 = await OcrSidecarRunner.OcrImageAsync("t", a, ctx, CancellationToken.None);
        var r2 = await OcrSidecarRunner.OcrImageAsync("t", b, ctx, CancellationToken.None);
        var r3 = await OcrSidecarRunner.OcrImageAsync("t", c, ctx, CancellationToken.None);

        Assert.Equal("HELLO", r1.Text);
        Assert.Equal(r1, r2);
        Assert.Equal(2, Calls(calls).Length);   // a + c spawned; b reused
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("OCR reused from identical file") && e.Detail.Contains(a) && e.Detail.Contains(b));

        OcrSidecarRunner.RecordTimingSummary("t", ctx);
        var line = Assert.Single(ctx.Footprint.Snapshot().Where(e => e.Detail.StartsWith("OCR timing:"))).Detail;
        Assert.Contains("2 full-resolution spawn(s)", line);
        Assert.Contains("1 image(s) reused", line);
    }

    [Fact]
    public async Task Concurrent_identical_files_never_corrupt_the_cache_and_all_return_the_same_text()
    {
        if (OperatingSystem.IsWindows()) return;
        using var root = new TempDirectory();
        var (ctx, _, _) = FakeOcr(root);
        var paths = Enumerable.Range(0, 8).Select(i => Path.Combine(root.Path, $"{i}.png")).ToList();
        foreach (var p in paths) File.WriteAllBytes(p, new byte[] { 7, 7, 7 });

        var results = await Task.WhenAll(paths.Select(p => OcrSidecarRunner.OcrImageAsync("t", p, ctx, CancellationToken.None)));

        Assert.All(results, r => Assert.Equal("HELLO", r.Text));
    }

    private static string BigPng(string dir)
    {
        var path = Path.Combine(dir, "big.png");
        using var img = new Image<Rgb24>(2100, 40);
        img.SaveAsPng(path);
        return path;
    }

    [Fact]
    public async Task Screen_proxy_goes_to_tesseract_on_stdin_and_no_scratch_png_is_written()
    {
        if (OperatingSystem.IsWindows()) return;
        using var root = new TempDirectory();
        var (ctx, calls, scratch) = FakeOcr(root);
        var big = BigPng(root.Path);

        var r = await OcrSidecarRunner.OcrImageAsync("t", big, ctx, scratch, CancellationToken.None);

        Assert.Equal("HELLO", r.Text);
        var log = Calls(calls);
        Assert.Equal("stdin", log[0]);                                  // the screen
        Assert.Equal(Path.GetFullPath(big), log[1]);                    // text found -> full-resolution pass on the original
        Assert.True(long.Parse(File.ReadAllText(Path.Combine(Path.GetDirectoryName(calls)!, "stdin.log")).Trim()) > 8);   // a real PNG was piped
        Assert.Empty(Directory.GetFiles(scratch));
        OcrSidecarRunner.RecordTimingSummary("t", ctx);
        Assert.Contains("1 fed the downscaled PNG on stdin, 0 via a scratch PNG file", ctx.Footprint.Snapshot().Single(e => e.Detail.StartsWith("OCR timing:")).Detail);
    }

    [Fact]
    public async Task A_tesseract_that_cannot_read_stdin_falls_back_to_a_scratch_png_once_and_keeps_the_text()
    {
        if (OperatingSystem.IsWindows()) return;
        using var root = new TempDirectory();
        var (ctx, calls, scratch) = FakeOcr(root);
        File.WriteAllText(Path.Combine(Path.GetDirectoryName(calls)!, "mode"), "nostdin");
        var big = BigPng(root.Path);

        var r = await OcrSidecarRunner.OcrImageAsync("t", big, ctx, scratch, CancellationToken.None);

        Assert.Equal("HELLO", r.Text);
        var log = Calls(calls);
        Assert.Equal("stdin", log[0]);
        Assert.Contains("ocrscreen_", log[1]);                           // retried through the file path
        Assert.Equal(Path.GetFullPath(big), log[2]);
        Assert.Empty(Directory.GetFiles(scratch));                       // proxy purged
        Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("unable to read PNG from stdin"));

        var big2 = Path.Combine(root.Path, "big2.png");
        using (var img = new Image<Rgb24>(2200, 40)) img.SaveAsPng(big2);
        await OcrSidecarRunner.OcrImageAsync("t", big2, ctx, scratch, CancellationToken.None);
        Assert.DoesNotContain("stdin", Calls(calls).Skip(3));            // later screens skip stdin entirely
    }

    [Fact]
    public async Task ProcessRunner_stdin_bytes_reach_the_child_intact()
    {
        if (OperatingSystem.IsWindows()) return;
        var payload = new byte[300_000];
        new Random(5).NextBytes(payload);
        var (exit, stdout, _) = await ProcessRunner.RunAsync("/usr/bin/wc", new[] { "-c" }, "t", "stdin", new FootprintLog(), CancellationToken.None, stdinBytes: payload);
        Assert.Equal(0, exit);
        Assert.Equal(payload.Length, int.Parse(stdout.Trim()));
    }

    [Fact]
    public async Task Yara_runs_candidates_in_parallel_but_reports_hits_in_candidate_order()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var stub = Path.Combine(dir.Path, "yr");
        // The first candidate sleeps longest, so completion order is the reverse of candidate order.
        File.WriteAllText(stub,
            "#!/bin/sh\nif [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nfor a; do last=$a; done\n" +
            "case \"$last\" in *c0) sleep 1;; *c1) sleep 0.5;; esac\n" +
            "printf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$last\"\n");
        File.SetUnixFileMode(stub, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var rules = Path.Combine(dir.Path, "r.yar");
        File.WriteAllText(rules, "rule x { condition: false }");
        var candidates = Enumerable.Range(0, 6).Select(i => "/ev/c" + i).ToList();
        var footprint = new FootprintLog();

        var result = await YaraRunner.ScanCompiledAsync(stub, rules, await YaraRunner.CompileAsync(stub, rules, "t", footprint, CancellationToken.None, dir.Path), candidates, "t", footprint, CancellationToken.None, dir.Path);

        Assert.Equal(candidates, result.Hits.Select(h => h.FilePath).ToList());
        Assert.Equal(candidates.ToHashSet(), result.ScannedPaths.ToHashSet());
        Assert.Contains(footprint.Snapshot(), e => e.Detail.StartsWith("YARA timing:") && e.Detail.Contains("4 parallel lane(s)"));
    }

    [Fact]
    public async Task Yara_one_hung_file_times_out_alone_and_every_other_candidate_is_still_scanned()
    {
        if (OperatingSystem.IsWindows()) return;
        using var dir = new TempDirectory();
        var stub = Path.Combine(dir.Path, "yr");
        File.WriteAllText(stub,
            "#!/bin/sh\nif [ \"$1\" = compile ]; then : > \"$3\"; exit 0; fi\nfor a; do last=$a; done\n" +
            "case \"$last\" in *hang) sleep 30;; esac\n" +
            "printf '{\"path\":\"%s\",\"rules\":[{\"identifier\":\"R\"}]}\\n' \"$last\"\n");
        File.SetUnixFileMode(stub, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var rules = Path.Combine(dir.Path, "r.yar");
        File.WriteAllText(rules, "rule x { condition: false }");
        var candidates = new[] { "/ev/a", "/ev/b", "/ev/hang", "/ev/c", "/ev/d", "/ev/e" };
        var saved = YaraRunner.PerFileTimeout;
        YaraRunner.PerFileTimeout = TimeSpan.FromSeconds(1);
        try
        {
            var footprint = new FootprintLog();
            var result = await YaraRunner.ScanCompiledAsync(stub, rules, await YaraRunner.CompileAsync(stub, rules, "t", footprint, CancellationToken.None, dir.Path), candidates, "t", footprint, CancellationToken.None, dir.Path);

            Assert.Equal(candidates.Where(c => c != "/ev/hang"), result.Hits.Select(h => h.FilePath));
            Assert.DoesNotContain("/ev/hang", result.ScannedPaths);
            Assert.Equal(5, result.ScannedPaths.Count);
            Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("'/ev/hang' was NOT scanned"));
            Assert.DoesNotContain(footprint.Snapshot(), e => e.Detail.Contains("Remaining candidates"));
        }
        finally { YaraRunner.PerFileTimeout = saved; }
    }

    [Fact]
    public async Task Carving_output_is_identical_whether_bodies_are_held_in_memory_or_re_read()
    {
        using var target = new TempDirectory();
        var keep = CarveFixtures.Png(301, alpha: true, seed: 1);
        var photo = CarveFixtures.JpegWithExif(160, "ACME", "Cam 1", "2024:05:06 07:08:09");
        var surface = CarveFixtures.Concat(CarveFixtures.Noise(512), photo, CarveFixtures.PadTo(photo.Length, 512),
            keep, CarveFixtures.PadTo(keep.Length, 512), keep, CarveFixtures.PadTo(keep.Length, 512),
            CarveFixtures.Docx(), CarveFixtures.PadTo(CarveFixtures.Docx().Length, 512));
        var img = Path.Combine(target.Path, "e.img");
        await File.WriteAllBytesAsync(img, surface);

        async Task<(List<string> Rows, Dictionary<string, string> Files, FootprintLog Foot)> Run(long heldCap)
        {
            using var output = new TempDirectory();
            var saved = CarvingModule.MaxHeldBodyBytes;
            CarvingModule.MaxHeldBodyBytes = heldCap;
            try
            {
                var foot = new FootprintLog();
                var ctx = new CollectionContext
                {
                    TargetPath = img, OutputDirectory = output.Path, Progress = new ProgressBroadcaster(), Footprint = foot,
                    HostOs = HostOs.Linux, LabMode = true, CarveUnallocatedOptIn = true,
                };
                var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);
                var rows = facts.Select(f => f.SubArtifact + "|" + string.Join(";", f.Fields.OrderBy(k => k.Key).Select(k => k.Key + "=" + k.Value))).OrderBy(x => x).ToList();
                var files = Directory.GetFiles(Path.Combine(output.Path, "carved")).ToDictionary(Path.GetFileName, f => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(f))))!;
                return (rows, files, foot);
            }
            finally { CarvingModule.MaxHeldBodyBytes = saved; }
        }

        var held = await Run(8L << 20);
        var reread = await Run(0);

        Assert.NotEmpty(held.Files);
        Assert.Equal(reread.Rows, held.Rows);
        Assert.Equal(reread.Files, held.Files);
        var heldLine = held.Foot.Snapshot().Single(e => e.Detail.StartsWith("Carving timing:")).Detail;
        var rereadLine = reread.Foot.Snapshot().Single(e => e.Detail.StartsWith("Carving timing:")).Detail;
        Assert.DoesNotContain(" 0 object(s) of 8 MB", heldLine);
        Assert.Contains("0 larger kept object(s) were read a second time", heldLine);
        Assert.DoesNotContain("0 larger kept object(s) were read a second time", rereadLine);
    }
}
