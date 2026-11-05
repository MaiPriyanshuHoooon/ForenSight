using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Security-audit round: pre-flight refusal before --output exists (B3), target spelling (B1), index vs removed bodies (L2).</summary>
public sealed class CarveAuditRoundTests
{
    private sealed class StubCarving : ICollectorModule
    {
        private readonly Func<CollectionContext, IReadOnlyList<Fact>> _collect;
        public StubCarving(Func<CollectionContext, IReadOnlyList<Fact>> collect) => _collect = collect;
        public string Id => "crossplatform.carving";
        public string DisplayName => "Stub carving";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken ct) => Task.FromResult(_collect(context));
    }

    private sealed class CapturingExporter : IContentIndexExporter
    {
        public List<Fact> Seen = new();
        public Task ExportAsync(IReadOnlyList<Fact> facts, ScanMetadata metadata, string outputDirectory, FootprintLog footprint, CancellationToken ct)
        { Seen.AddRange(facts); return Task.CompletedTask; }
    }

    private static Task<ScanRunResult> Run(string target, string output, ICollectorModule module, CarvePreflight? pre, bool lab = true,
        NoiseClassifierDelegate? noise = null, IContentIndexExporter? exporter = null) =>
        ScanRunner.RunAsync(new[] { module }, Array.Empty<IAnalyzerModule>(), target, output, lab, new ProgressBroadcaster(), new FootprintLog(),
            CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance, carveUnallocated: true, carvePreflight: pre,
            noiseClassifier: noise, indexExporter: exporter);

    [Fact]
    public async Task A_refusing_preflight_stops_the_whole_run_before_output_exists()
    {
        using var scratch = new TempDirectory();
        var output = Path.Combine(scratch.Path, "out");
        var ran = false;
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            Run(scratch.Path, output, new StubCarving(_ => { ran = true; return Array.Empty<Fact>(); }), (_, _) => Task.FromResult<string?>("Carving REFUSED before anything was written: same device")));

        Assert.Contains("REFUSED", ex.Message);
        Assert.False(Directory.Exists(output));
        Assert.False(ran);
    }

    [Fact]
    public async Task Preflight_is_not_consulted_when_carving_is_not_in_the_run()
    {
        using var scratch = new TempDirectory();
        var called = false;
        var other = new StubCarvingOtherId();
        await ScanRunner.RunAsync(new ICollectorModule[] { other }, Array.Empty<IAnalyzerModule>(), scratch.Path, Path.Combine(scratch.Path, "out"), true,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance,
            carvePreflight: (_, _) => { called = true; return Task.FromResult<string?>("no"); });
        Assert.False(called);
    }

    private sealed class StubCarvingOtherId : ICollectorModule
    {
        public string Id => "crossplatform.osmetrics";
        public string DisplayName => "Other";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken ct) => Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());
    }

    [Fact]
    public async Task The_real_preflight_allows_an_image_file_target_and_skips_when_carving_is_off()
    {
        using var scratch = new TempDirectory();
        var img = Path.Combine(scratch.Path, "evidence.img");
        await File.WriteAllBytesAsync(img, new byte[4096]);
        CollectionContext Ctx(bool lab, bool opt) => new()
        {
            TargetPath = img, OutputDirectory = Path.Combine(scratch.Path, "out"), LabMode = lab, CarveUnallocatedOptIn = opt,
            Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        };
        Assert.Null(await CarvingModule.PreflightAsync(Ctx(true, true), CancellationToken.None));   // regular file: nothing to overwrite
        Assert.Null(await CarvingModule.PreflightAsync(Ctx(false, true), CancellationToken.None));  // not Lab: carving never runs
        Assert.Null(await CarvingModule.PreflightAsync(Ctx(true, false), CancellationToken.None));  // not opted in
    }

    [Theory]
    [InlineData("//dev/forensight-x")]
    [InlineData("/./dev/forensight-x")]
    [InlineData("/dev/../dev/forensight-x")]
    public async Task Odd_spellings_of_a_device_path_are_still_classified_raw_and_therefore_guarded(string spelling)
    {
        if (OperatingSystem.IsWindows()) return;
        var ctx = new CollectionContext { TargetPath = spelling, OutputDirectory = Path.GetTempPath(), Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.Linux };
        var (path, raw) = await CarvingModule.ResolveSurfaceAsync("crossplatform.carving", ctx, CancellationToken.None);
        Assert.Equal("/dev/forensight-x", path);
        Assert.True(raw);
    }

    [Fact]
    public async Task A_symlink_to_a_device_path_and_a_relative_spelling_are_classified_raw_and_an_image_is_not()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scratch = new TempDirectory();
        var link = Path.Combine(scratch.Path, "sda-link");
        File.CreateSymbolicLink(link, "/dev/forensight-y");
        var ctx = new CollectionContext { TargetPath = link, OutputDirectory = scratch.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.Linux };
        var (path, raw) = await CarvingModule.ResolveSurfaceAsync("crossplatform.carving", ctx, CancellationToken.None);
        Assert.Equal("/dev/forensight-y", path);
        Assert.True(raw);

        var img = Path.Combine(scratch.Path, "disk.img");
        await File.WriteAllBytesAsync(img, new byte[512]);
        var (p2, r2) = await CarvingModule.ResolveSurfaceAsync("crossplatform.carving",
            new CollectionContext { TargetPath = img, OutputDirectory = scratch.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.Linux }, CancellationToken.None);
        Assert.False(r2);
        Assert.Equal(CarveGuard.CanonicalPath(img), p2);
    }

    [Fact]
    public async Task The_content_index_never_lists_a_carve_whose_body_the_noise_drop_removed()
    {
        using var scratch = new TempDirectory();
        var output = Path.Combine(scratch.Path, "out");
        var exporter = new CapturingExporter();
        Fact Carve(string rel) => new("crossplatform.carving", "Recovered Pictures", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["relative_path"] = rel, ["format"] = "PNG image", ["offset"] = "0x200", ["sha256"] = "aa" });
        var module = new StubCarving(ctx =>
        {
            Directory.CreateDirectory(Path.Combine(ctx.OutputDirectory, "carved"));
            File.WriteAllText(Path.Combine(ctx.OutputDirectory, "carved", "sys.png"), "x");
            File.WriteAllText(Path.Combine(ctx.OutputDirectory, "carved", "user.png"), "x");
            return new[] { Carve(Path.Combine("carved", "sys.png")), Carve(Path.Combine("carved", "user.png")) };
        });
        // Stand-in classifier: stamps the sys.png carve as system noise, exactly what rule 5 does.
        NoiseClassifierDelegate stamp = (facts, _, _, _, _, _, _, _) => facts.Select(f => f.Fields.GetValueOrDefault("relative_path")!.EndsWith("sys.png")
            ? f with { Fields = new Dictionary<string, string?>(f.Fields) { ["noise_class"] = "carve-named-system-file", ["noise_reason"] = "test" } } : f).ToList();

        var result = await Run(scratch.Path, output, module, null, noise: stamp, exporter: exporter);

        Assert.False(File.Exists(Path.Combine(output, "carved", "sys.png")));
        Assert.True(File.Exists(Path.Combine(output, "carved", "user.png")));
        Assert.DoesNotContain(result.Facts, f => f.Fields.GetValueOrDefault("relative_path")!.EndsWith("sys.png"));
        Assert.DoesNotContain(exporter.Seen, f => f.Fields.GetValueOrDefault("relative_path")!.EndsWith("sys.png"));
        Assert.Contains(exporter.Seen, f => f.Fields.GetValueOrDefault("relative_path")!.EndsWith("user.png"));
    }

    [Fact]
    public void A_carved_dir_that_is_a_link_a_dangling_link_or_a_file_is_refused_and_a_real_or_absent_one_is_not()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scratch = new TempDirectory();
        var real = Path.Combine(scratch.Path, "real"); Directory.CreateDirectory(real);
        var link = Path.Combine(scratch.Path, "link"); Directory.CreateSymbolicLink(link, real);
        var dangling = Path.Combine(scratch.Path, "dangling"); Directory.CreateSymbolicLink(dangling, Path.Combine(scratch.Path, "nowhere"));
        var file = Path.Combine(scratch.Path, "file"); File.WriteAllText(file, "x");
        Assert.True(CarvingModule.CarvedDirIsLinkOrFile(link));
        Assert.True(CarvingModule.CarvedDirIsLinkOrFile(dangling));
        Assert.True(CarvingModule.CarvedDirIsLinkOrFile(file));
        Assert.False(CarvingModule.CarvedDirIsLinkOrFile(real));
        Assert.False(CarvingModule.CarvedDirIsLinkOrFile(Path.Combine(scratch.Path, "absent")));
    }

    [Fact]
    public async Task A_case_folder_holding_only_footprint_json_or_carved_is_nested_not_reused()
    {
        using var scratch = new TempDirectory();
        foreach (var leftover in new[] { "footprint.json", "carved" })
        {
            var root = Path.Combine(scratch.Path, leftover.Replace('.', '_'));
            var caseDir = Path.Combine(root, "2026-CF-0042");
            Directory.CreateDirectory(caseDir);
            if (leftover == "carved") Directory.CreateDirectory(Path.Combine(caseDir, "carved")); else File.WriteAllText(Path.Combine(caseDir, leftover), "{}");
            var result = await ScanRunner.RunAsync(new ICollectorModule[] { new StubCarvingOtherId() }, Array.Empty<IAnalyzerModule>(), scratch.Path, root, true,
                new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: UnenforcedLicenseGate.Instance, caseNumber: "2026-CF-0042");
            Assert.StartsWith("run-", Path.GetFileName(Path.GetDirectoryName(result.ReportPath)));
        }
    }

    [Fact]
    public async Task A_dropped_carve_whose_body_was_already_absent_is_not_indexed_either()
    {
        using var scratch = new TempDirectory();
        var output = Path.Combine(scratch.Path, "out");
        var exporter = new CapturingExporter();
        Fact Carve(string rel) => new("crossplatform.carving", "Recovered Pictures", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["relative_path"] = rel, ["format"] = "PNG image", ["offset"] = "0x200", ["sha256"] = "aa" });
        var module = new StubCarving(ctx =>
        {
            Directory.CreateDirectory(Path.Combine(ctx.OutputDirectory, "carved"));
            return new[] { Carve(Path.Combine("carved", "ghost.png")) };   // body never written
        });
        NoiseClassifierDelegate stamp = (facts, _, _, _, _, _, _, _) => facts.Select(f =>
            f with { Fields = new Dictionary<string, string?>(f.Fields) { ["noise_class"] = "carve-named-system-file", ["noise_reason"] = "test" } }).ToList();
        await Run(scratch.Path, output, module, null, noise: stamp, exporter: exporter);
        Assert.DoesNotContain(exporter.Seen, f => f.Fields.GetValueOrDefault("relative_path")!.EndsWith("ghost.png"));
    }

    [Fact]
    public async Task A_zero_length_path_that_is_not_a_device_is_guarded_not_treated_as_an_image()
    {
        if (OperatingSystem.IsWindows()) return;
        using var scratch = new TempDirectory();
        var empty = Path.Combine(scratch.Path, "node"); await File.WriteAllBytesAsync(empty, Array.Empty<byte>());   // st_size 0 is what a device node reports
        var ctx = new CollectionContext { TargetPath = empty, OutputDirectory = scratch.Path, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), HostOs = HostOs.Linux };
        var (_, raw) = await CarvingModule.ResolveSurfaceAsync("crossplatform.carving", ctx, CancellationToken.None);
        Assert.True(raw);
    }

    [Fact]
    public void An_unknown_device_length_still_gets_a_validator_budget_floor()
    {
        Assert.Equal(CarvingModule.ValidatorBudgetFloorBytes, CarvingModule.ValidatorBudget(-1));
        Assert.Equal(CarvingModule.ValidatorBudgetFloorBytes, CarvingModule.ValidatorBudget(0));
    }
}
