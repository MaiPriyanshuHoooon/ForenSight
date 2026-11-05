using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Whole pipeline through ScanRunner: carve, name merge (rule 5), system-file drop, body prune, dedupe.</summary>
[Collection("CarvingSeams")]
public sealed class CarvingScanRunnerEndToEndTests
{
    private const int Cluster = 4096;

    private sealed class StubDeleted(IReadOnlyList<Fact> facts) : ICollectorModule
    {
        public string Id => "crossplatform.deletedfiles";
        public string DisplayName => "stub";
        public IReadOnlySet<HostOs> SupportedOs { get; } = new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };
        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext c, CancellationToken ct) => Task.FromResult(facts);
    }

    private static Fact Record(string file, long lcn, int clusters, bool noise) =>
        new("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = file, ["record_number"] = file, ["size_bytes"] = "100", ["allocated_bytes"] = ((long)clusters * Cluster).ToString(),
                ["content_clusters"] = $"LCN {lcn} x{clusters}", ["noise_class"] = noise ? "system-noise" : null, ["noise_reason"] = noise ? "installer cache" : null,
            });

    [Fact]
    public async Task System_file_carve_loses_its_body_user_carve_is_named_and_dedupe_holds_end_to_end()
    {
        var sys = CarveFixtures.Png(301, alpha: true, seed: 71);
        var user = CarveFixtures.Png(301, alpha: true, seed: 72);
        int Clusters(byte[] b) => (b.Length + Cluster - 1) / Cluster;
        int sysC = Clusters(sys), userC = Clusters(user);
        var surface = CarveFixtures.Concat(
            CarveFixtures.Noise(Cluster),
            sys, CarveFixtures.PadTo(sys.Length, Cluster),
            user, CarveFixtures.PadTo(user.Length, Cluster),
            user, CarveFixtures.PadTo(user.Length, Cluster));   // second copy of the user picture: dedupe
        long userLcn = 1 + sysC;

        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "e.img");
        await File.WriteAllBytesAsync(target, surface);
        var output = Path.Combine(scratch.Path, "out");

        var deleted = new StubDeleted(new[] { Record("sys.png", 1, sysC, noise: true), Record("user.png", userLcn, userC, noise: false) });
        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { new CarvingModule(), deleted },
            new IAnalyzerModule[] { new CarvedNameAnalyzer() },
            target, output, labMode: true, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance, caseNumber: "2026-CF-0001", carveUnallocated: true,
            noiseClassifier: (f, _, _, _, fp, _, _, _) => CarvedNameAnalyzer.MergeIntoCarves(f, fp));

        var carves = result.Facts.Where(f => f.ModuleId == "crossplatform.carving" && f.Fields.ContainsKey("relative_path")).ToList();
        var one = Assert.Single(carves);                                   // system-file carve dropped
        Assert.Equal("2", one.Fields["occurrence_count"]);                 // dedupe survived the run
        Assert.Equal("user.png", one.Fields["original_name"]);             // rule 5 merge
        output = Path.GetDirectoryName(result.FactsPath)!;   // ScanRunner nests the case folder under --output
        var onDisk = Directory.GetFiles(Path.Combine(output, "carved"));
        Assert.Equal(Path.GetFullPath(Path.Combine(output, one.Fields["relative_path"]!)), Path.GetFullPath(Assert.Single(onDisk)));
        Assert.All(result.Facts.Where(f => f.ModuleId == "crossplatform.carving"), f => Assert.Null(f.Severity));
    }

    [Fact]
    public async Task Refused_run_through_ScanRunner_creates_no_carved_folder_and_leaves_the_surface_untouched()
    {
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "e.img");
        await File.WriteAllBytesAsync(target, CarveFixtures.Concat(CarveFixtures.Noise(Cluster), CarveFixtures.Jpeg(160), CarveFixtures.Noise(Cluster)));
        var before = await File.ReadAllBytesAsync(target);
        var mtime = File.GetLastWriteTimeUtc(target);
        CarvingModule.GuardOverride = (_, _) => Task.FromResult(new CarveGuard.Result(true, "forced for test"));
        try
        {
            var result = await ScanRunner.RunAsync(
                new ICollectorModule[] { new CarvingModule() }, Array.Empty<IAnalyzerModule>(),
                target, Path.Combine(scratch.Path, "out"), labMode: true, new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
                licenseGate: UnenforcedLicenseGate.Instance, caseNumber: "2026-CF-0002", carveUnallocated: true);

            var caseDir = Path.GetDirectoryName(result.FactsPath)!;
            Assert.False(Directory.Exists(Path.Combine(caseDir, "carved")));
            Assert.DoesNotContain(result.Facts, f => f.Fields.ContainsKey("relative_path"));
            Assert.Equal(before, await File.ReadAllBytesAsync(target));
            Assert.Equal(mtime, File.GetLastWriteTimeUtc(target));
            Assert.Empty(Directory.GetFiles(scratch.Path, "*.log", SearchOption.AllDirectories));
        }
        finally { CarvingModule.GuardOverride = null; }
    }
}
