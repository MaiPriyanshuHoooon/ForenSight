using ForenSight.Core;
using ForenSight.Modules.Crossplatform;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>Carving writes only what it lists (plan §4.4): no icon, duplicate or refused run leaves an orphan body in carved/.</summary>
[Collection("CarvingSeams")]
public sealed class CarvingOutputIntegrityTests
{
    private static CollectionContext Ctx(string target, string output) => new()
    {
        TargetPath = target, OutputDirectory = output, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
        HostOs = HostOs.Linux, LabMode = true, CarveUnallocatedOptIn = true,
    };

    [Fact]
    public async Task Every_file_in_carved_is_referenced_by_exactly_one_fact_and_nothing_else_is_written()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var keep = CarveFixtures.Png(300, alpha: true, seed: 1);
        var surface = CarveFixtures.Concat(CarveFixtures.Noise(512), CarveFixtures.Jpeg(32, 2), CarveFixtures.PadTo(CarveFixtures.Jpeg(32, 2).Length, 512),
            keep, CarveFixtures.PadTo(keep.Length, 512), keep, CarveFixtures.PadTo(keep.Length, 512));
        var img = Path.Combine(target.Path, "e.img");
        await File.WriteAllBytesAsync(img, surface);

        var facts = await new CarvingModule().CollectAsync(Ctx(img, output.Path), CancellationToken.None);

        var referenced = facts.Where(f => f.Fields.ContainsKey("relative_path")).Select(f => f.Fields["relative_path"]!).ToList();
        var onDisk = Directory.GetFiles(Path.Combine(output.Path, "carved")).Select(f => Path.GetRelativePath(output.Path, f)).ToList();
        Assert.Equal(onDisk.OrderBy(x => x), referenced.OrderBy(x => x));
        Assert.Single(onDisk);   // the icon-sized JPEG and the duplicate PNG never reached disk
        Assert.Equal(new[] { "carved" }, Directory.GetFileSystemEntries(output.Path).Select(Path.GetFileName));
    }

    [Fact]
    public async Task A_refused_run_writes_no_carved_directory_and_says_so_in_a_summary_fact()
    {
        using var target = new TempDirectory();
        using var output = new TempDirectory();
        var img = Path.Combine(target.Path, "e.img");
        await File.WriteAllBytesAsync(img, CarveFixtures.Jpeg(160));
        CarvingModule.GuardOverride = (_, _) => Task.FromResult(new CarveGuard.Result(true, "forced for test"));
        try
        {
            var ctx = Ctx(img, output.Path);
            var facts = await new CarvingModule().CollectAsync(ctx, CancellationToken.None);

            Assert.False(Directory.Exists(Path.Combine(output.Path, "carved")));
            Assert.Empty(Directory.GetFileSystemEntries(output.Path));
            var fact = Assert.Single(facts);
            Assert.Equal("Carving Summary", fact.SubArtifact);
            Assert.StartsWith("refused", fact.Fields["surface_verdict"]);
            Assert.Contains(ctx.Footprint.Snapshot(), e => e.Detail.Contains("Carving REFUSED"));
        }
        finally { CarvingModule.GuardOverride = null; }
    }
}
