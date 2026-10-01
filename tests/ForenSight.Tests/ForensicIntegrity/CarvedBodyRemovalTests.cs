using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>A carve dropped as a named system file must take its body out of carved/ with it, and nothing else.</summary>
public sealed class CarvedBodyRemovalTests : IDisposable
{
    private const long Cluster = 4096;
    private readonly string _out = Path.Combine(Path.GetTempPath(), "fs-carvedrm-" + Guid.NewGuid().ToString("N"));

    public CarvedBodyRemovalTests() => Directory.CreateDirectory(Path.Combine(_out, "carved"));
    public void Dispose() { try { Directory.Delete(_out, true); } catch (IOException) { } }

    private Fact Carve(string name, long offset, string? rel = null, params (string K, string V)[] extra)
    {
        var d = new Dictionary<string, string?>
        {
            ["offset"] = $"0x{offset:x}", ["size_bytes"] = "100", ["sha256"] = name,
            ["relative_path"] = rel ?? Path.Combine("carved", name),
        };
        foreach (var (k, v) in extra) d[k] = v;
        return new Fact("crossplatform.carving", "Recovered Pictures", FactClassification.SystemContextMetric, d);
    }

    private static Fact Record(string file, long lcn, bool noise) =>
        new("crossplatform.deletedfiles", "NTFS $MFT (Deleted)", FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["file_name"] = file, ["record_number"] = file, ["size_bytes"] = "100", ["allocated_bytes"] = Cluster.ToString(),
                ["content_clusters"] = $"LCN {lcn} x1", ["noise_class"] = noise ? "x" : null, ["noise_reason"] = noise ? "installer cache" : null,
            });

    private string Body(string name) { var p = Path.Combine(_out, "carved", name); File.WriteAllText(p, "body"); return p; }

    private List<Fact> Run(params Fact[] facts)
    {
        var fp = new FootprintLog();
        var analyzed = new CarvedNameAnalyzer().AnalyzeAsync(new AnalysisContext { Facts = facts, Footprint = fp, Progress = new ProgressBroadcaster() }, default).GetAwaiter().GetResult();
        var merged = CarvedNameAnalyzer.MergeIntoCarves(facts.Concat(analyzed).ToList(), fp);
        var kept = ScanRunner.DropSystemNoise(merged, fp, _out);
        Footprint = string.Join("\n", fp.Snapshot().Select(e => e.Detail));
        return kept;
    }

    private string Footprint = "";

    [Fact]
    public void A_dropped_system_file_carve_loses_its_body_and_every_remaining_body_is_referenced()
    {
        var gone = Body("sys.png"); var keep = Body("user.png");
        var kept = Run(Carve("sys.png", 1000 * Cluster), Carve("user.png", 2000 * Cluster), Record("sys.png", 1000, noise: true), Record("user.png", 2000, noise: false));

        Assert.False(File.Exists(gone));
        Assert.True(File.Exists(keep));
        var refs = kept.Where(f => f.ModuleId == "crossplatform.carving").Select(f => Path.GetFullPath(Path.Combine(_out, f.Fields["relative_path"]!))).ToList();
        Assert.Equal(Directory.GetFiles(Path.Combine(_out, "carved")).Select(Path.GetFullPath).OrderBy(x => x), refs.OrderBy(x => x));
        Assert.Contains("1 recovered bodies removed", Footprint);
        Assert.Contains("Per format, removed after naming: ", Footprint);
        Assert.Contains("sha256 sys.png", Footprint);
    }

    [Fact]
    public void A_body_a_surviving_fact_still_references_is_not_deleted()
    {
        var shared = Body("sys.png");
        Run(Carve("sys.png", 1000 * Cluster), Carve("other", 9 * Cluster, rel: Path.Combine("carved", "sys.png")), Record("sys.png", 1000, noise: true));
        Assert.True(File.Exists(shared));
    }

    [Fact]
    public void A_relative_path_that_escapes_carved_deletes_nothing()
    {
        var victim = Path.Combine(_out, "facts.json"); File.WriteAllText(victim, "keep");
        var outside = Path.Combine(Path.GetTempPath(), "fs-outside-" + Guid.NewGuid().ToString("N")); File.WriteAllText(outside, "keep");
        try
        {
            foreach (var rel in new[] { Path.Combine("carved", "..", "facts.json"), "../" + Path.GetFileName(outside), outside, "facts.json" })
            {
                var stamped = Carve("esc", 5 * Cluster, rel: rel, ("noise_class", "x"), ("noise_reason", "x"));
                ScanRunner.DropSystemNoise(new[] { stamped }, new FootprintLog(), _out);
            }
            Assert.True(File.Exists(victim));
            Assert.True(File.Exists(outside));
        }
        finally { File.Delete(outside); }
    }

    [Fact]
    public void A_merged_naming_row_is_not_rescued_by_a_scored_finding_sharing_its_hash()
    {
        var carve = Carve("hit", 1000 * Cluster);
        var finding = new Fact("analyzers.keywordhash", "Hash Matches", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?> { ["sha256"] = "hit" }, Severity.High);
        var kept = Run(carve, Record("hit", 1000, noise: false), finding);

        Assert.DoesNotContain(kept, f => f.SubArtifact == "Carved File Naming");
        Assert.Single(kept, f => f.SubArtifact == "Recovered Pictures");
    }
}
