using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Writes real report.html previews from saved sweeps (post-pass, DropSystemNoise, ReportBudget, ReportGenerator); skips absent inputs.</summary>
[Trait("Category", "Preview")]
public sealed class VerdictPreviewTests
{
    private static readonly (string Name, string Facts, HostOs Os)[] Sweeps =
    {
        ("vm-windows", "vm-results/windows/verify/full-forensic-sweep-20261021T123629Z/facts.json", HostOs.Windows),
        ("laptop", "reports/p2-sweep/LAPTOP/facts.json", HostOs.Windows),
        ("mac-lab", "/Volumes/exFAT/ForenSight/cases/lab_mac_test/facts.json", HostOs.MacOS),
    };

    [Fact]
    public async Task Write_verdict_previews()
    {
        if (Environment.GetEnvironmentVariable("FORENSIGHT_VERDICT_PREVIEW") != "1") return;   // writes under reports/; opt in
        string? root = null;
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null && root is null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "ForenSight.sln"))) root = d.FullName;
        Assert.NotNull(root);
        var opt = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        foreach (var (name, rel, os) in Sweeps)
        {
            var path = Path.IsPathRooted(rel) ? rel : Path.Combine(root!, rel);
            if (!File.Exists(path)) continue;
            var facts = File.ReadLines(path).Where(l => l.Length > 0).Select(l => JsonSerializer.Deserialize<Fact>(l, opt)!).Where(f => f.ModuleId != CorrelationTable.ModuleId).ToList();
            var fp = new FootprintLog();
            var post = AnalysisPostPass.Apply(facts, os, null, "/nonexistent-sidecar", fp);
            var kept = ScanRunner.DropSystemNoise(post, fp);
            var (carried, trunc) = ReportBudget.Apply(kept, ReportBudget.DefaultPerSubArtifactCap);
            var modules = kept.Select(f => f.ModuleId).Distinct().OrderBy(x => x).Select(m => new ModuleRun(m, m, IsAnalyzer: m.StartsWith("analyzers."))).ToList();
            var now = DateTimeOffset.UtcNow;
            var outDir = Directory.CreateDirectory(Path.Combine(root!, "reports", "verdict-preview", name)).FullName;
            var meta = new ScanMetadata("preview", "PREVIEW-" + name, now, now, os, "Standard", modules, name, null, kept.Count, 0, new List<ScanSetting>(), FootprintEntryTotalCount: fp.Snapshot().Count);
            await ReportGenerator.WriteAsync(outDir, new ReportPayload(meta, carried, fp.Snapshot().ToList(), trunc), CancellationToken.None);
            Assert.True(File.Exists(Path.Combine(outDir, "report.html")));
        }
    }
}
