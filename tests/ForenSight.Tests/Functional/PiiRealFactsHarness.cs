using System.Text.Json;
using System.Text.Json.Serialization;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

public sealed class PiiRealFactsHarness
{
    [Fact]
    public async Task Run_over_real_facts()
    {
        var src = Environment.GetEnvironmentVariable("PII_FACTS");
        if (string.IsNullOrEmpty(src)) return;
        var opt = new JsonSerializerOptions { PropertyNameCaseInsensitive = true, Converters = { new JsonStringEnumConverter() } };
        var facts = File.ReadLines(src).Where(l => l.Length > 2).Select(l => JsonSerializer.Deserialize<Fact>(l, opt)!).Where(f => !f.ModuleId.StartsWith("analyzers.")).ToList();
        using var t = new TempDirectory();
        var log = new FootprintLog();
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = log, SidecarBaseDirectory = t.Path };
        var f = await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        var pii = f.Where(x => x.SubArtifact == "PII Hit").ToList();
        var lines = pii.GroupBy(x => (x.Fields["matchKind"], x.Severity)).OrderBy(g => g.Key.Item1).Select(g => $"{g.Key.Item1}\t{g.Key.Severity}\t{g.Count()}").ToList();
        var outDir = Environment.GetEnvironmentVariable("PII_OUT") ?? Path.GetTempPath();
        File.WriteAllLines(Path.Combine(outDir, "pii-counts.tsv"), lines);
        File.WriteAllLines(Path.Combine(outDir, "pii-stamped.tsv"), pii.Where(x => x.Fields.GetValueOrDefault("noise_class") is not null).GroupBy(x => (x.Fields["matchKind"], x.Severity)).Select(g => $"{g.Key.Item1}\t{g.Key.Severity}\t{g.Count()}"));
        File.WriteAllLines(Path.Combine(outDir, "pii-rows.tsv"), pii.Where(x => x.Severity >= Severity.Medium).Select(x => $"{x.Fields["matchKind"]}\t{x.Severity}\t{x.Fields.GetValueOrDefault("path")}\t{x.Fields.GetValueOrDefault("matchedValue")}\t{x.Fields.GetValueOrDefault("sourceModuleId")}/{x.Fields.GetValueOrDefault("sourceSubArtifact")}"));
        File.WriteAllLines(Path.Combine(outDir, "pii-footprint.txt"), log.Snapshot().Select(e => e.Detail));
    }
}
