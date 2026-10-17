using System.Text.Json;
using System.Text.Json.Serialization;
using ForenSight.Core;
using Xunit;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Skips cleanly when the gitignored real Windows captures are absent.</summary>
public sealed class ReplayFactAttribute : FactAttribute
{
    public ReplayFactAttribute()
    {
        if (CorrelationReplayTests.Captures().Count == 0) Skip = "vm-results/windows/*/facts.json captures are absent (gitignored)";
    }
}

/// <summary>Gateway correlation-engine §6 replay: the engine over real Windows captures never emits Critical, and High only from an already-High step.</summary>
public sealed class CorrelationReplayTests
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNameCaseInsensitive = true, Converters = { new JsonStringEnumConverter() } };

    internal static List<string> Captures()
    {
        var root = Path.Combine(RepoRoot(), "vm-results", "windows");
        if (!Directory.Exists(root)) return new();
        return Directory.GetDirectories(root).Concat(Directory.Exists(Path.Combine(root, "verify")) ? Directory.GetDirectories(Path.Combine(root, "verify")) : Array.Empty<string>())
            .Select(d => Path.Combine(d, "facts.json")).Where(File.Exists).OrderBy(p => p, StringComparer.Ordinal).ToList();
    }

    private static bool Unseeded(string path)
    {
        var n = Path.GetFileName(Path.GetDirectoryName(path))!;
        return n.StartsWith("windows.eventlogs.lab-") || n.StartsWith("windows.artifacts.lab-") || n == "final";
    }

    [ReplayFact]
    public void Real_captures_never_yield_critical_and_high_only_from_an_already_high_step()
    {
        var totalFacts = 0; var totalFindings = 0;
        foreach (var path in Captures())
        {
            var facts = JsonSerializer.Deserialize<List<Fact>>(File.ReadAllText(path), Json)!;
            facts = facts.Where(f => f.ModuleId != Corr).ToList();
            totalFacts += facts.Count;
            var all = Run(facts);
            var found = Findings(all);
            var label = Path.GetFileName(Path.GetDirectoryName(path));

            totalFindings += found.Count;
            Assert.DoesNotContain(found, f => f.Severity is Severity.CriticalFde or Severity.CriticalIoc);
            var highs = found.Where(f => f.Severity == Severity.High).ToList();
            if (Unseeded(path)) Assert.True(highs.Count == 0, $"{label}: {highs.Count} High finding(s) on an unseeded capture: {string.Join(" | ", highs.Select(h => h.Fields["title"]))}");
            foreach (var h in highs)
            {
                var id = h.Fields["finding_id"];
                var fromHighStep = all.Any(f => f.ModuleId != Corr && f.Severity is >= Severity.High
                    && (f.Fields.GetValueOrDefault(ReportBudget.FindingRefsField) ?? "").Split(',').Contains(id));
                Assert.True(fromHighStep, $"{label}: High finding {id} ({h.Fields["title"]}) has no already-High step");
            }
            Assert.Equal(Activity(all).Sum(r => int.Parse(r.Fields["total_acts"])).ToString(), Coverage(all).Fields["dated_acts_counted"]);
        }
        Assert.True(totalFacts > 10000 && totalFindings > 0, $"replay read {totalFacts} facts and {totalFindings} findings");
    }
}
