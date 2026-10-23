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

/// <summary>Gateway correlation-engine §6 replay: the engine over real Windows captures never emits Critical; a chain or signals High comes only from an already-High step, a playbook High may rest on identity links.</summary>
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

    /// <summary>facts.json is a JSON array in the older captures and JSON Lines since the streaming writer; both load.</summary>
    internal static List<Fact> Load(string path)
    {
        var text = File.ReadAllText(path);
        var all = text.AsSpan().TrimStart().StartsWith("[") ? JsonSerializer.Deserialize<List<Fact>>(text, Json)!
            : text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(l => JsonSerializer.Deserialize<Fact>(l, Json)!).ToList();
        return all.Where(f => f.ModuleId != "analyzers.posture").ToList();   // older captures carry the retired Machine Posture fact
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
            var facts = Load(path);
            facts = facts.Where(f => f.ModuleId != Corr).ToList();
            totalFacts += facts.Count;
            var all = Run(facts);
            var found = Findings(all);
            var label = Path.GetFileName(Path.GetDirectoryName(path));

            totalFindings += found.Count;
            Assert.DoesNotContain(found, f => f.Severity is Severity.CriticalFde or Severity.CriticalIoc);
            var highs = found.Where(f => f.Severity == Severity.High).ToList();
            if (Unseeded(path)) Assert.True(highs.Count == 0, $"{label}: {highs.Count} High finding(s) on an unseeded capture: {string.Join(" | ", highs.Select(h => h.Fields["title"]))}");
            foreach (var h in highs.Where(h => h.Fields["rule_id"] is "COR-CHAIN-01" or "COR-SIGNALS-01"))   // a playbook may be High on all-identity links alone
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

    [Fact]
    public async Task Captures_load_from_both_the_older_json_array_and_the_json_lines_the_scan_writes_now()
    {
        var dir = Directory.CreateTempSubdirectory("fs-replay").FullName;
        try
        {
            var facts = new List<Fact> { Art("Amcache", ("path", @"C:\Tools\a.exe")), Finding("analyzers.keywordhash", "Keyword Hit", Severity.High, ("path", "/home/raj/x")) };
            var lines = Path.Combine(dir, "lines.json");
            await ScanRunner.WriteFactsJsonAsync(lines, facts, CancellationToken.None);
            var array = Path.Combine(dir, "array.json");
            File.WriteAllText(array, JsonSerializer.Serialize(facts, Json));
            foreach (var p in new[] { lines, array })
            {
                var back = Load(p);
                Assert.Equal(2, back.Count);
                Assert.Equal(Severity.High, back[1].Severity);
            }
        }
        finally { Directory.Delete(dir, true); }
    }
}
