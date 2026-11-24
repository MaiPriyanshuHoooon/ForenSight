using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using Xunit.Abstractions;
using static ForenSight.Tests.Functional.CorrelationKit;

namespace ForenSight.Tests.Functional;

/// <summary>Replays the verdict over saved sweeps (docs/decisions/triage-verdict.md §7); a sweep folder that is absent skips its row.</summary>
[Trait("Category", "Calibration")]
public sealed class TriageVerdictCalibrationTests
{
    private readonly ITestOutputHelper _out;
    public TriageVerdictCalibrationTests(ITestOutputHelper o) => _out = o;

    private static string? Root()
    {
        for (var d = new DirectoryInfo(AppContext.BaseDirectory); d is not null; d = d.Parent)
            if (File.Exists(Path.Combine(d.FullName, "ForenSight.sln"))) return d.FullName;
        return null;
    }

    private static readonly JsonSerializerOptions Opt = new() { PropertyNameCaseInsensitive = true };

    private static List<Fact> Load(string path) =>
        File.ReadLines(path).Where(l => l.Length > 0).Select(l => JsonSerializer.Deserialize<Fact>(l, Opt)!).ToList();

    // sweep path (repo-relative or absolute), expected tier: SEIZE, LOW, or "!SEIZE"
    private static readonly (string Name, string Path, string Expect)[] Sweeps =
    {
        ("Seeded Windows VM", "vm-results/windows/verify/full-forensic-sweep-20261021T123629Z/facts.json", "SEIZE"),
        ("Real laptop", "reports/p2-sweep/LAPTOP/facts.json", "LOW"),
        ("Real laptop + USB", "reports/p2-sweep/LAPTOP-USB/facts.json", "!SEIZE"),
        ("Laptop lab timing T3", "reports/lab-timing-3/LAPTOP-T3/facts.json", "!SEIZE"),
        ("Seeded VM run 1", "reports/p2-sweep/VM-run1/facts.json", "SEIZE"),
        ("Seeded VM run 2", "reports/p2-sweep/VM-run2/facts.json", "SEIZE"),
        ("Mac live sweep", "/Volumes/exFAT/ForenSight/cases/live_mac_test/facts.json", "!SEIZE"),
        ("Mac lab sweep", "/Volumes/exFAT/ForenSight/cases/lab_mac_test/facts.json", "!SEIZE"),
    };

    [Fact]
    public void Saved_sweeps_land_on_their_calibration_tier()
    {
        var root = Root();
        var misses = new List<string>();
        foreach (var (name, rel, expect) in Sweeps)
        {
            var path = Path.IsPathRooted(rel) ? rel : root is null ? "" : Path.Combine(root, rel);
            if (!File.Exists(path)) { _out.WriteLine($"{name}: skipped (not present)"); continue; }
            var run = Run(Load(path));
            foreach (var c in Findings(run, "COR-CHAIN-01")) _out.WriteLine($"  chain {c.Severity} {c.Fields["completeness"]}: {c.Fields["title"]}");
            var v = Assert.Single(run, f => f.ModuleId == Corr && f.SubArtifact == CorrelationVerdict.Sub);
            var lenses = JsonDocument.Parse(v.Fields["lenses"]).RootElement.EnumerateArray()
                .Select(l => $"{l.GetProperty("key").GetString()}={l.GetProperty("score").GetInt32()}({l.GetProperty("state").GetString()![0]})");
            var reasons = JsonDocument.Parse(v.Fields["reasons"]).RootElement.EnumerateArray().Count(r => "HA".Contains(r.GetProperty("class").GetString()!));
            _out.WriteLine($"{name}: {v.Fields["verdict"]} score {v.Fields["score"]} override '{v.Fields["override"]}' conf {v.Fields["confidence"]} | {string.Join(" ", lenses)} | strong-in-top5 {reasons} | {v.Fields["tier_explanation"]}");
            var ok = expect == "!SEIZE" ? v.Fields["verdict"] != "SEIZE" : v.Fields["verdict"] == expect;
            if (!ok) misses.Add($"{name}: expected {expect}, got {v.Fields["verdict"]} {v.Fields["score"]}");
        }
        Assert.True(misses.Count == 0, string.Join("; ", misses));
    }

    [Fact]
    public void A_seize_flagged_list_forces_SEIZE_and_an_unflagged_one_only_reviews()
    {
        var dir = Path.Combine(Path.GetTempPath(), "fs-verdict-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "hashsets", "known-bad"));
            File.WriteAllText(Path.Combine(dir, "hashsets", "known-bad", "vic.seize.txt"), "d41d8cd98f00b204e9800998ecf8427e\n");
            Fact Hit(string set) => new("analyzers.keywordhash", "Hash Match", FactClassification.ThreatAnomaly,
                Fields(set == "vic" ? new[] { ("sourceModuleId", "crossplatform.filecategory"), ("listOrSet", set), ("path", "C:/Users/a/Documents/x.jpg"), ("seize_on_match", "true") }
                    : new[] { ("sourceModuleId", "crossplatform.filecategory"), ("listOrSet", set), ("path", "C:/Users/a/Documents/x.jpg") }), Severity.High);   // the loader stamps a hit from a flagged list
            string Tier(string set) => Assert.Single(Run(new[] { Hit(set) }, new FootprintLog(), dir), f => f.SubArtifact == CorrelationVerdict.Sub).Fields["override"];
            Assert.Equal("seize_on_match", Tier("vic"));
            Assert.Equal("", Tier("other"));
        }
        finally { Directory.Delete(dir, true); }
    }
}
