using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Replays a saved sweep's facts.json twice (as-is, and without the operator's planted test artifacts) and writes the verdict summaries to FS_REPLAY_OUT; opt-in via FS_REPLAY_FACTS.</summary>
[Trait("Category", "Preview")]
public sealed class VerdictSweepReplayTests
{
    private static readonly string[] Planted = { "TorBrowser-Data", "Tor Browser", "BleachBit", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "electrum", "trezor", "qBittorrent", "private-collection-2025", "VeraCrypt", "mullvad", "protonvpn", "proton vpn" };

    [Fact]
    public void Replay_saved_sweep_as_is_and_without_planted_data()
    {
        var src = Environment.GetEnvironmentVariable("FS_REPLAY_FACTS");
        var outDir = Environment.GetEnvironmentVariable("FS_REPLAY_OUT");
        if (string.IsNullOrEmpty(src) || string.IsNullOrEmpty(outDir) || !File.Exists(src)) return;
        var opt = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
        var facts = File.ReadLines(src).Where(l => l.Length > 0).Select(l => JsonSerializer.Deserialize<Fact>(l, opt)!).Where(f => f.ModuleId != CorrelationTable.ModuleId).ToList();
        Directory.CreateDirectory(outDir);
        var sb = new StringBuilder();
        var removed = new SortedDictionary<string, int>(StringComparer.Ordinal);
        var kept = new List<Fact>();
        foreach (var f in facts)
        {
            var hay = string.Join("\n", f.Fields.Values.Where(v => v is not null));
            if (Planted.Any(p => hay.Contains(p, StringComparison.OrdinalIgnoreCase))) { var k = f.ModuleId + " | " + f.SubArtifact; removed[k] = removed.GetValueOrDefault(k) + 1; }
            else kept.Add(f);
        }
        var corpus = kept.Where(f => !f.Fields.Values.Any(v => v is not null && (v.Contains("ForenSight-Test-Corpus", StringComparison.Ordinal) || v.Contains("demo-sanctions", StringComparison.Ordinal)))).ToList();
        sb.AppendLine($"(c) additionally drops {kept.Count - corpus.Count} facts naming the operator's ForenSight-Test-Corpus folder or the demo-sanctions list");
        // the saved hits predate the current social-handles list; drop those it no longer matches, as a re-run of keyword matching would
        var repo = AppContext.BaseDirectory; while (repo is not null && !File.Exists(Path.Combine(repo, "ForenSight.sln"))) repo = Path.GetDirectoryName(repo);
        var rx = File.ReadAllLines(Path.Combine(repo!, "sidecar", "keywords-regex", "social-handles.txt")).Where(l => l.Length > 0 && !l.StartsWith('#')).Select(l => new System.Text.RegularExpressions.Regex(l, System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant)).ToList();
        var corpus2 = corpus.Where(f => !(f.SubArtifact == "Regex Hit" && f.Fields.GetValueOrDefault("listName") == "social-handles" && !rx.Any(r => r.IsMatch(f.Fields.GetValueOrDefault("matchedValue") ?? "")))).ToList();
        sb.AppendLine($"(d) additionally drops {corpus.Count - corpus2.Count} social-handles regex hits the fixed list no longer matches");
        foreach (var (label, set) in new[] { ("a-as-is", facts), ("b-planted-removed", kept), ("c-plus-test-corpus-removed", corpus), ("d-plus-social-handles-fixed", corpus2) })
        {
            var post = AnalysisPostPass.Apply(set, HostOs.MacOS, null, "/nonexistent-sidecar", new FootprintLog());
            var v = post.First(f => f.SubArtifact == "Triage Verdict");
            sb.AppendLine($"== {label}: {set.Count} facts; verdict={v.Fields["verdict"]} score={v.Fields["score"]} override={v.Fields["override"]}");
            sb.AppendLine("tier_explanation: " + v.Fields["tier_explanation"]);
            sb.AppendLine("reasons: " + v.Fields["reasons"]);
            sb.AppendLine("actions: " + v.Fields["actions"]);
            sb.AppendLine("lenses: " + v.Fields["lenses"]);
            if (label.StartsWith("d-"))
                foreach (var g in post.Where(f => f.Fields.GetValueOrDefault("finding_refs") is { } fr && fr.Contains("TRIAGE-VERDICT-01#", StringComparison.Ordinal))
                    .GroupBy(f => (f.Fields["finding_refs"]!.Split(',').First(x => x.StartsWith("TRIAGE-VERDICT-01#")), f.SubArtifact)))
                {
                    var dirs = g.GroupBy(f => string.Join("/", (f.Fields.GetValueOrDefault("path") ?? f.Fields.GetValueOrDefault("target_path") ?? "-").Split('/').Take(6))).OrderByDescending(x => x.Count()).Take(8);
                    sb.AppendLine($"BEHIND {g.Key.Item1} / {g.Key.SubArtifact}: {g.Count()} :: " + string.Join(" | ", dirs.Select(x => $"{x.Key} x{x.Count()}")));
                }
        }
        sb.AppendLine("== removed by the planted filter (module | sub-artifact: count)");
        foreach (var (k, n) in removed) sb.AppendLine($"{k}: {n}");
        File.WriteAllText(Path.Combine(outDir, "replay.txt"), sb.ToString());
    }
}
