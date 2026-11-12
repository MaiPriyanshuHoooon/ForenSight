using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Opt-in (FS_HITRATE_FACTS, FS_HITRATE_OUT, FS_HITRATE_OS): re-rates a saved sweep's PII/keyword/regex hits from their stored fields with the current rules, then replays the verdict and correlation on both versions.</summary>
[Trait("Category", "Preview")]
public sealed class HitSeverityReplayTests
{
    private static readonly JsonSerializerOptions Opt = new() { PropertyNameCaseInsensitive = true };

    [Fact]
    public void Rerate_saved_sweep_and_compare_distribution_and_verdict()
    {
        var src = Environment.GetEnvironmentVariable("FS_HITRATE_FACTS"); var outDir = Environment.GetEnvironmentVariable("FS_HITRATE_OUT");
        if (string.IsNullOrEmpty(src) || string.IsNullOrEmpty(outDir) || !File.Exists(src)) return;
        var os = Enum.Parse<HostOs>(Environment.GetEnvironmentVariable("FS_HITRATE_OS") ?? "MacOS");
        var before = File.ReadLines(src).Where(l => l.Length > 0).Select(l => JsonSerializer.Deserialize<Fact>(l, Opt)!).Where(f => f.ModuleId != CorrelationTable.ModuleId).ToList();
        var repo = AppContext.BaseDirectory; while (repo is not null && !File.Exists(Path.Combine(repo, "ForenSight.sln"))) repo = Path.GetDirectoryName(repo);
        var sidecar = Path.Combine(repo!, "sidecar");
        var ctx = new AnalysisContext { Facts = before, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar };
        var known = KnownPublicValues.Load(ctx, "replay"); var docNoise = NoiseClassifier.DocumentPathIsNoise(sidecar);
        var groups = new Dictionary<(string, string), HashSet<string>>();
        foreach (var f in before.Where(f => f.SubArtifact == "Keyword Hit"))
            (groups.TryGetValue((f.Fields.GetValueOrDefault("path") ?? "", f.Fields.GetValueOrDefault("listName") ?? ""), out var g) ? g : groups[(f.Fields.GetValueOrDefault("path") ?? "", f.Fields.GetValueOrDefault("listName") ?? "")] = new()).Add((f.Fields.GetValueOrDefault("matchedValue") ?? "").ToLowerInvariant());
        var examples = new SortedDictionary<string, List<string>>(StringComparer.Ordinal); var after = new List<Fact>(before.Count); var rows = new SortedDictionary<string, int[]>(StringComparer.Ordinal);
        void Count(string key, Severity? b, Severity? a) { var r = rows.TryGetValue(key, out var x) ? x : rows[key] = new int[10]; if (b is { } bb) r[(int)bb]++; if (a is { } aa) r[5 + (int)aa]++; }
        foreach (var f in before)
        {
            Fact n = f;
            if (f.ModuleId == "analyzers.keywordhash" && f.SubArtifact is "PII Hit" or "Keyword Hit" or "Regex Hit")
            {
                var fl = f.Fields; string? G(string k) => fl.GetValueOrDefault(k);
                var path = G("path"); var snippet = (G("contextSnippet") ?? "").Trim('…'); var val = G("matchedValue") ?? "";
                var off = Math.Max(0, snippet.IndexOf(val, StringComparison.Ordinal));
                var probe = new Fact(G("sourceModuleId") ?? "", G("sourceSubArtifact") ?? "", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = path });
                var user = UserFilePaths.IsUserFile(probe, docNoise);
                HitRating? r = null;
                if (f.SubArtifact == "PII Hit" && Enum.TryParse<PiiKind>(G("matchKind")?[4..], out var kind))
                    r = HitRater.RatePii(new PiiHit(kind, val, off, G("checksumValid") == "True"), snippet, G("fieldName"), path, user, known.Contains(val));
                else if (f.SubArtifact is "Keyword Hit" or "Regex Hit")
                {
                    var typed = G("sourceSubArtifact") == "Search Terms" && G("fieldName") == "term";
                    var list = G("listName") ?? ""; var sev = list.StartsWith("credentials") ? Severity.High : Severity.Medium;
                    var distinct = groups.TryGetValue((path ?? "", list), out var gg) ? gg.Count : 0;
                    r = HitRater.RateList(f.SubArtifact == "Regex Hit", sev, true, val, snippet, off, path, user || typed, 0);
                    if (f.SubArtifact == "Keyword Hit" && HitRater.CoOccurrenceTier(r.Value.Conf, user || typed, sev, distinct) is { } up) r = r.Value with { Severity = up, Conf = HitConf.Confirmed };
                }
                if (r is { } rr)
                {
                    var fields = new Dictionary<string, string?>(fl) { ["severity_basis"] = rr.Basis, ["confidence"] = rr.Confidence };
                    n = f with { Fields = fields, Severity = rr.Severity };
                }
            }
            after.Add(n);
            if (!ReferenceEquals(n, f) && (n.Severity >= Severity.Medium || (Environment.GetEnvironmentVariable("FS_HITRATE_KIND") is { } wk && (f.Fields.GetValueOrDefault("matchKind") ?? "").EndsWith(wk))))
            {
                var ek = (f.SubArtifact == "PII Hit" ? f.Fields.GetValueOrDefault("matchKind") : f.SubArtifact + ":" + f.Fields.GetValueOrDefault("listName")) + " " + n.Severity;
                var lst = examples.TryGetValue(ek, out var el) ? el : examples[ek] = new();
                if (lst.Count < 6) lst.Add($"{n.Fields["severity_basis"]} | {before.Count(_ => false)}{(f.Fields.GetValueOrDefault("matchedValue") ?? "")[..Math.Min(48, (f.Fields.GetValueOrDefault("matchedValue") ?? "").Length)]} | {f.Fields.GetValueOrDefault("path")} | {n.Fields["confidence"]}");
            }
            if (f.Severity is not null && f.ModuleId == "analyzers.keywordhash")
            {
                var k = f.SubArtifact == "PII Hit" ? "PII " + (f.Fields.GetValueOrDefault("matchKind") ?? "?")[4..] : f.SubArtifact + " " + f.Fields.GetValueOrDefault("listName");
                Count(k, f.Severity, n.Severity);
            }
        }
        Directory.CreateDirectory(outDir);
        var sb = new StringBuilder();
        string D(IEnumerable<Fact> fs, Func<Fact, bool> pick) => string.Join(" ", fs.Where(pick).GroupBy(f => f.Severity).OrderBy(g => g.Key).Select(g => $"{g.Key}={g.Count()}"));
        foreach (var (label, sub) in new (string, Func<Fact, bool>)[] { ("PII Hit", f => f.SubArtifact == "PII Hit"), ("Keyword Hit", f => f.SubArtifact == "Keyword Hit"), ("Regex Hit", f => f.SubArtifact == "Regex Hit") })
            sb.AppendLine($"{label}: before [{D(before, sub)}]  after [{D(after, sub)}]");
        sb.AppendLine("kind: before L/M/H -> after L/M/H");
        foreach (var (k, c) in rows) sb.AppendLine($"  {k}: {c[0]}/{c[1]}/{c[2]} -> {c[5]}/{c[6]}/{c[7]}");
        sb.AppendLine("examples (Medium+ after):"); foreach (var (k, l) in examples) { sb.AppendLine("  " + k); foreach (var e in l) sb.AppendLine("      " + e); }
        foreach (var (label, set) in new[] { ("before", before), ("after", after) })
        {
            var post = AnalysisPostPass.Apply(set, os, null, "/nonexistent-sidecar", new FootprintLog());
            var v = post.First(f => f.SubArtifact == "Triage Verdict");
            sb.AppendLine($"== {label}: verdict={v.Fields["verdict"]} score={v.Fields["score"]} override={v.Fields["override"]}");
            foreach (var f in post.Where(f => f.ModuleId == CorrelationTable.ModuleId && f.SubArtifact == "Correlated Finding" && f.Severity >= Severity.High)) sb.AppendLine($"    High: {f.Fields.GetValueOrDefault("finding_id") ?? f.Fields.GetValueOrDefault("rule_id")} {(f.Fields.GetValueOrDefault("title") ?? "")[..Math.Min(90, (f.Fields.GetValueOrDefault("title") ?? "").Length)]}");
            sb.AppendLine("  Correlated Findings: " + D(post.Where(f => f.ModuleId == CorrelationTable.ModuleId && f.SubArtifact == "Correlated Finding"), _ => true));
        }
        File.WriteAllText(Path.Combine(outDir, "rerate.txt"), sb.ToString());
    }
}
