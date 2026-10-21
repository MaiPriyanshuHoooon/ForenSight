using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Synthetic throughput benchmark + findings-equivalence guard for analyzers.keywordhash on a macOS-Lab-shaped
/// fact set (FSEvents paths + Spotlight rows). Never real host data. Small by default (2,000 facts, Category=Benchmark so CI excludes it);
/// FORENSIGHT_BENCH_FACTS=830000 reproduces the elevated-sweep volume. FORENSIGHT_BENCH_BASELINE=&lt;file&gt; writes
/// the findings fingerprint when absent and asserts equality when present (the before/after check).
/// </summary>
[Trait("Category", "Benchmark")]
public sealed class KeywordHashThroughputBenchmarkTests
{
    private readonly ITestOutputHelper _out;
    public KeywordHashThroughputBenchmarkTests(ITestOutputHelper output) => _out = output;

    private static readonly string[] Users = { "alice", "bob", "carol" };
    private static readonly string[] Dirs = { "Documents", "Downloads", "Desktop", "Library/Caches/com.apple.Safari", "Library/Application Support/Slack/Cache" };
    private static readonly string[] Exts = { "pdf", "docx", "png", "txt", "plist", "db", "json", "swift", "jpg" };

    // Seeded so before/after runs see byte-identical input.
    internal static List<Fact> BuildFacts(int count, int seed = 42)
    {
        var rnd = new Random(seed);
        var facts = new List<Fact>(count);
        string G() => new Guid(Bytes(rnd, 16)).ToString().ToUpperInvariant();
        string Digits(int n) { var sb = new StringBuilder(); for (var i = 0; i < n; i++) sb.Append((char)('0' + rnd.Next(10))); return sb.ToString(); }

        for (var i = 0; i < count; i++)
        {
            var kind = rnd.Next(100);
            if (kind < 73) // FSEvents, ~73% of the mix
            {
                var path = rnd.Next(5) switch
                {
                    0 => $"/private/var/folders/{Digits(2)}/{Lower(rnd, 30)}/T/{G()}/com.apple.{Lower(rnd, 8)}.{Digits(6)}.tmp",
                    1 => $"/System/Library/Frameworks/{Lower(rnd, 9)}.framework/Versions/{rnd.Next(1, 9)}.{rnd.Next(0, 99)}.{rnd.Next(0, 300)}.{rnd.Next(0, 300)}/Resources/{Lower(rnd, 12)}.nib",
                    2 => $"/Users/{Users[rnd.Next(3)]}/Library/Caches/com.{Lower(rnd, 6)}.{Lower(rnd, 6)}/{Lower(rnd, 16)}/fsCachedData/{G()}",
                    3 => $"/Users/{Users[rnd.Next(3)]}/{Dirs[rnd.Next(Dirs.Length)]}/{Lower(rnd, 14)} {Digits(4)}.{Exts[rnd.Next(Exts.Length)]}",
                    _ => $"/Library/Application Support/{Lower(rnd, 10)}/{Digits(10)}/{Lower(rnd, 20)}.{Exts[rnd.Next(Exts.Length)]}",
                };
                facts.Add(new Fact("macos.artifacts.lab", "macOS FSEvents", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["path"] = path, ["item_type"] = "File",
                        ["event_flags_raw"] = "0x00800008",
                        ["event_flags_decoded"] = "Created, Modified, IsFile",
                        ["record_count"] = rnd.Next(1, 300).ToString(),
                        ["first_event_id"] = Digits(9), ["last_event_id"] = Digits(9),
                        ["source_log_files"] = "/System/Volumes/Data/.fseventsd/" + Convert.ToHexString(Bytes(rnd, 8)).ToLowerInvariant(),
                        ["volume"] = "/System/Volumes/Data", ["dls_version"] = "DLS3", ["risk_indicator"] = null,
                    }));
            }
            else // Spotlight, rest of the mix
            {
                var other = new StringBuilder();
                var props = rnd.Next(12, 28);
                for (var p = 0; p < props; p++)
                {
                    if (p > 0) other.Append(" · ");
                    other.Append(rnd.Next(5) switch
                    {
                        0 => $"kMDItemFSSize={Digits(rnd.Next(3, 9))}",
                        1 => $"kMDItemContentModificationDate=2026-0{rnd.Next(1, 9)}-{rnd.Next(10, 28)}T{rnd.Next(10, 23)}:{rnd.Next(10, 59)}:{rnd.Next(10, 59)}Z",
                        2 => $"kMDItemUserTags={Lower(rnd, 8)}",
                        3 => $"kMDItemCFBundleIdentifier=com.{Lower(rnd, 6)}.{Lower(rnd, 9)}",
                        _ => $"_kMDItemUUID={G()}",
                    });
                }
                if (rnd.Next(4000) == 0) other.Append(" · call 415-555-0142 card 4111 1111 1111 1111");
                facts.Add(new Fact("macos.artifacts.lab", "Spotlight Store", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["kind"] = "Document", ["title"] = Lower(rnd, 12) + (rnd.Next(500) == 0 ? " bob" + Digits(3) + "@example.com" : ""), ["item_id"] = Digits(19),
                        ["other_properties"] = other.ToString(),
                        ["path_fidelity"] = "recovered from the Spotlight store directory table; no live path was resolved for this record",
                        ["owner_uid_note"] = "uid 501 (a human account on this machine)",
                        ["source_store_dir"] = "/System/Volumes/Data/.Spotlight-V100/Store-V2/" + G(),
                        ["volume"] = "/System/Volumes/Data",
                        ["last_updated_utc"] = "2026-09-11T20:57:53.0000000Z",
                        ["content_created_utc"] = "2026-09-11T20:57:53.0000000Z",
                    }));
            }
        }
        return facts;
    }

    private static byte[] Bytes(Random rnd, int n) { var b = new byte[n]; rnd.NextBytes(b); return b; }
    private static string Lower(Random rnd, int n) { var c = new char[n]; for (var i = 0; i < n; i++) c[i] = (char)('a' + rnd.Next(26)); return new string(c); }

    internal static string Fingerprint(IReadOnlyList<Fact> findings)
    {
        var lines = findings.Select(f => f.SubArtifact + "|" + f.Severity + "|" +
            string.Join(";", f.Fields.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value))).ToList();
        // Order-sensitive on purpose: output order is part of "same hits on the same input".
        return findings.Count + ":" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join('\n', lines))));
    }

    [Fact]
    public async Task Keyword_analyzer_throughput_and_findings_are_stable_on_a_macOS_lab_shaped_fact_set()
    {
        var count = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_FACTS"), out var n) ? n : 2_000;
        var facts = BuildFacts(count);
        var sidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        var context = new AnalysisContext
        {
            Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            SidecarBaseDirectory = Directory.Exists(sidecar) ? sidecar : AppContext.BaseDirectory, LabMode = true,
        };

        var cpu0 = Process.GetCurrentProcess().TotalProcessorTime;
        var sw = Stopwatch.StartNew();
        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);
        sw.Stop();
        var fp = Fingerprint(findings);
        foreach (var e in context.Footprint.Snapshot().Where(e => e.Detail.Contains("timing", StringComparison.OrdinalIgnoreCase)))
            _out.WriteLine("TIMING " + e.Detail);
        _out.WriteLine($"BENCH cpu={(Process.GetCurrentProcess().TotalProcessorTime - cpu0).TotalSeconds:F2}s facts={count:N0} findings={findings.Count:N0} elapsed={sw.Elapsed.TotalSeconds:F2}s rate={count / sw.Elapsed.TotalSeconds:N0} facts/s gcHeapMB={GC.GetGCMemoryInfo().HeapSizeBytes / 1048576} committedMB={GC.GetGCMemoryInfo().TotalCommittedBytes / 1048576} gen2={GC.CollectionCount(2)} gen1={GC.CollectionCount(1)} gen0={GC.CollectionCount(0)} fp={fp}");

        if (count >= 100_000) // planted hits are 1-in-500 / 1-in-4000 rows; a small run may legitimately hold none
        {
            Assert.Contains(findings, f => f.Fields.GetValueOrDefault("matchKind") == "pii:Email");
            Assert.Contains(findings, f => f.Fields.GetValueOrDefault("matchKind") == "pii:CreditCard");
        }

        var baseline = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_BASELINE");
        if (!string.IsNullOrEmpty(baseline))
        {
            if (File.Exists(baseline)) Assert.Equal(File.ReadAllText(baseline).Trim(), fp);
            else File.WriteAllText(baseline, fp);
        }
    }

    // FORENSIGHT_BENCH_FACTS_JSON=<facts.json NDJSON>: real-host facts through the Lab analyzer; analyzers.* rows are dropped so only collector facts are re-analyzed.
    [Fact]
    public async Task Keyword_analyzer_throughput_and_findings_on_a_real_facts_json()
    {
        var jsonPath = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_FACTS_JSON");
        if (string.IsNullOrEmpty(jsonPath) || !File.Exists(jsonPath))
            return;
        var facts = new List<Fact>();
        IEnumerable<Fact> all;
        using (var head = File.OpenText(jsonPath))
        {
            // Current facts.json is NDJSON; the 2026-09 VM baselines are one indented JSON array.
            if (head.Read() == '[')
                all = System.Text.Json.JsonSerializer.Deserialize<List<Fact>>(File.ReadAllBytes(jsonPath))!;
            else
                all = File.ReadLines(jsonPath).Where(l => l.Length > 0).Select(l => System.Text.Json.JsonSerializer.Deserialize<Fact>(l)!).ToList();
        }
        foreach (var f in all)
            if (!f.ModuleId.StartsWith("analyzers.", StringComparison.Ordinal))
                facts.Add(f);
        var sidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        var footprint = new FootprintLog();
        var context = new AnalysisContext
        {
            Facts = facts, Progress = new ProgressBroadcaster(), Footprint = footprint,
            SidecarBaseDirectory = Directory.Exists(sidecar) ? sidecar : AppContext.BaseDirectory, LabMode = true,
        };

        var cpu0 = Process.GetCurrentProcess().TotalProcessorTime;
        var sw = Stopwatch.StartNew();
        var findings = await new KeywordHashAnalyzerModule().AnalyzeAsync(context, CancellationToken.None);
        sw.Stop();
        var cpu = (Process.GetCurrentProcess().TotalProcessorTime - cpu0).TotalSeconds;
        foreach (var e in footprint.Snapshot().Where(e => e.Detail.Contains("timing", StringComparison.OrdinalIgnoreCase)))
            _out.WriteLine("TIMING " + e.Detail);
        _out.WriteLine($"BENCHJSON facts={facts.Count:N0} findings={findings.Count:N0} elapsed={sw.Elapsed.TotalSeconds:F2}s cpu={cpu:F2}s fp={Fingerprint(findings)}");
    }

    [Fact]
    public void Store_read_back_throughput_on_a_macOS_lab_shaped_fact_set()
    {
        var count = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_FACTS"), out var n) ? n : 2_000;
        var facts = BuildFacts(count);
        using var store = new EphemeralFactStore();
        var sw = Stopwatch.StartNew();
        store.AddRange(facts);
        var add = sw.Elapsed.TotalSeconds;
        sw.Restart();
        var back = store.All();
        _out.WriteLine($"BENCHSTORE facts={count:N0} add={add:F2}s read-back={sw.Elapsed.TotalSeconds:F2}s rate={count / sw.Elapsed.TotalSeconds:N0} facts/s committedMB={GC.GetGCMemoryInfo().TotalCommittedBytes / 1048576} gen2={GC.CollectionCount(2)} gen1={GC.CollectionCount(1)} gen0={GC.CollectionCount(0)}");
        Assert.Equal(count, back.Count);
        Assert.Equal(facts[count / 2].Fields["volume"], back[count / 2].Fields["volume"]);
    }
}
