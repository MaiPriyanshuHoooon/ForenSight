using System.Diagnostics;
using System.Text;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Attributes Keyword Hits time to individual Spotlight fields on round-4-shaped rows (reconstructed_path, liveness_checked_at, other_properties...).
/// FORENSIGHT_BENCH_SPOT=383734 sets the row count; FORENSIGHT_BENCH_REAL=&lt;facts.json&gt; swaps in the real surviving Spotlight rows (read-only).
/// </summary>
[Trait("Category", "Benchmark")]
public sealed class SpotlightR4CostBenchmarkTests
{
    private readonly ITestOutputHelper _out;
    public SpotlightR4CostBenchmarkTests(ITestOutputHelper output) => _out = output;

    private static string Lower(Random r, int n) { var c = new char[n]; for (var i = 0; i < n; i++) c[i] = (char)('a' + r.Next(26)); return new string(c); }
    private static string Hex(Random r, int n) { var c = new char[n]; for (var i = 0; i < n; i++) c[i] = "0123456789abcdef"[r.Next(16)]; return new string(c); }
    private static string Digits(Random r, int n) { var c = new char[n]; for (var i = 0; i < n; i++) c[i] = (char)('0' + r.Next(10)); return new string(c); }

    // Mix measured on the r4 sweep: ~29% S2 cache data, ~14% site-packages, ~11% service-worker, ~8% node_modules, rest user files.
    internal static List<Fact> BuildSpotlightR4(int count, int seed = 7)
    {
        var r = new Random(seed);
        var facts = new List<Fact>(count);
        const string vol = "/System/Volumes/Data";
        for (var i = 0; i < count; i++)
        {
            var k = r.Next(100);
            string name, dir;
            if (k < 29) { name = Hex(r, 32); dir = $"/Users/alice/Library/Caches/com.{Lower(r, 7)}.{Lower(r, 6)}/Cache/Cache_Data"; }
            else if (k < 43) { name = Lower(r, 9) + ".py"; dir = $"/Users/alice/dev/{Lower(r, 6)}/venv/lib/python3.12/site-packages/{Lower(r, 8)}/{Lower(r, 6)}"; }
            else if (k < 54) { name = Hex(r, 16); dir = $"/Users/alice/Library/Application Support/{Lower(r, 7)}/Service Worker/CacheStorage/{Hex(r, 40)}/{Hex(r, 40)}"; }
            else if (k < 62) { name = Lower(r, 8) + ".js"; dir = $"/Users/alice/dev/{Lower(r, 6)}/node_modules/{Lower(r, 8)}/lib/{Lower(r, 5)}"; }
            else { name = $"{Lower(r, 10)} {Digits(r, 3)}.pdf"; dir = $"/Users/alice/{(r.Next(2) == 0 ? "Documents" : "Downloads")}/{Lower(r, 7)}"; }
            var path = dir + "/" + name;
            var other = new StringBuilder("kMDItemContentTypeTree=public.data | public.item · _kMDItemStaticInterestScore=1");
            for (var p = r.Next(2, 14); p > 0; p--) other.Append(" · kMDItem").Append(Lower(r, 9)).Append('=').Append(Digits(r, r.Next(1, 12)));
            facts.Add(new Fact("macos.artifacts.lab", "Spotlight Store", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["item_id"] = Digits(r, 8), ["parent_id"] = Digits(r, 7), ["last_updated_utc"] = "2026-09-29T18:09:09.2186640+00:00",
                ["source_generation"] = "store.db, .store.db", ["record_count"] = "2",
                ["source_store_dir"] = vol + "/.Spotlight-V100/Store-V2/AF897562-4F95-4CE7-8079-BA7256CE6866", ["volume"] = vol + "/.Spotlight-V100",
                ["file_name"] = name, ["content_type"] = "public.data", ["kind"] = "Document", ["owner_uid"] = "501",
                ["owner_uid_note"] = "non-system user account (macOS assigns UID 501+ to human-created accounts, by convention)", ["owner_gid"] = "20",
                ["path_complete"] = "True", ["reconstructed_path"] = path, ["liveness_checked_at"] = vol + path, ["liveness"] = "Present",
                ["content_created_utc"] = "2022-02-07T07:51:40.7269377+00:00", ["added_to_folder_utc"] = "2022-05-24T04:07:24.7419769+00:00",
                ["content_modified_utc"] = "2022-02-07T07:51:40.7277454+00:00", ["file_size"] = Digits(r, 6),
                ["other_properties"] = other.ToString(),
            }));
        }
        return facts;
    }

    private static List<Fact> LoadReal(string file)
    {
        var list = new List<Fact>();
        foreach (var line in File.ReadLines(file))
        {
            var t = line.Trim().TrimEnd(',');
            if (!t.StartsWith("{\"ModuleId", StringComparison.Ordinal) || !t.Contains("\"Spotlight Store\"", StringComparison.Ordinal)) continue;
            using var doc = JsonDocument.Parse(t);
            var fields = new Dictionary<string, string?>();
            foreach (var p in doc.RootElement.GetProperty("Fields").EnumerateObject()) fields[p.Name] = p.Value.GetString();
            list.Add(new Fact("macos.artifacts.lab", "Spotlight Store", FactClassification.SystemContextMetric, fields));
        }
        return list;
    }

    private async Task<double> Run(IReadOnlyList<Fact> facts)
    {
        var sidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        var ctx = new AnalysisContext
        {
            Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(),
            SidecarBaseDirectory = Directory.Exists(sidecar) ? sidecar : AppContext.BaseDirectory, LabMode = true,
        };
        var sw = Stopwatch.StartNew();
        await new KeywordHashAnalyzerModule().AnalyzeAsync(ctx, CancellationToken.None);
        return sw.Elapsed.TotalSeconds;
    }

    [Fact]
    public async Task Keyword_cost_by_spotlight_field()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_REAL");
        var facts = !string.IsNullOrEmpty(real) ? LoadReal(real)
            : BuildSpotlightR4(int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_SPOT"), out var n) ? n : 20_000);
        _out.WriteLine($"rows={facts.Count:N0} source={(string.IsNullOrEmpty(real) ? "synthetic" : "real")}");
        await Run(facts.Take(2000).ToList()); // warm-up: JIT and regex compile
        var total = await Run(facts);
        _out.WriteLine($"ALL FIELDS      {total,8:F2}s");
        var baseline = await Run(facts.Take(1).ToList()); // fixed cost: sidecar, hashset and regex-list load
        _out.WriteLine($"FIXED OVERHEAD  {baseline,8:F2}s");
        // Each variant drops a field set; the saving vs ALL FIELDS is that set's cost.
        var variants = new (string Label, string[] Drop)[]
        {
            ("-liveness_checked_at", new[] { "liveness_checked_at" }),
            ("-reconstructed_path", new[] { "reconstructed_path" }),
            ("-other_properties", new[] { "other_properties" }),
            ("-source_store_dir,volume,owner_uid_note,path_fidelity", new[] { "source_store_dir", "volume", "owner_uid_note", "path_fidelity", "source_generation" }),
            ("-all four groups above", new[] { "liveness_checked_at", "reconstructed_path", "other_properties", "source_store_dir", "volume", "owner_uid_note", "path_fidelity", "source_generation" }),
            ("only other_properties", Array.Empty<string>()),
        };
        foreach (var (label, drop) in variants)
        {
            var set = label.StartsWith("only ", StringComparison.Ordinal)
                ? facts.Select(f => new Fact(f.ModuleId, f.SubArtifact, f.Classification, f.Fields.Where(kv => kv.Key == "other_properties").ToDictionary(kv => kv.Key, kv => kv.Value))).ToList()
                : facts.Select(f => new Fact(f.ModuleId, f.SubArtifact, f.Classification, f.Fields.Where(kv => !drop.Contains(kv.Key)).ToDictionary(kv => kv.Key, kv => kv.Value))).ToList();
            var t = await Run(set);
            _out.WriteLine($"{label,-58} {t,8:F2}s  (net of fixed {t - baseline,7:F2}s)");
        }
    }

    [Fact]
    public void Pii_engine_cpu_by_spotlight_field()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_REAL");
        var facts = !string.IsNullOrEmpty(real) ? LoadReal(real)
            : BuildSpotlightR4(int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_SPOT"), out var n) ? n : 20_000);
        foreach (var f in facts.Take(2000)) foreach (var (k, v) in f.Fields) if (v is not null) PiiEngine.FindMatches(k, v, f.SubArtifact, out _, out _); // warm-up
        var perField = new Dictionary<string, (double Sec, long Chars, long Values, HashSet<string> Distinct)>();
        foreach (var f in facts)
            foreach (var (k, v) in f.Fields)
            {
                if (string.IsNullOrEmpty(v)) continue;
                var t0 = Stopwatch.GetTimestamp();
                PiiEngine.FindMatches(k, v, f.SubArtifact, out _, out _);
                var dt = Stopwatch.GetElapsedTime(t0).TotalSeconds;
                var e = perField.GetValueOrDefault(k, (0, 0, 0, new HashSet<string>()));
                e.Distinct.Add(v);
                perField[k] = (e.Sec + dt, e.Chars + v.Length, e.Values + 1, e.Distinct);
            }
        _out.WriteLine($"PII single-thread CPU, rows={facts.Count:N0}, total={perField.Values.Sum(x => x.Sec):F2}s");
        foreach (var (k, x) in perField.OrderByDescending(x => x.Value.Sec).Take(12))
            _out.WriteLine($"{k,-22} {x.Sec,7:F2}s  values={x.Values,9:N0} distinct={x.Distinct.Count,9:N0} avgChars={x.Chars / Math.Max(1, x.Values),5}");
    }

    [Fact]
    public void Keyword_and_regex_list_cpu_by_spotlight_field()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_REAL");
        var facts = !string.IsNullOrEmpty(real) ? LoadReal(real)
            : BuildSpotlightR4(int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_SPOT"), out var n) ? n : 20_000);
        var sidecar = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../../sidecar"));
        var ctx = new AnalysisContext { Facts = facts, Progress = new ProgressBroadcaster(), Footprint = new FootprintLog(), SidecarBaseDirectory = sidecar, LabMode = true };
        var kw = KeywordListLoader.LoadKeywordLists(ctx, "analyzers.keywordhash");
        var rx = KeywordListLoader.LoadRegexLists(ctx, "analyzers.keywordhash");
        _out.WriteLine($"keyword lists={kw.Count} regex lists={rx.Count}");
        var perField = new Dictionary<string, (double Kw, double Rx)>();
        foreach (var f in facts)
            foreach (var (k, v) in f.Fields)
            {
                if (string.IsNullOrEmpty(v)) continue;
                var t0 = Stopwatch.GetTimestamp();
                foreach (var l in kw) l.FindMatches(v);
                var t1 = Stopwatch.GetTimestamp();
                foreach (var l in rx) l.FindMatches(v);
                var t2 = Stopwatch.GetTimestamp();
                var e = perField.GetValueOrDefault(k);
                perField[k] = (e.Kw + Stopwatch.GetElapsedTime(t0, t1).TotalSeconds, e.Rx + Stopwatch.GetElapsedTime(t1, t2).TotalSeconds);
            }
        _out.WriteLine($"list CPU total kw={perField.Values.Sum(x => x.Kw):F2}s rx={perField.Values.Sum(x => x.Rx):F2}s");
        foreach (var (k, x) in perField.OrderByDescending(x => x.Value.Kw + x.Value.Rx).Take(8))
            _out.WriteLine($"{k,-22} kw={x.Kw,6:F2}s rx={x.Rx,6:F2}s");
    }

    [Fact]
    public async Task Analyzer_total_with_gc_stats()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_REAL");
        var facts = !string.IsNullOrEmpty(real) ? LoadReal(real)
            : BuildSpotlightR4(int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_SPOT"), out var n) ? n : 20_000);
        await Run(facts.Take(2000).ToList());
        var g0 = GC.CollectionCount(0); var g2 = GC.CollectionCount(2); var pause0 = GC.GetTotalPauseDuration();
        var t = await Run(facts);
        _out.WriteLine($"ANALYZER rows={facts.Count:N0} elapsed={t:F2}s gen0={GC.CollectionCount(0) - g0} gen2={GC.CollectionCount(2) - g2} gcPause={(GC.GetTotalPauseDuration() - pause0).TotalSeconds:F2}s committedMB={GC.GetGCMemoryInfo().TotalCommittedBytes / 1048576}");
    }

    [Fact]
    public async Task Whole_lab_shape_fsevents_plus_spotlight_r4_with_gc_stats()
    {
        var spot = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_SPOT"), out var n) ? n : 383_734;
        var old = int.TryParse(Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_OLD_SPOT"), out var o) ? o : 0; // 223322 reproduces the pre-round-4 shape
        var facts = KeywordHashThroughputBenchmarkTests.BuildFacts(820_000).Where(f => f.SubArtifact == "macOS FSEvents").ToList();
        if (old > 0) facts.AddRange(KeywordHashThroughputBenchmarkTests.BuildFacts(old * 4).Where(f => f.SubArtifact == "Spotlight Store").Take(old));
        if (spot > 0) facts.AddRange(BuildSpotlightR4(spot));
        var liveMB = GC.GetTotalMemory(true) / 1048576; // the fact set alone, as the snapshot holds it
        await Run(facts.Take(2000).ToList());
        var g2 = GC.CollectionCount(2); var pause0 = GC.GetTotalPauseDuration();
        var t = await Run(facts);
        _out.WriteLine($"WHOLE factsLiveMB={liveMB:N0} peakRssMB={System.Diagnostics.Process.GetCurrentProcess().PeakWorkingSet64 / 1048576:N0} facts={facts.Count:N0} (fsevents={facts.Count(f => f.SubArtifact == "macOS FSEvents"):N0}) elapsed={t:F2}s gen2={GC.CollectionCount(2) - g2} gcPause={(GC.GetTotalPauseDuration() - pause0).TotalSeconds:F2}s committedMB={GC.GetGCMemoryInfo().TotalCommittedBytes / 1048576}");
    }

    // Same walk as MacDeletedCollector.CheckLiveness, but a directory proven Present is remembered (ponytail: ancestors are re-stat'ed once per row today).
    private static MacDeletedCollector.Liveness CachedLiveness(string livePath, Dictionary<string, bool> presentDirs)
    {
        var rest = livePath.Split('/', StringSplitOptions.RemoveEmptyEntries);
        var cur = "";
        for (var i = 0; i < rest.Length; i++)
        {
            cur += "/" + rest[i];
            if (i < rest.Length - 1 && presentDirs.ContainsKey(cur)) continue;
            var link = new FileInfo(cur).LinkTarget;
            if (link is not null) return i == rest.Length - 1 ? MacDeletedCollector.Liveness.Present : MacDeletedCollector.Liveness.Undeterminable;
            try { _ = File.GetAttributes(cur); } catch (FileNotFoundException) { return MacDeletedCollector.Liveness.ProvablyAbsent; } catch (DirectoryNotFoundException) { return MacDeletedCollector.Liveness.ProvablyAbsent; } catch (Exception) { return MacDeletedCollector.Liveness.Undeterminable; }
            if (i < rest.Length - 1) presentDirs[cur] = true;
        }
        return MacDeletedCollector.Liveness.Present;
    }

    [Fact]
    public void Liveness_and_path_building_cost_on_real_paths()
    {
        var real = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_REAL");
        if (string.IsNullOrEmpty(real)) return;
        var paths = LoadReal(real).Select(f => f.Fields.GetValueOrDefault("liveness_checked_at")).Where(p => !string.IsNullOrEmpty(p)).Select(p => p!).ToList();
        foreach (var p in paths.Take(500)) MacDeletedCollector.CheckLiveness(p); // warm-up
        var sw = Stopwatch.StartNew();
        var states = new int[3];
        foreach (var p in paths) states[(int)MacDeletedCollector.CheckLiveness(p)]++;
        var cur = sw.Elapsed.TotalSeconds;
        sw.Restart();
        var cache = new Dictionary<string, bool>();
        var states2 = new int[3];
        foreach (var p in paths) states2[(int)CachedLiveness(p, cache)]++;
        var cached = sw.Elapsed.TotalSeconds;
        var depth = paths.Average(p => p.Count(c => c == '/'));
        _out.WriteLine($"LIVENESS paths={paths.Count:N0} avgDepth={depth:F1} current={cur:F2}s ({cur / paths.Count * 1e6:F0} us/path) cachedAncestors={cached:F2}s present/absent/undet={states[0]}/{states[1]}/{states[2]} cachedSame={states.SequenceEqual(states2)}");
    }

    [Fact]
    public void Store_read_back_cost_per_spotlight_row_shape()
    {
        // FORENSIGHT_BENCH_SHAPE=r4|old runs one shape per process so the second never inherits the first's heap.
        var only = Environment.GetEnvironmentVariable("FORENSIGHT_BENCH_SHAPE");
        var shapes = new List<(string, List<Fact>)>();
        if (only != "r4") shapes.Add(("pre-r4 spotlight shape x223k", KeywordHashThroughputBenchmarkTests.BuildFacts(223_322 * 4).Where(f => f.SubArtifact == "Spotlight Store").Take(223_322).ToList()));
        if (only != "old") shapes.Add(("r4 spotlight shape x383k", BuildSpotlightR4(383_734)));
        foreach (var (label, facts) in shapes)
        {
            using var store = new EphemeralFactStore();
            var sw = Stopwatch.StartNew();
            store.AddRange(facts);
            var add = sw.Elapsed.TotalSeconds;
            sw.Restart();
            var back = store.All();
            var read = sw.Elapsed.TotalSeconds;
            var jsonMB = facts.Sum(f => f.Fields.Sum(kv => (long)kv.Key.Length + (kv.Value?.Length ?? 0) + 6)) / 1048576;
            _out.WriteLine($"READBACK {label}: rows={back.Count:N0} fieldBytes~{jsonMB:N0}MB add={add:F2}s readBack={read:F2}s ({read / back.Count * 1e6:F0} us/row)");
        }
    }
}
