using System.Text;
using ForenSight.Modules.MacOS;
using Xunit;
using Xunit.Abstractions;

namespace ForenSight.Tests.Functional;

/// <summary>Skipped unless FORENSIGHT_REALHOST_PROBE=1 (an xunit 2 FactAttribute can only skip statically, so the ctor decides).</summary>
public sealed class RealHostProbeFactAttribute : FactAttribute
{
    public RealHostProbeFactAttribute() { if (Environment.GetEnvironmentVariable("FORENSIGHT_REALHOST_PROBE") != "1") Skip = "set FORENSIGHT_REALHOST_PROBE=1 (and run as root) to probe the real Spotlight store"; }
}

/// <summary>Step 1 probe for the Kind defect (NSStringPboardType) and the cut-short block walks. Read-only: reads store files, prints, writes nothing.</summary>
public sealed class SpotlightRealHostProbe
{
    private readonly ITestOutputHelper _out;
    public SpotlightRealHostProbe(ITestOutputHelper output) => _out = output;

    private static string Esc(string s) => s.Replace("\u0016", "\\x16").Replace("\u0002", "\\x02").Replace("\0", "\\0").Replace("\n", "\\n");
    private static bool IsPasteboard(string? k) => k is not null && k.Contains("PboardType", StringComparison.Ordinal);

    [RealHostProbeFact]
    public void Probe_Kind_Lists_And_CutShort_Blocks()
    {
        const string root = "/System/Volumes/Data/.Spotlight-V100/Store-V2";
        Assert.True(Directory.Exists(root), $"{root} not readable (run with sudo)");
        int allZero = 0, notZero = 0, cutShown = 0, kindShown = 0;
        foreach (var dir in Directory.GetDirectories(root))
        {
            var attrs = SpotlightStoreParser.ParseAttributeTable(File.ReadAllBytes(Path.Combine(dir, "dbStr-1.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-1.map.data")));
            var cats = SpotlightStoreParser.ParseCategoryTable(File.ReadAllBytes(Path.Combine(dir, "dbStr-2.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-2.map.data")));
            var tree = SpotlightStoreParser.ParseIndexTable(File.ReadAllBytes(Path.Combine(dir, "dbStr-4.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-4.map.data")), false);
            var kinds = SpotlightStoreParser.ParseIndexTable(File.ReadAllBytes(Path.Combine(dir, "dbStr-5.map.offsets")), File.ReadAllBytes(Path.Combine(dir, "dbStr-5.map.data")), true);
            var ix = new SpotlightStoreParser.IndexTables(tree, kinds);
            var kindAttr = attrs.Values.FirstOrDefault(a => a.Name == "kMDItemKind");
            _out.WriteLine($"== {dir}  kMDItemKind attr: value_type=0x{kindAttr.ValueType:X2} flags=0x{kindAttr.Flags:X2}");

            foreach (var file in new[] { "store.db", ".store.db" })
            {
                var path = Path.Combine(dir, file);
                if (!File.Exists(path)) continue;
                int cutHere = 0;
                SpotlightStoreParser.CutShortProbe = (block, off, len) =>
                {
                    cutHere++;
                    bool zero = true;
                    for (int i = off; i < block.Length && zero; i++) zero = block[i] == 0;
                    if (zero) allZero++; else notZero++;
                    if (cutShown < 5) { cutShown++; _out.WriteLine($"  cut-short {file}: offset={off} lengthRead={len} blockLen={block.Length} restAllZero={zero}"); }
                };
                IReadOnlyList<SpotlightStoreParser.SpotlightRecord> recs;
                try { recs = SpotlightStoreParser.ParseStore(File.ReadAllBytes(path), attrs, cats, out _, 2_000_000, TimeSpan.FromMinutes(20), ix); }
                finally { SpotlightStoreParser.CutShortProbe = null; }
                _out.WriteLine($"  {file}: {recs.Count} records, {cutHere} cut-short blocks");

                var cands = recs.Where(r => r.Properties.TryGetValue("kMDItemContentType", out var ct) && ct is "public.json" or "public.plain-text")
                    .OrderByDescending(r => IsPasteboard(r.Properties.GetValueOrDefault("kMDItemKind"))).Take(10);
                foreach (var r in cands)
                {
                    if (kindShown++ >= 10) break;
                    var picked = r.Properties.GetValueOrDefault("kMDItemKind");
                    _out.WriteLine($"  record item={r.ItemId} type={r.Properties["kMDItemContentType"]} currentKind='{picked}' (kind attr type=0x{kindAttr.ValueType:X2} flags=0x{kindAttr.Flags:X2})");
                    foreach (var (idx, v) in ix.KindCache.Where(kv => kv.Value == picked).Take(3))
                    {
                        _out.WriteLine($"    dbStr-5 list #{idx}: [{string.Join(", ", kinds[idx])}]");
                        foreach (var id in kinds[idx])
                            _out.WriteLine($"      cat {id}: '{(cats.TryGetValue(id, out var c) ? Esc(c) : "<missing>")}'");
                    }
                }
            }
        }
        _out.WriteLine($"CUT-SHORT TOTAL: restAllZero={allZero} notAllZero={notZero}");
    }
}
