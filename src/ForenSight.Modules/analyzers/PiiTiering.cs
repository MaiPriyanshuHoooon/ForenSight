using System.Reflection;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;   // the tiering rule itself lives in HitRater.cs

/// <summary>Public values (token contracts, genesis addresses, documented test cards) that are well-formed but evidence of nothing; embedded starter list plus optional sidecar files.</summary>
internal sealed class KnownPublicValues
{
    internal const string Subdir = "pii-known-public";
    private const string ResourceName = "ForenSight.Modules.Resources.pii-known-public.txt";
    private readonly HashSet<string> _values;
    private KnownPublicValues(HashSet<string> values) => _values = values;
    public int Count => _values.Count;

    public static readonly KnownPublicValues None = new(new HashSet<string>());

    /// <summary>0x addresses compare lower-case; card numbers compare digits-only; everything else exact.</summary>
    internal static string Normalize(string v)
    {
        v = v.Trim();
        if (v.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) return v.ToLowerInvariant();
        return v.Length > 0 && v.All(c => char.IsDigit(c) || c is ' ' or '-') ? new string(v.Where(char.IsDigit).ToArray()) : v;
    }

    public bool Contains(string value) => _values.Contains(Normalize(value));

    public static KnownPublicValues Load(AnalysisContext context, string moduleId)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        void Add(IEnumerable<string> lines) { foreach (var raw in lines) { var l = raw.Trim(); if (l.Length > 0 && !l.StartsWith('#')) set.Add(Normalize(l)); } }
        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName);
            if (stream is not null) { using var r = new StreamReader(stream); Add(r.ReadToEnd().Split('\n')); }
        }
        catch (IOException) { }
        foreach (var path in SidecarPaths.ListFiles(Path.Combine(context.SidecarBaseDirectory, Subdir)))
        {
            try
            {
                var before = set.Count;
                Add(File.ReadLines(path));
                SidecarPaths.DisclosureLoad(context, moduleId, "known-public PII values", path, set.Count - before);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"Known-public PII values: '{path}' could not be read — {ex.GetType().Name}. Its values were NOT treated as public.");
            }
        }
        return new KnownPublicValues(set);
    }
}
