using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>Deserialization shape of the shared thesaurus.json (curated DFIR synonym groups). The
/// JSON key is lowercase "groups" (the JS side reads the same file), so bind it explicitly — STJ is
/// case-sensitive by default.</summary>
public sealed record ThesaurusData([property: JsonPropertyName("groups")] List<List<string>> Groups);

/// <summary>
/// One query token expanded for smart match. <paramref name="SubstringTerms"/> (the literal token, its
/// stem, and long synonyms) match anywhere; <paramref name="BoundaryTerms"/> (short, ambiguous synonyms
/// like "eth"/"btc"/"ip") match only as whole words, so they can't leak into "ethernet"/"script".
/// </summary>
public sealed record SmartExpansion(string Token, IReadOnlyList<string> SubstringTerms, IReadOnlyList<string> BoundaryTerms)
{
    /// <summary>All expanded terms, for the disclosure line.</summary>
    public IEnumerable<string> AllTerms => SubstringTerms.Concat(BoundaryTerms);
}

/// <summary>
/// Gateway #13 smart matching (approved amendment, 2026-07-30): lightweight, OFFLINE, deterministic
/// query expansion — light word-stemming (photos→photo) + a curated, auditable DFIR synonym thesaurus
/// (wallet→crypto/bitcoin/ledger…). NOT an embedding model: every expansion is a version-controlled
/// rule, so every smart hit is explainable and reproducible (the forensic-defensibility requirement).
/// The thesaurus.json is the SAME file the report's Filter Search JS imports — one source of truth,
/// no CLI-vs-report drift.
/// </summary>
public static class SmartMatch
{
    // term -> its whole synonym group. Built once from the embedded thesaurus.json.
    private static readonly Dictionary<string, string[]> Groups = LoadGroups();

    private static Dictionary<string, string[]> LoadGroups()
    {
        var map = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        // A corrupt/missing thesaurus must never brick smart match via a static-ctor throw — degrade to
        // an empty map (smart mode then behaves as stem-only, and literal is entirely unaffected).
        try
        {
            var asm = typeof(SmartMatch).Assembly;
            // Linked via <EmbeddedResource ... LinkBase="Resources"> → ForenSight.Core.Resources.thesaurus.json.
            var name = Array.Find(asm.GetManifestResourceNames(), n => n.EndsWith("thesaurus.json", StringComparison.Ordinal));
            if (name is null)
                return map;

            using var stream = asm.GetManifestResourceStream(name)!;
            var data = JsonSerializer.Deserialize(stream, ForenSightJsonContext.Default.ThesaurusData);
            foreach (var group in data?.Groups ?? new List<List<string>>())
            {
                var arr = group.ToArray();
                foreach (var term in arr)
                    map[term] = arr; // last group wins on the rare duplicate term — keep the map curated so it doesn't happen
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            return new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
        }
        return map;
    }

    /// <summary>
    /// Light suffix stemmer — plural/verb forms to a base so a query for the long form still finds the
    /// short word (substring already handles the reverse). Deliberately tiny and stable; the JS mirror
    /// (smart-match.js) MUST stay identical so CLI and report agree.
    /// </summary>
    public static string Stem(string term)
    {
        var t = term.ToLowerInvariant();
        if (t.Length > 4 && t.EndsWith("ies", StringComparison.Ordinal)) return t[..^3] + "y";
        if (t.Length > 5 && t.EndsWith("ing", StringComparison.Ordinal)) return t[..^3];
        if (t.Length > 4 && t.EndsWith("ed", StringComparison.Ordinal)) return t[..^2];
        if (t.Length > 4 && t.EndsWith("es", StringComparison.Ordinal)) return t[..^2];
        if (t.Length > 3 && t.EndsWith("s", StringComparison.Ordinal) && !t.EndsWith("ss", StringComparison.Ordinal)) return t[..^1];
        return t;
    }

    /// <summary>Synonyms this short use word-boundary matching, not substring, to avoid false hits.</summary>
    private const int ShortTermMax = 4;

    /// <summary>
    /// Expand one query token: the literal token + its stem + long synonyms match as substrings; short
    /// synonyms (≤<see cref="ShortTermMax"/> chars) match only on word boundaries.
    /// </summary>
    public static SmartExpansion Expand(string token)
    {
        var t = token.ToLowerInvariant();
        var stem = Stem(t);
        var substring = new List<string> { t };
        if (stem != t && stem.Length >= 3) substring.Add(stem);
        var boundary = new List<string>();

        foreach (var key in stem != t ? new[] { t, stem } : new[] { t })
        {
            if (!Groups.TryGetValue(key, out var group)) continue;
            foreach (var g in group)
            {
                if (substring.Contains(g, StringComparer.OrdinalIgnoreCase) || boundary.Contains(g, StringComparer.OrdinalIgnoreCase))
                    continue;
                if (g.Length <= ShortTermMax) boundary.Add(g);
                else substring.Add(g);
            }
        }
        return new SmartExpansion(token, substring, boundary);
    }

    /// <summary>
    /// True when <paramref name="needle"/> occurs in <paramref name="haystack"/> flanked by non-alphanumeric
    /// characters (or string edges) — a whole-word match. Case-insensitive, allocation-free, AOT-safe (no
    /// regex). Mirrors the JS boundary check in smart-match.js.
    /// </summary>
    public static bool BoundaryContains(string haystack, string needle)
    {
        if (needle.Length == 0) return false;
        var i = 0;
        while ((i = haystack.IndexOf(needle, i, StringComparison.OrdinalIgnoreCase)) >= 0)
        {
            var end = i + needle.Length;
            var leftOk = i == 0 || !IsAlnum(haystack[i - 1]);
            var rightOk = end == haystack.Length || !IsAlnum(haystack[end]);
            if (leftOk && rightOk) return true;
            i++;
        }
        return false;
    }

    private static bool IsAlnum(char c) => c is (>= '0' and <= '9') or (>= 'a' and <= 'z') or (>= 'A' and <= 'Z');

    /// <summary>Per-token expansions for a whole query — used for matching AND for the disclosure line.</summary>
    public static IReadOnlyList<SmartExpansion> ExpandQuery(IReadOnlyList<string> tokens)
    {
        var result = new List<SmartExpansion>(tokens.Count);
        foreach (var token in tokens)
            result.Add(Expand(token));
        return result;
    }
}
