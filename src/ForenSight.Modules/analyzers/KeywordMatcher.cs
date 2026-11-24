using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>One keyword/regex hit against one text field.</summary>
internal readonly record struct KeywordHit(string MatchedValue, int Offset);

/// <summary>
/// One compiled, case-insensitive keyword list (docs/decisions/keyword-hash.md §4/§5 #3/#5) —
/// flat `.txt`, one keyword per line, per-list whole-word (`\b…\b`) vs substring toggle. Both
/// modes compile the entire list into ONE alternation <see cref="Regex"/> — a KAPE/Aho-Corasick-
/// equivalent single text pass regardless of list size (gateway §2), the whole-word mode wrapping
/// the alternation in strict `\b` boundaries and the substring mode leaving it unanchored. This
/// stays .NET 8 BCL-only (gateway §5 #11) without reaching for <c>SearchValues&lt;string&gt;</c>,
/// whose multi-string overloads only shipped in .NET 9 — not available on this repo's net8.0
/// target framework.
/// </summary>
internal sealed class CompiledKeywordList
{
    // Bounds a hostile alternation pattern the same way FileCategoryEngine bounds its own
    // regexes (M2) — a huge/adversarial keyword list must degrade to "no match", never hang a
    // matcher thread.
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);

    // A single text field is capped in how many hits one list can contribute — an adversarial
    // text repeating a keyword thousands of times must not balloon findings.
    private const int MaxHitsPerListPerText = 50;

    public required string Name { get; init; }
    public required bool WholeWord { get; init; }
    public required Severity Severity { get; init; }
    public bool Seize { get; init; }   // the list file was marked seize-on-match

    private Regex _pattern = null!;

    public static CompiledKeywordList Compile(string name, IReadOnlyList<string> keywords, bool wholeWord, Severity severity, bool seize = false)
    {
        var alternation = string.Join('|', keywords.Select(Regex.Escape));
        var patternText = wholeWord ? $@"\b(?:{alternation})\b" : $"(?:{alternation})";
        return new CompiledKeywordList
        {
            Name = name,
            WholeWord = wholeWord,
            Severity = severity,
            Seize = seize,
            _pattern = new Regex(patternText, MatcherOptions(keywords.Count), MatchTimeout),
        };
    }

    // Compiled pays for itself over millions of values; the 2000 cap is UNMEASURED (entry count, not text length) - a huge alternation stays interpreted to bound emit time.
    private static RegexOptions MatcherOptions(int keywordCount) =>
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | (keywordCount <= 2000 ? RegexOptions.Compiled : RegexOptions.None);

    public IReadOnlyList<KeywordHit> FindMatches(string text)
    {
        if (string.IsNullOrEmpty(text))
            return Array.Empty<KeywordHit>();

        // NOT an iterator: Regex.Matches() returns a LAZILY-evaluated MatchCollection — the
        // actual matching (and any RegexMatchTimeoutException) happens during enumeration, not
        // at the Matches() call itself. A try/catch that only wraps the Matches() call (and lets
        // a yield-returning foreach run after it, unguarded) never actually catches a timeout —
        // this eager materialization inside the try is what makes the ReDoS containment real.
        var hits = new List<KeywordHit>();
        try
        {
            foreach (Match m in _pattern.Matches(text))
            {
                if (hits.Count >= MaxHitsPerListPerText)
                    break;
                hits.Add(new KeywordHit(m.Value, m.Index));
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return Array.Empty<KeywordHit>(); // pathological text degrades to "no match", never a hang
        }
        return hits;
    }
}

/// <summary>
/// One compiled user-supplied regex list (docs/decisions/keyword-hash.md §4 "keywords-regex/"
/// folder). Each pattern is compiled and matched independently (unlike the literal keyword list,
/// user regexes may carry capture groups/backreferences that don't compose safely under one
/// shared alternation) — every pattern still carries its own hard <see cref="Regex.MatchTimeout"/>
/// so a hostile/pathological operator-supplied pattern degrades to a skipped pattern, never a
/// hang (§0.2 ReDoS discipline, same M2 fix File Category already applies).
/// </summary>
internal sealed class CompiledRegexList
{
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(1);
    private const int MaxHitsPerListPerText = 50;

    public required string Name { get; init; }
    public required Severity Severity { get; init; }
    public bool Seize { get; init; }   // the list file was marked seize-on-match
    private readonly List<Regex> _patterns = new();

    public int PatternCount => _patterns.Count;

    public static CompiledRegexList Compile(string name, IReadOnlyList<string> patterns, Severity severity, bool seize = false)
    {
        var list = new CompiledRegexList { Name = name, Severity = severity, Seize = seize };
        foreach (var p in patterns)
        {
            try
            {
                list._patterns.Add(new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | (patterns.Count <= 500 ? RegexOptions.Compiled : RegexOptions.None), MatchTimeout)); // Compiled: millions of values; the 500 cap is UNMEASURED (entry count, not text length), interpreted past it to bound emit time
            }
            catch (ArgumentException)
            {
                // Malformed operator-supplied pattern — skip just this one line, never abort the
                // whole list load (§4 graceful degradation).
            }
        }
        return list;
    }

    public IReadOnlyList<KeywordHit> FindMatches(string text)
    {
        if (string.IsNullOrEmpty(text))
            return Array.Empty<KeywordHit>();

        var hits = new List<KeywordHit>();
        foreach (var pattern in _patterns)
        {
            // See CompiledKeywordList.FindMatches: MatchCollection enumeration is where a timeout
            // actually fires, so the whole foreach must sit inside the try, not just the call
            // that returns the (lazy) collection.
            try
            {
                var countForThisPattern = 0;
                foreach (Match m in pattern.Matches(text))
                {
                    if (countForThisPattern++ >= MaxHitsPerListPerText)
                        break;
                    hits.Add(new KeywordHit(m.Value, m.Index));
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // ReDoS containment — this one pattern degrades to "no match", the rest of the
                // list still runs.
            }
        }
        return hits;
    }
}

/// <summary>Loads keyword and regex sidecar lists (docs/decisions/keyword-hash.md §5 #3).
/// A missing sidecar folder yields an empty list, never a throw.</summary>
internal static class KeywordListLoader
{
    /// <summary>Naming convention (no separate manifest file needed — one less format to invent):
    /// "&lt;name&gt;.substr.txt" loads in substring mode; every other "*.txt" loads whole-word
    /// (the safer default — "IRS" should not fire on "SHIRT").</summary>
    private const string SubstringSuffix = ".substr";

    public static IReadOnlyList<CompiledKeywordList> LoadKeywordLists(AnalysisContext context, string moduleId)
    {
        var lists = new List<CompiledKeywordList>();
        foreach (var file in SidecarPaths.ListFiles(SidecarPaths.KeywordsDir(context)))
        {
            if (!file.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                continue;

            var lines = ReadLines(file);
            var (name, wholeWord, seize) = ParseKeywordStem(Path.GetFileNameWithoutExtension(file));
            if (lines.Count == 0)
            {
                if (seize) SidecarPaths.DiscloseSeizeIgnored(context.Footprint, moduleId, file, "it loaded no entries");
                continue;
            }

            lists.Add(CompiledKeywordList.Compile(name, lines, wholeWord, Severity.Medium, seize));
            SidecarPaths.DisclosureLoad(context, moduleId, "keyword list", file, lines.Count, seize);
        }
        return lists;
    }

    public static IReadOnlyList<CompiledRegexList> LoadRegexLists(AnalysisContext context, string moduleId)
    {
        var lists = new List<CompiledRegexList>();
        foreach (var file in SidecarPaths.ListFiles(SidecarPaths.KeywordsRegexDir(context)))
        {
            if (!file.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                continue;

            var lines = ReadLines(file);
            var (listName, listSeverity, seize) = HashsetLoader.ParseListStem(Path.GetFileNameWithoutExtension(file), Severity.Medium);
            if (lines.Count == 0)
            {
                if (seize) SidecarPaths.DiscloseSeizeIgnored(context.Footprint, moduleId, file, "it loaded no entries");
                continue;
            }

            // Per-list severity via the SAME "<name>.high.txt" filename convention the hashset
            // loader already uses (HashsetLoader.ParseSeveritySuffix). A credential list —
            // private keys, cloud access keys — is a materially stronger triage signal than a
            // generic identity-document pattern, and severity is how this codebase already
            // expresses "high-value hit"; it needs no new field. Regex lists only: keyword lists
            // carry their own ".substr" filename suffix and are deliberately left alone.
            var compiled = CompiledRegexList.Compile(listName, lines, listSeverity, seize);
            if (compiled.PatternCount == 0)
            {
                if (seize) SidecarPaths.DiscloseSeizeIgnored(context.Footprint, moduleId, file, "none of its patterns compiled");
                continue;
            }

            lists.Add(compiled);
            SidecarPaths.DisclosureLoad(context, moduleId, "regex list", file, compiled.PatternCount, seize);
        }
        return lists;
    }

    /// <summary>List name, whole-word mode and seize flag of a keyword file stem; ".substr" and ".seize" may come in either order.</summary>
    internal static (string Name, bool WholeWord, bool Seize) ParseKeywordStem(string stem)
    {
        var (name, _, seize) = SidecarPaths.ParseStem(stem);
        if (!name.EndsWith(SubstringSuffix, StringComparison.OrdinalIgnoreCase)) return (name, true, seize);
        var (inner, _, seize2) = SidecarPaths.ParseStem(name[..^SubstringSuffix.Length]);
        return (inner, false, seize || seize2);
    }

    internal static List<string> ReadLines(string path)
    {
        var result = new List<string>();
        try
        {
            foreach (var raw in File.ReadLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;
                result.Add(line);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A sidecar file that vanished/became unreadable between enumerate and read degrades
            // to "this one list is empty", never a module-wide failure.
        }
        return result;
    }
}
