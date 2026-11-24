namespace ForenSight.Core;

/// <summary>
/// Gateway #13 — Filter Search (docs/decisions/filter-search-live-triage.md, Option B). A pure,
/// CLI-first matching engine over facts ALREADY in the ephemeral store: a view/query layer, never
/// target access, no footprint. Match semantics are LOCKED (§6, 2026-07-29): case-insensitive
/// substring **+ whitespace token-AND** — a multi-token query requires EVERY token to be a
/// substring (case-insensitive) of the fact's searchable strings. Deliberately NOT a document-body
/// search — that stays the Gateway #10 Lab index's job (§5 hard boundary).
/// </summary>
public static class FactFilter
{
    /// <summary>
    /// The searchable strings of one fact (§6 Q1 — "all collected metadata strings"): its module id,
    /// sub-artifact, and every field VALUE. Field KEYS are schema, not collected metadata, so they are
    /// never searched (matching the report's own per-row search, facts-table.js).
    /// </summary>
    private static IEnumerable<string> Searchable(Fact fact)
    {
        yield return fact.ModuleId;
        yield return fact.SubArtifact;
        foreach (var value in fact.Fields.Values)
            if (value is not null)
                yield return value;
    }

    /// <summary>
    /// Split a raw query into match tokens on any whitespace. An empty/all-whitespace query yields no
    /// tokens — an empty filter that matches everything (nothing to narrow by).
    /// </summary>
    public static string[] Tokenize(string? query) =>
        string.IsNullOrWhiteSpace(query)
            ? Array.Empty<string>()
            : query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

    /// <summary>
    /// True when EVERY token is a case-insensitive substring of at least one of the fact's searchable
    /// strings (token-AND). No tokens ⇒ true (the empty filter matches all).
    /// </summary>
    public static bool Matches(Fact fact, IReadOnlyList<string> tokens)
    {
        ArgumentNullException.ThrowIfNull(fact);
        ArgumentNullException.ThrowIfNull(tokens);

        foreach (var token in tokens)
        {
            var tokenHit = false;
            foreach (var s in Searchable(fact))
            {
                if (s.Contains(token, StringComparison.OrdinalIgnoreCase))
                {
                    tokenHit = true;
                    break;
                }
            }
            if (!tokenHit)
                return false;
        }
        return true;
    }

    /// <summary>
    /// Smart-match variant of <see cref="Matches(Fact, IReadOnlyList{string})"/>: each ORIGINAL token
    /// matches when ANY of its expanded terms (<see cref="SmartMatch.Expand"/>) is a substring — the
    /// token-AND is still across the original tokens, so multi-word queries stay conjunctive.
    /// </summary>
    public static bool MatchesSmart(Fact fact, IReadOnlyList<SmartExpansion> expansions)
    {
        ArgumentNullException.ThrowIfNull(fact);
        ArgumentNullException.ThrowIfNull(expansions);

        foreach (var expansion in expansions)
        {
            var tokenHit = false;
            foreach (var s in Searchable(fact))
            {
                foreach (var term in expansion.SubstringTerms)
                {
                    if (s.Contains(term, StringComparison.OrdinalIgnoreCase)) { tokenHit = true; break; }
                }
                if (!tokenHit)
                {
                    foreach (var term in expansion.BoundaryTerms)
                    {
                        if (SmartMatch.BoundaryContains(s, term)) { tokenHit = true; break; }
                    }
                }
                if (tokenHit) break;
            }
            if (!tokenHit)
                return false;
        }
        return true;
    }

    /// <summary>
    /// The curated view: every fact matching <paramref name="query"/>, source order preserved (triage
    /// narration can depend on collection order — never re-sort here). Tokenised once, then linear.
    /// With <paramref name="smart"/>, tokens are expanded via the offline stemmer + DFIR thesaurus
    /// (<see cref="SmartMatch"/>) before matching; otherwise it stays the locked literal filter.
    /// </summary>
    // ponytail: linear scan over the materialised fact list. The ephemeral store holds bounded
    // metadata rows (already all in memory for the report), so an in-process filter is right; swap to
    // a SQL LIKE / FTS mirror only if fact counts ever outgrow memory.
    public static IReadOnlyList<Fact> Apply(IEnumerable<Fact> facts, string? query, bool smart = false)
    {
        ArgumentNullException.ThrowIfNull(facts);

        var tokens = Tokenize(query);
        var results = new List<Fact>();
        if (smart && tokens.Length > 0)
        {
            var expansions = SmartMatch.ExpandQuery(tokens);
            foreach (var fact in facts)
                if (MatchesSmart(fact, expansions))
                    results.Add(fact);
        }
        else
        {
            foreach (var fact in facts)
                if (Matches(fact, tokens))
                    results.Add(fact);
        }
        return results;
    }
}
