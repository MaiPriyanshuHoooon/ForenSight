using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #13 Filter Search engine (docs/decisions/filter-search-live-triage.md). Pins the locked
/// literal semantics (§6: case-insensitive substring + whitespace token-AND) AND the approved
/// smart-match amendment (offline stemmer + DFIR thesaurus, with short synonyms matched on word
/// boundaries so "eth" can't leak into "ethernet"). Values only — never field keys.
/// </summary>
public sealed class FactFilterTests
{
    private static Fact F(string module, string sub, params (string k, string? v)[] fields) =>
        new(module, sub, FactClassification.SystemContextMetric,
            fields.ToDictionary(f => f.k, f => f.v));

    private static readonly IReadOnlyList<Fact> Facts = new[]
    {
        F("crossplatform.filecategory", "Downloads", ("name", "wallet-backup.txt"), ("path", "/Users/x/Downloads/wallet-backup.txt")),
        F("crossplatform.browser", "Browsing History", ("url", "https://ethernet-config.local/setup"), ("title", "Ethernet setup")),
        F("crossplatform.osmetrics", "Installed Applications", ("name", "Photos"), ("path", "/System/Applications/Photos.app")),
        F("crossplatform.filecategory", "Downloads", ("name", "vacation.png"), ("path", "/Users/x/Pictures/vacation.png")),
    };

    // ---- literal (locked §6) ----------------------------------------------------------------

    [Fact]
    public void Literal_is_case_insensitive_substring()
    {
        Assert.Single(FactFilter.Apply(Facts, "WALLET"));
        Assert.Single(FactFilter.Apply(Facts, "photos"));
    }

    [Fact]
    public void Literal_tokens_are_conjunctive_and_match_field_values_not_keys()
    {
        // Both tokens present in one fact's values → 1; "name" is a KEY, never searched.
        Assert.Single(FactFilter.Apply(Facts, "photos applications")); // sub-artifact + name
        Assert.Empty(FactFilter.Apply(Facts, "name"));
    }

    [Fact]
    public void Empty_query_matches_everything()
    {
        Assert.Equal(Facts.Count, FactFilter.Apply(Facts, "   ").Count);
        Assert.Equal(Facts.Count, FactFilter.Apply(Facts, null).Count);
    }

    // ---- smart (approved amendment) ---------------------------------------------------------

    [Fact]
    public void Smart_expands_synonyms_via_thesaurus()
    {
        // "crypto" is a synonym of the wallet group → smart finds the wallet fact; literal does not.
        Assert.Empty(FactFilter.Apply(Facts, "crypto", smart: false));
        Assert.Single(FactFilter.Apply(Facts, "crypto", smart: true));
    }

    [Fact]
    public void Smart_stems_plurals_so_the_long_form_finds_the_short_word()
    {
        // "photos" → stem "photo" (substring of "Photos"); also the image group finds vacation.png.
        var hits = FactFilter.Apply(Facts, "photos", smart: true);
        Assert.Contains(hits, f => f.Fields.TryGetValue("name", out var n) && n == "Photos");
        Assert.Contains(hits, f => f.Fields.TryGetValue("name", out var n) && n == "vacation.png"); // via "png"
    }

    [Fact]
    public void Smart_short_synonyms_match_whole_words_only_not_substrings()
    {
        // "eth" (Ethereum abbrev, ≤4 chars) is a boundary term — matches a standalone "eth" token
        // but NOT "ethereum" (prefix, no right boundary) and NOT "ethernet".
        Assert.True(SmartMatch.BoundaryContains("eth-wallet.dat", "eth"));
        Assert.False(SmartMatch.BoundaryContains("ethereum-wallet", "eth"));
        Assert.False(SmartMatch.BoundaryContains("ethernet-config", "eth"));
    }
}
