using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

internal enum HashMatchOutcome { NoMatch, Suppressed, KnownBad }

internal readonly record struct HashMatchResult(HashMatchOutcome Outcome, string? SetName, Severity? Severity);

/// <summary>
/// Hash-first tiering (docs/gateways/keyword-hash.md §4A/§5 #8): known-good suppression checked
/// BEFORE known-bad can fire (FTK KFF Ignore-then-Alert discipline, gateway §4 "known-good
/// checked first"). Owns one <see cref="IHashSetStore"/> per loaded hashset (tiered per-set by
/// <see cref="HashSetStoreFactory"/>) and never touches the target — its only input is the
/// already-computed hex hash string carried on a fact.
/// </summary>
internal sealed class HashMatcher : IDisposable
{
    private readonly List<(LoadedHashset Set, IHashSetStore Store)> _knownGood = new();
    private readonly List<(LoadedHashset Set, IHashSetStore Store)> _knownBad = new();

    public bool HasAnySets => _knownGood.Count > 0 || _knownBad.Count > 0;

    public static HashMatcher Load(AnalysisContext context, string moduleId)
    {
        var matcher = new HashMatcher();
        foreach (var set in HashsetLoader.LoadAll(context, moduleId))
        {
            var store = HashSetStoreFactory.Build(set);
            (set.KnownGood ? matcher._knownGood : matcher._knownBad).Add((set, store));
        }
        return matcher;
    }

    /// <summary>Matches one hex-encoded hash (MD5 or SHA256, whichever the fact carries) against
    /// every loaded set of the matching width. Returns the first hit; known-good sets are always
    /// consulted first regardless of load order.</summary>
    public HashMatchResult Match(string hexHash)
    {
        byte[] bytes;
        try
        {
            bytes = Convert.FromHexString(hexHash);
        }
        catch (FormatException)
        {
            return new HashMatchResult(HashMatchOutcome.NoMatch, null, null); // malformed/untrusted input — fail closed, never throw
        }

        foreach (var (set, store) in _knownGood)
        {
            if (store.Contains(bytes))
                return new HashMatchResult(HashMatchOutcome.Suppressed, set.Name, null);
        }

        foreach (var (set, store) in _knownBad)
        {
            if (store.Contains(bytes))
                return new HashMatchResult(HashMatchOutcome.KnownBad, set.Name, set.DefaultSeverity);
        }

        return new HashMatchResult(HashMatchOutcome.NoMatch, null, null);
    }

    /// <summary>
    /// M2(b) — the memory-utilization/entry-count range gateway §0.2 requires in the footprint
    /// log. Reported as a RANGE, not a fake precise number: the low bound is raw hash bytes (the
    /// mapped/Bloom tier's real cost once paged), the high bound is the in-memory tier's actual
    /// cost (a boxed hex `string` per entry in a `HashSet&lt;string&gt;`) — which bound applies to
    /// any given set depends on <see cref="HashSetStoreFactory"/>'s entry-count cutoff, which this
    /// disclosure does not need to know precisely to be honest about the range.
    /// </summary>
    public void DiscloseMemoryFootprint(FootprintLog footprint, string moduleId)
    {
        var allSets = _knownGood.Concat(_knownBad).Select(x => x.Set).ToList();
        var totalEntries = allSets.Sum(s => s.Entries.Count);
        if (totalEntries == 0)
            return;

        var lowBoundBytes = allSets.Sum(s => (long)s.Entries.Count * ((s.Algo == HashAlgoKind.Md5 ? 16 : 32) + 2));
        var highBoundBytes = allSets.Sum(s => (long)s.Entries.Count * ((s.Algo == HashAlgoKind.Md5 ? 32 : 64) * 2 + 48));

        footprint.Record(FootprintKind.Other, moduleId,
            $"Keyword/Hash: {totalEntries:N0} total hashset entries loaded across {allSets.Count} set(s) " +
            $"({_knownGood.Count} known-good, {_knownBad.Count} known-bad) — approx " +
            $"{lowBoundBytes / (1024.0 * 1024):N1}-{highBoundBytes / (1024.0 * 1024):N1} MB resident " +
            "(gateway §0.2 memory-utilization range; exact figure depends on which store tier each set landed in).");
    }

    public void Dispose()
    {
        foreach (var (_, store) in _knownGood)
            store.Dispose();
        foreach (var (_, store) in _knownBad)
            store.Dispose();
    }
}
