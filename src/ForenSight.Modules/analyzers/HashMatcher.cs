using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

internal enum HashMatchOutcome { NoMatch, Suppressed, KnownBad }

internal readonly record struct HashMatchResult(HashMatchOutcome Outcome, string? SetName, Severity? Severity, bool Seize = false);

/// <summary>
/// The resolved cross-algorithm hash verdict for one fact (fix A2, docs/gateways/keyword-hash.md
/// §5 #12). <see cref="Conflict"/> true means sha256 and md5 disagreed (one known-good, the other
/// known-bad) — <see cref="Outcome"/> is then always <see cref="HashMatchOutcome.KnownBad"/> and
/// <see cref="SetName"/> is null (deliberately: neither single set "owns" a conflicting verdict),
/// with <see cref="Note"/> carrying the human-readable "conflicting hashset verdicts (...)"
/// explanation. Shared by every analyzer that matches a fact's md5/sha256 fields against the
/// loaded hashsets (<c>KeywordHashAnalyzerModule</c>, <c>LiveIocAnalyzer</c> — docs/gateways/
/// live-ioc.md task instruction "reuse the existing hashset loader/store machinery").
/// </summary>
internal readonly record struct HashVerdict(
    HashMatchOutcome Outcome,
    string? SetName,
    Severity? Severity,
    HashAlgoKind? Algo,
    bool Conflict,
    string? Note,
    bool Seize = false);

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

    // Known-good (NSRL) only earns its cost in Lab Mode, where it decides YARA candidacy. In Live it only
    // silenced a handful of heuristic rows, for ~4 s of USB lookups plus a 2.3 GB re-hash per scan.
    // Shared through the scan memo when there is one (the 72 MB MalwareBazaar list was parsed once per
    // analyzer); `owned` tells the caller whether disposing it is its job.
    public static HashMatcher Load(AnalysisContext context, string moduleId, out bool owned)
    {
        HashMatcher Fresh() => Load(context.SidecarBaseDirectory, context.Footprint, context.SidecarDigests, moduleId, includeKnownGood: context.LabMode);
        owned = context.ScanMemo is null;
        if (owned)
            return Fresh();
        var shared = context.ScanMemo!.GetOrAdd(nameof(HashMatcher), _ => new Lazy<object>(Fresh));
        if (shared.IsValueCreated)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Keyword/Hash: the hashsets already loaded were reused, not read again. They were disclosed above.");
        return (HashMatcher)shared.Value;
    }

    /// <summary>Collector-side entry (the carving module hashes bodies itself): same sets, no AnalysisContext.</summary>
    public static HashMatcher Load(string sidecarBaseDirectory, FootprintLog footprint, SidecarDigests? digests, string moduleId,
        bool includeKnownGood = true)
    {
        var matcher = new HashMatcher();
        if (!includeKnownGood)
            footprint.Record(FootprintKind.Other, moduleId,
                "Keyword/Hash: known-good sets were not consulted in Live Triage. These are the hashsets/known-good sets, e.g. NSRL. " +
                "Known-bad matching is unaffected. Consequence: no file is suppressed as known-good, so a stock " +
                "binary showing a heuristic signal (e.g. running from Temp) is reported rather than silenced. " +
                "Lab Mode consults them.");
        foreach (var set in HashsetLoader.LoadAll(sidecarBaseDirectory, footprint, digests, moduleId))
        {
            if (set.KnownGood && !includeKnownGood)
                continue;
            var store = HashSetStoreFactory.Build(set);
            (set.KnownGood ? matcher._knownGood : matcher._knownBad).Add((set, store));
        }

        // H1 tier: pre-sorted `.hashidx` files are mmapped directly, never parsed into memory —
        // the only path that can carry an NSRL-scale set (72.9M SHA-256). Loaded here rather than
        // in HashsetLoader because they have no in-memory Entries list to return.
        foreach (var (knownGood, dir) in new[]
                 {
                     (true, Path.Combine(SidecarPaths.HashsetsDir(sidecarBaseDirectory), "known-good")),
                     (false, Path.Combine(SidecarPaths.HashsetsDir(sidecarBaseDirectory), "known-bad")),
                 })
        {
            if (knownGood && !includeKnownGood)
                continue;
            foreach (var file in SidecarPaths.ListFiles(dir))
            {
                if (!file.EndsWith(".hashidx", StringComparison.OrdinalIgnoreCase))
                    continue;

                var mapped = MappedFileHashSetStore.TryOpen(file, knownGood);
                if (mapped is null)
                {
                    if (HashsetLoader.ParseListStem(Path.GetFileNameWithoutExtension(file), Severity.High).Seize && !knownGood)
                        SidecarPaths.DiscloseSeizeIgnored(footprint, moduleId, file, "its index was rejected");
                    footprint.Record(FootprintKind.Other, moduleId,
                        $"Keyword/Hash: the {(knownGood ? "known-good" : "known-bad")} index '{Path.GetFileName(file)}' was rejected and not loaded. " +
                        "It has a bad magic/version, is truncated, or its size disagrees with its header. " +
                        "This set contributes nothing to this run; re-run tools/provision-sidecar.py to rebuild it.");
                    continue;
                }

                SidecarPaths.DisclosureLoad(footprint, digests, moduleId,
                    knownGood ? "known-good mmap index" : "known-bad mmap index", file, checked((int)Math.Min(mapped.Count, int.MaxValue)), mapped.Seize);

                var set = new LoadedHashset(mapped.Name, knownGood,
                    HashAlgoKind.Sha256, Array.Empty<HashsetEntry>(), mapped.Severity, mapped.Seize);
                (knownGood ? matcher._knownGood : matcher._knownBad).Add((set, mapped));
            }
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
                return new HashMatchResult(HashMatchOutcome.KnownBad, set.Name, set.DefaultSeverity, set.Seize);
        }

        return new HashMatchResult(HashMatchOutcome.NoMatch, null, null);
    }

    /// <summary>
    /// A2 (locked precedence, docs/gateways/keyword-hash.md §5): both algorithms present on a
    /// fact are ALWAYS evaluated — never short-circuit on the first hit. When exactly one
    /// algorithm has a verdict, that verdict wins. When both have a verdict and AGREE, SHA256
    /// takes precedence (the stronger, less collision-prone algorithm) for which named set gets
    /// credited. When both have a verdict and DISAGREE (one known-good, the other known-bad),
    /// neither is trusted silently — this is a <see cref="HashVerdict.Conflict"/>, always
    /// surfaced as a High finding so a human examiner adjudicates rather than the engine picking
    /// a side. Reads a fact's "md5"/"sha256" fields directly — the same two field names every
    /// hash-carrying fact in this codebase uses (File Category, Binary Integrity).
    /// </summary>
    public HashVerdict MatchFact(Fact fact)
    {
        fact.Fields.TryGetValue("sha256", out var sha256);
        fact.Fields.TryGetValue("md5", out var md5);
        var hasSha256 = !string.IsNullOrEmpty(sha256);
        var hasMd5 = !string.IsNullOrEmpty(md5);

        var sha256Result = hasSha256 ? Match(sha256!) : (HashMatchResult?)null;
        var md5Result = hasMd5 ? Match(md5!) : (HashMatchResult?)null;
        var availableAlgo = hasSha256 ? HashAlgoKind.Sha256 : hasMd5 ? HashAlgoKind.Md5 : (HashAlgoKind?)null;

        var sha256Hit = sha256Result is { Outcome: not HashMatchOutcome.NoMatch };
        var md5Hit = md5Result is { Outcome: not HashMatchOutcome.NoMatch };

        if (sha256Hit && md5Hit && sha256Result!.Value.Outcome != md5Result!.Value.Outcome)
        {
            var note = $"conflicting hashset verdicts (md5 {DescribeOutcome(md5Result.Value.Outcome)} / " +
                       $"sha256 {DescribeOutcome(sha256Result.Value.Outcome)})";
            return new HashVerdict(HashMatchOutcome.KnownBad, null, Severity.High, HashAlgoKind.Sha256, Conflict: true, note);
        }

        if (sha256Hit)
            return new HashVerdict(sha256Result!.Value.Outcome, sha256Result.Value.SetName, sha256Result.Value.Severity, HashAlgoKind.Sha256, false, null, sha256Result.Value.Seize);
        if (md5Hit)
            return new HashVerdict(md5Result!.Value.Outcome, md5Result.Value.SetName, md5Result.Value.Severity, HashAlgoKind.Md5, false, null, md5Result.Value.Seize);

        return new HashVerdict(HashMatchOutcome.NoMatch, null, null, availableAlgo, false, null);
    }

    private static string DescribeOutcome(HashMatchOutcome outcome) => outcome switch
    {
        HashMatchOutcome.Suppressed => "known-good",
        HashMatchOutcome.KnownBad => "known-bad",
        _ => "no match",
    };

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
            $"Keyword/Hash: {totalEntries:N0} total hashset entries loaded across {allSets.Count} set{(allSets.Count == 1 ? "" : "s")} " +
            $"({_knownGood.Count} known-good, {_knownBad.Count} known-bad) — approx " +
            $"{lowBoundBytes / (1024.0 * 1024):N1}-{highBoundBytes / (1024.0 * 1024):N1} MB resident " +
            "(memory-utilization range; exact figure depends on which store tier each set landed in).");
    }

    public void Dispose()
    {
        foreach (var (_, store) in _knownGood)
            store.Dispose();
        foreach (var (_, store) in _knownBad)
            store.Dispose();
    }
}
