using System.Security.Cryptography;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The collector-side half of the Keyword Hits + Hash Matching engine's hash pipeline
/// (docs/gateways/keyword-hash.md §0.1/§3 MAG24): hash *computation* is byte access, which only
/// a collector may do — the analyzer (<c>ForenSight.Modules.Analyzers.KeywordHashAnalyzerModule</c>)
/// only ever matches already-computed hash facts, never opens a file itself.
///
/// Wired into <see cref="ForenSight.Modules.Crossplatform.FileCategoryModule"/>'s
/// <c>CollectAsync</c> (see the "opt-in collection-time hashing" section there) — the collector
/// consults <see cref="ForenSight.Modules.Analyzers.HashsetLoader.LoadKnownBadSizeIndex"/> for its
/// MAG24 prefilter and passes its own path+size facts through <see cref="ComputeHashFacts"/>,
/// which is then re-run by <see cref="ForenSight.Core.ScanRunner"/>'s analyzer phase. This
/// function itself has no target/collector dependency beyond its inputs, so it stays a
/// standalone, unit-testable utility independent of that wiring.
/// </summary>
internal static class FileHashProvider
{
    // A safety backstop independent of the size-prefilter itself — even a legitimate known-bad
    // hashset entry's declared size should never justify hashing something absurd; Lab Mode's
    // `--hash-all` (gateway §5 #6) is the intentional escape hatch for anything bigger.
    private const long MaxHashBytes = 500L * 1024 * 1024;

    /// <summary>The per-file cap in force for this run: the Live Triage backstop, or uncapped under
    /// Lab Mode <c>--hash-all</c>.</summary>
    private static long CapFor(CollectionContext context) =>
        context.HashAllOptIn ? long.MaxValue : MaxHashBytes;

    /// <summary>
    /// Computes MD5 and SHA256 in a single streamed pass for the candidates that clear the
    /// <see cref="MaxHashBytes"/> cap, and emits one fact per hashed file.
    ///
    /// <paramref name="sizeIndex"/> non-null: the MAG24 prefilter — a candidate whose declared
    /// size doesn't appear in the index is never opened (zero extra target reads for a
    /// non-candidate). <paramref name="sizeIndex"/> null: the size-less-known-bad-set fallback
    /// (gateway §5 #6, fix B1) — every candidate is hashed unconditionally, still bounded by
    /// <see cref="MaxHashBytes"/> via a cheap metadata stat() (never a content read) when its
    /// declared size is unknown.
    ///
    /// Candidates that don't survive the prefilter/cap, or whose file vanished/became unreadable
    /// between enumeration and this read, are silently skipped — never a throw (§4 graceful
    /// degradation).
    /// </summary>
    public static IReadOnlyList<Fact> ComputeHashFacts(
        string moduleId,
        IEnumerable<(string Path, long? SizeBytes)> candidates,
        IReadOnlySet<long>? sizeIndex,
        CollectionContext context)
    {
        var results = new List<Fact>();
        foreach (var (path, declaredSize) in candidates)
        {
            if (sizeIndex is not null && (declaredSize is not { } prefilterSize || !sizeIndex.Contains(prefilterSize)))
                continue; // MAG24 prefilter — zero extra target reads for a non-candidate

            var actualSize = declaredSize ?? TryGetFileLength(path);
            if (actualSize is not { } size)
                continue; // vanished/inaccessible before we ever opened it — skip, never throw

            if (size > CapFor(context))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"File Hash: '{path}' ({size:N0} bytes) exceeds the {MaxHashBytes / (1024 * 1024)}MB " +
                    "Live Triage hashing cap — not read. Lab Mode --hash-all is the intended path for larger files.");
                continue;
            }

            var hashes = TryHashFile(path);
            if (hashes is null)
                continue; // vanished/permission-denied between enumerate and read — skip this one candidate

            results.Add(new Fact(moduleId, "File Hash", FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["path"] = path,
                ["size_bytes"] = size.ToString(),
                ["md5"] = hashes.Value.Md5,
                ["sha256"] = hashes.Value.Sha256,
            }));

            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Hash: promoted '{path}' ({size:N0} bytes) to a full-content read for MD5/SHA256 " +
                $"— {(sizeIndex is not null ? "a size-prefiltered candidate" : "a size-less known-bad fallback")}.");
            context.Progress.ReportItems(1);
        }
        return results;
    }

    private static long? TryGetFileLength(string path)
    {
        try
        {
            return new FileInfo(path).Length; // metadata-only stat(), never a content read
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static (string Md5, string Sha256)? TryHashFile(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            Span<byte> buffer = stackalloc byte[81920];
            int read;
            while ((read = stream.Read(buffer)) > 0)
            {
                md5.AppendData(buffer[..read]);
                sha256.AppendData(buffer[..read]);
            }

            return (
                Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
                Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
