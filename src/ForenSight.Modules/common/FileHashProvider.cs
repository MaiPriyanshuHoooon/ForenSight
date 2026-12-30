using System.Security.Cryptography;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The collector-side half of the Keyword Hits + Hash Matching engine's hash pipeline
/// (docs/decisions/keyword-hash.md §0.1/§3 MAG24): hash *computation* is byte access, which only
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
    // The per-file cap, in force for EVERY run including Lab Mode --hash-all
    // (independently the same number AXIOM Process
    // uses). --hash-all used to lift it, which was survivable while the sweep was three bounded
    // directories; now that it covers whole volumes, an uncapped pass would spend hours streaming
    // VM disk images, pagefiles and hibernation files whose hash answers no triage question.
    // --hash-all widens WHERE we look, never how big a single file may be.
    private const long MaxHashBytes = 500L * 1024 * 1024;

    private const int HashBatch = 64;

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
    /// <param name="ct">Checked once per candidate, and once per 80KB chunk inside a single large
    /// file. Without it this loop was completely uncancellable: with --hash-all over a whole home it
    /// reads and fingerprints every file there, and pressing Cancel in the GUI did nothing at all
    /// until it finished on its own — which is what "the cancel button doesn't work" actually was.
    /// Cancelling THROWS rather than returning a partial list, so ScanRunner's own
    /// OperationCanceledException path ends the run instead of writing a report that silently omits
    /// most of the hashes it claims to cover.</param>
    public static IReadOnlyList<Fact> ComputeHashFacts(
        string moduleId,
        IEnumerable<(string Path, long? SizeBytes)> candidates,
        IReadOnlySet<long>? sizeIndex,
        CollectionContext context,
        CancellationToken ct = default)
    {
        var results = new List<Fact>();
        var pending = new List<(string Path, long Size, FormatVerdict Verdict)>();
        var inertSkipped = 0;
        int cloudOnly = 0, special = 0;
        var mismatches = 0;
        foreach (var (path, declaredSize) in candidates)
        {
            ct.ThrowIfCancellationRequested();
            if (sizeIndex is not null && (declaredSize is not { } prefilterSize || !sizeIndex.Contains(prefilterSize)))
                continue; // MAG24 prefilter — zero extra target reads for a non-candidate

            var actualSize = declaredSize ?? TryGetFileLength(path);
            if (actualSize is not { } size)
                continue; // vanished/inaccessible before we ever opened it — skip, never throw

            if (size > MaxHashBytes)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"File Hash: {Path.GetFileName(path)} was too large to hash and was not checked. '{path}' ({size:N0} bytes) exceeds the {MaxHashBytes / (1024 * 1024)}MB " +
                    "per-file hashing cap. It was not read, and therefore not matched against any hashset. This cap " +
                    "applies to every run, --hash-all included: that flag widens which files are considered, it " +
                    "does not raise the size limit. Its absence from the hash results is not a clearance.");
                continue;
            }

            if (HostFileStat.IsRegularFile(path) == false) { special++; continue; }   // opening a FIFO waits forever
            if (HostFileStat.IsDataless(path)) { cloudOnly++; continue; }             // reading makes iCloud download it

            // Stages 1-2 of the malware pipeline: a
            // 32-byte header read decides whether this file can be skipped without hashing it.
            // Format-based only — it consults no path list, so nothing is skipped for WHERE it sits.
            var verdict = InertFormatFilter.Classify(path);
            if (verdict == FormatVerdict.Inert)
            {
                inertSkipped++;
                continue;
            }

            pending.Add((path, size, verdict));
            if (pending.Count >= HashBatch)
                Flush();
        }
        Flush();

        // Hashes one batch on several cores, then emits it serially in candidate order — output and
        // footprint order are what a one-at-a-time loop produced.
        void Flush()
        {
            var hashed = new (string Md5, string Sha256)?[pending.Count];
            Parallel.For(0, pending.Count, new ParallelOptions { MaxDegreeOfParallelism = context.Workers }, i =>
            {
                try { hashed[i] = TryHashFile(pending[i].Path, context, ct); }
                catch (OperationCanceledException) { } // rethrown once, below, not wrapped in an AggregateException
            });
            ct.ThrowIfCancellationRequested();
            for (int i = 0; i < pending.Count; i++)
            {
                var (path, size, verdict) = pending[i];
                var hashes = hashed[i];
                if (hashes is null)
                    continue; // vanished/permission-denied between enumerate and read — skip this one candidate

                // A decoded fact (CLAUDE.md §4B), not a score — lets the analyzer widen YARA
                // candidacy to extensionless ELF/Mach-O binaries without re-opening the target file
                // itself (analyzers never touch the target; this is the collector's own bounded read).
                var contentType = InertFormatFilter.DetectContentType(path);
                var fields = new Dictionary<string, string?>
                {
                    ["path"] = path,
                    ["size_bytes"] = size.ToString(),
                    ["md5"] = hashes.Value.Md5,
                    ["sha256"] = hashes.Value.Sha256,
                    ["content_type"] = contentType,
                };
                if (verdict == FormatVerdict.ExtensionMismatch)
                {
                    // A decoded FACT about the artifact, never a score (CLAUDE.md §4B) — severity is
                    // still the analyzers' call.
                    fields["risk_indicator"] = InertFormatFilter.MismatchRiskIndicator;
                    mismatches++;
                }
                results.Add(new Fact(moduleId, "File Hash", FactClassification.SystemContextMetric, fields));

                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Hashed all of {Path.GetFileName(path)} to check it against the known-bad list. '{path}' ({size:N0} bytes) was read in full for MD5/SHA256 " +
                    $"as {(sizeIndex is not null ? "a candidate whose size matched a known-bad entry" : "a candidate checked without a size match")}.");
                context.Progress.ReportItems(1);
            }
            pending.Clear();
        }

        if (cloudOnly + special > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Hash: {cloudOnly:N0} cloud-only file(s) and {special:N0} special file(s) (pipe, socket or device) were not read. Reading a cloud-only file would download it to this disk, " +
                "and a pipe can block forever. They were not matched against any hashset.");

        if (inertSkipped > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Hash: {inertSkipped:N0} file{(inertSkipped == 1 ? " was" : "s were")} not hashed. Their extension claims a flat, " +
                "non-container format (plain text, .xml/.ini/.csv/.log/.mum/.cat, or a raster image) and a 32-byte " +
                "header read confirmed it. Nothing executable, no archive/Office/PDF/LNK container and no .tmp is " +
                "ever eligible for this skip; a file whose header could not be read is hashed, not skipped. Those " +
                $"{inertSkipped:N0} file{(inertSkipped == 1 ? "" : "s")} were therefore never matched against any hashset — their absence from " +
                "the hash results is not a clearance.");

        if (mismatches > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"File Hash: {mismatches:N0} file{(mismatches == 1 ? " has" : "s have")} a name that does not match the content. The name claims a flat " +
                "format but the header is an executable or a container. Each is hashed and flagged with a Risk " +
                "Indicator on its own row.");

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

    private static (string Md5, string Sha256)? TryHashFile(string path, CollectionContext context, CancellationToken ct)
    {
        var stat = ContentIdentity.StatBeforeHash(path);   // stamped before the read, so a file that changes mid-hash is never served stale
        try
        {
            using var stream = ReadOnlyOpen.Open(path);
            using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

            Span<byte> buffer = stackalloc byte[81920];
            int read;
            while ((read = stream.Read(buffer)) > 0)
            {
                // Per chunk, not just per file: the cap allows a single file of hundreds of megabytes,
                // and a cancel that waits for one of those to finish is a cancel that looks ignored.
                ct.ThrowIfCancellationRequested();
                md5.AppendData(buffer[..read]);
                sha256.AppendData(buffer[..read]);
            }

            var result = (
                Md5: Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
                Sha256: Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant());
            if (stat is { } st && ContentExtraction.WillBeOpened(path, st.Size, context.OcrEnabled)) ContentIdentity.For(context).Record(path, result.Sha256, st.Size, st.MtimeTicks);   // only files Content Extraction will open, so the memo holds what it can reuse and nothing else
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
