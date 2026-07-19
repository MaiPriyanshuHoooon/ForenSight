using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// File Category Scanner — Gateway Review #3 (docs/gateways/file-category.md), approved
/// 2026-07-17, Option C (embedded JSON catalog + Lab-Mode external override, single-pass
/// targeted parallel walk, magic-number confirm on name/path candidates only). One
/// registry-visible parent module whose facts are partitioned into per-category sub-artifacts
/// (SubArtifact = the catalog category, e.g. "Crypto Wallet Files") so the report's
/// data-driven three-level nav picks each category up automatically — mirrors
/// OsMetricsModule/BrowserArtifactsModule's parent-module shape, but fans out by CATALOG
/// CATEGORY rather than by per-OS sub-collector, since the walk engine itself is genuinely
/// cross-platform (only the catalog's root-resolution differs per OS).
///
/// v1 ships the 11 non-browser OUTRIDER categories (gateway §5 #5); Web Browsers are Gateway
/// #2's (crossplatform.browser), never duplicated here.
/// </summary>
public sealed class FileCategoryModule : ICollectorModule
{
    public string Id => "crossplatform.filecategory";
    public string DisplayName => "File Categories";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("Artifact Carving");

        // Encryption/FDE §9.2 file-triage (docs/gateways/encryption-fde.md §4 Option C): only when
        // the operator opted in do we ask the walk to also collect its unclassified residue — the
        // sink stays null otherwise, so the walk is byte-identical to a plain File Category scan.
        var residueSink = context.EncryptionFileTriageEnabled
            ? new System.Collections.Concurrent.ConcurrentBag<string>()
            : null;

        var facts = await FileCategoryEngine.ScanAsync(Id, context, cancellationToken, residueSink);

        // ---- opt-in collection-time hashing (docs/gateways/keyword-hash.md §0.1/§3 MAG24, §5 #6) ----
        // OFF by default: this stays a zero-read no-op unless the operator actually loaded a
        // known-bad sidecar hashset, so without one this module's behavior (and its no-file-body-
        // read / no-atime posture) is byte-for-byte unchanged. Hashing is layered here in the
        // MODULE, after the engine's metadata-only walk, rather than inside the walk itself — the
        // walk's facts already carry path + size_bytes, so the prefilter needs zero extra target
        // reads and the engine stays untouched.
        // Encryption/FDE §9.2 file-triage rides here, AFTER the metadata walk, the same way the
        // hash provider does — EFS bit on matched files + archive-encryption bit / entropy on the
        // residue. Additive: it appends neutral facts, never mutates the walk's own facts.
        var encryptionFacts = new List<Fact>();
        if (residueSink is not null)
        {
            var matchedFiles = facts
                .Select(f => f.Fields.GetValueOrDefault("path"))
                .Where(p => p is not null)
                .Select(p => p!)
                .ToList();
            encryptionFacts.AddRange(EncryptionFileTriage.Run(Id, matchedFiles, residueSink.ToArray(), context));
        }

        var knownBad = HashsetLoader.LoadKnownBadSizeIndex(context.SidecarBaseDirectory, Id, context.Footprint);
        if (!knownBad.AnySetLoaded)
            return encryptionFacts.Count == 0 ? facts : facts.Concat(encryptionFacts).ToList();

        var candidates = facts
            .Select(f => (
                Path: f.Fields.GetValueOrDefault("path"),
                Size: long.TryParse(f.Fields.GetValueOrDefault("size_bytes"), out var s) ? s : (long?)null))
            .Where(c => c.Path is not null)
            .Select(c => (Path: c.Path!, Size: c.Size))
            .ToList();

        var hashFacts = new List<Fact>();

        if (knownBad.Sizes.Count > 0)
        {
            // Honest footprint disclosure (§4): hashing is an EXTRA full-content read per
            // promoted candidate, beyond the walk's metadata-only posture. Each individual
            // promoted read is logged by FileHashProvider; this entry discloses the tier ran.
            context.Footprint.Record(FootprintKind.Other, Id,
                $"File Categories: operator-loaded known-bad hashset(s) enabled collection-time hashing — " +
                $"{knownBad.Sizes.Count} distinct file size(s) in the MAG24 prefilter. Only category-matched " +
                "files whose size appears in a loaded set are opened for a full-content MD5/SHA256 read (each " +
                "one logged individually below); this read uses the standard file API with a read-only shared " +
                "handle, so it carries the same atime posture already disclosed for Stage-2 signature reads.");
            hashFacts.AddRange(FileHashProvider.ComputeHashFacts(Id, candidates, knownBad.Sizes, context));
        }

        if (knownBad.HasSizelessSet)
        {
            // B1 fix: a plain hash-per-line known-bad list (the common abuse.ch/MalwareBazaar MD5
            // export shape) carries no sizes at all, so it can never drive the MAG24 prefilter —
            // without this fallback it would silently match nothing. Hash every category-matched
            // candidate instead (still bounded by FileHashProvider.MaxHashBytes), skipping any
            // path the sized pass above already hashed so this never reads a file twice.
            var alreadyHashed = hashFacts.Select(f => f.Fields["path"]).ToHashSet(StringComparer.Ordinal);
            var remaining = candidates.Where(c => !alreadyHashed.Contains(c.Path));

            context.Footprint.Record(FootprintKind.Other, Id,
                "File Categories: a size-less known-bad hashset was loaded (no per-entry sizes to " +
                "prefilter on) — falling back to hashing every category-matched candidate file " +
                "(docs/gateways/keyword-hash.md §5 #6), bounded by the same per-file size cap as the " +
                "prefiltered path. Each promoted read is logged individually below.");
            hashFacts.AddRange(FileHashProvider.ComputeHashFacts(Id, remaining, sizeIndex: null, context));
        }

        return facts.Concat(encryptionFacts).Concat(hashFacts).ToList();
    }
}
