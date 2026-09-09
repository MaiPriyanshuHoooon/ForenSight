using System.Collections.Concurrent;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

// Gateway #21 Lab tier: full podman layer walk INCLUDING lower (image) layers, whiteout deletion
// facts, full logs, hashing — the heavy delta on top of what Live already emits.
internal static class LinuxPodmanLabCollector
{
    /// <summary>
    /// Files the CONTAINER wrote. An overlay container has one writable upper layer, and everything
    /// in it is a change made after the image was pulled — the container equivalent of user intent.
    /// </summary>
    private const string SubLayerContent = "Podman Container Changes";

    /// <summary>
    /// Files the IMAGE shipped with. Gateway #21 makes the lower-layer walk this tier's whole delta
    /// over Live, so it is still walked and still hashed against the known-bad sets — a poisoned base
    /// image is exactly what it exists to find. But it is reported SEPARATELY, because it is the
    /// vendor's content, not the suspect's.
    ///
    /// Measured on a real host: 1,335 of 1,473 layer rows (91%) were base-image files —
    /// `etc/network/if-up.d` and its neighbours from a Debian image — and all 455 distinct paths
    /// appeared three times over, once per storage root (one rootful, two rootless). Listing them
    /// beside the 138 rows that record what the container actually did buried those 138.
    /// </summary>
    private const string SubImageBaseline = "Podman Image Baseline";
    private const string SubWhiteout = "Podman Deleted File (Whiteout)";
    private const string SubVolumeContent = "Podman Volume Content";
    private const int MaxLayers = 20_000;
    private const int MaxEntriesPerLayer = 500_000;
    private const int MaxVolumeFiles = 200_000;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string storageRoot, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var containers = LinuxPodmanCollector.ListContainers(moduleId, storageRoot, context);
        var upperLayerIds = containers.Select(c => c.Layer).ToHashSet(StringComparer.Ordinal);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubLayerContent} / {SubImageBaseline}: the layer walk reports the container's own writable upper " +
            "layer separately from the files its image shipped with. Both are walked and both are hashed against " +
            "the known-bad sets — Gateway #21 makes the lower-layer walk this tier's whole delta over Live, and a " +
            "poisoned base image is what it exists to find. They are split because they answer different questions: " +
            $"'{SubLayerContent}' is what the container DID, '{SubImageBaseline}' is what the vendor shipped. On a " +
            "measured host the image baseline was 91% of the rows and buried the container's own changes.");

        // Logs are collected once, by the Live tier, under the same ruleset — see
        // LinuxDockerCollector.DiscloseLabLogsCoveredByLiveTier for why the second pass was removed.
        if (containers.Count > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{LinuxPodmanCollector.SubLog}: not re-read by the Lab tier — collected once by the Live " +
                "'Containers' module under the Gateway #21 amendment's security-indicator ruleset (2026-09-02).");

        var candidates = new List<(string Path, long? SizeBytes)>();
        var suppressedImageBaseline = 0;
        var imageBaselineLayerIds = new List<string>();
        // Every container's OWN upper layer is walked regardless of whether layers.json parsed —
        // ListLayerIds' failure/malformed-file path (below) returns an empty list, which would
        // otherwise silently drop Podman Container Changes and Podman Deleted File (Whiteout) for
        // EVERY container even though containers.json (a separate file) resolved fine. This union
        // matters beyond this tier's own completeness: the Live tier's Podman Upper Layer delegates
        // to this walk (see LinuxPodmanCollector.InventoryUpperLayer) whenever this module also ran,
        // so a fragile layers.json must never be the one file standing between an operator and the
        // upper-layer evidence both tiers exist to report.
        var layerIds = ListLayerIds(moduleId, storageRoot, context).ToHashSet(StringComparer.Ordinal);
        layerIds.UnionWith(upperLayerIds);
        foreach (var layerId in layerIds)
        {
            ct.ThrowIfCancellationRequested();
            var diffDir = Path.Combine(storageRoot, "overlay", layerId, "diff");
            var isUpper = upperLayerIds.Contains(layerId);
            var (layerFacts, layerCandidates, layerSuppressed) = await WalkLayerAsync(moduleId, context, diffDir, layerId, isUpper, ct);
            facts.AddRange(layerFacts);
            candidates.AddRange(layerCandidates);
            if (layerSuppressed > 0)
            {
                suppressedImageBaseline += layerSuppressed;
                imageBaselineLayerIds.Add(layerId);
            }
        }

        if (suppressedImageBaseline > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubImageBaseline}: {suppressedImageBaseline:N0} entrie(s) across layer(s) " +
                $"{string.Join(", ", imageBaselineLayerIds)} were NOT reported as '{SubImageBaseline}' facts — " +
                "overlayfs's lower (image) layer is mounted read-only to the running container by the kernel " +
                "itself, so nothing short of rebuilding the image can write here; it is the vendor's own file " +
                "tree, not the suspect's act. Every one of these entries is STILL walked and STILL hashed against " +
                "the known-bad sets exactly as before — this only stops re-typing the vendor's manifest into the " +
                "exhibit. A poisoned base image still surfaces as its own File Hash fact.");

        var (volumeFacts, volumeCandidates) = CollectVolumeContent(moduleId, storageRoot, context);
        facts.AddRange(volumeFacts);
        candidates.AddRange(volumeCandidates);

        facts.AddRange(HashCandidates(moduleId, candidates, context, ct));
        return facts;
    }

    private static List<string> ListLayerIds(string moduleId, string storageRoot, CollectionContext context)
    {
        var path = Path.Combine(storageRoot, "overlay-layers", "layers.json");
        if (!File.Exists(path))
            return new List<string>();
        try
        {
            using var stream = File.OpenRead(path);
            using var doc = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream));
            if (doc.RootElement.ValueKind != JsonValueKind.Array)
                return new List<string>();
            return doc.RootElement.EnumerateArray().Take(MaxLayers)
                .Select(e => JsonHelpers.GetString(e, "id"))
                .Where(id => id is not null).Select(id => id!).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubLayerContent}: '{path}' unreadable/malformed ({ex.GetType().Name}) — layer chain not resolved.");
            return new List<string>();
        }
    }

    private static async Task<(List<Fact> Facts, List<(string, long?)> Candidates, int SuppressedImageBaseline)> WalkLayerAsync(
        string moduleId, CollectionContext context, string diffDir, string layerId, bool isUpper, CancellationToken ct)
    {
        var facts = new ConcurrentBag<Fact>();
        var candidates = new ConcurrentBag<(string, long?)>();
        if (!Directory.Exists(diffDir))
            return (new List<Fact>(), new List<(string, long?)>(), 0);

        List<string> entries;
        try
        {
            var options = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            entries = Directory.EnumerateFileSystemEntries(diffDir, "*", options).Take(MaxEntriesPerLayer).ToList();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubLayerContent}: walking '{diffDir}' failed ({ex.GetType().Name}) — skipped.");
            return (new List<Fact>(), new List<(string, long?)>(), 0);
        }

        var suppressed = 0;
        await Parallel.ForEachAsync(entries, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Environment.ProcessorCount }, (path, _) =>
        {
            if (ClassifyLayerEntry(moduleId, layerId, isUpper, path, facts, candidates))
                Interlocked.Increment(ref suppressed);
            return ValueTask.CompletedTask;
        });

        return (facts.ToList(), candidates.ToList(), suppressed);
    }

    /// <summary>Classifies one layer entry, adding it to <paramref name="facts"/>/<paramref name="candidates"/>
    /// as appropriate. Returns true when the entry was HARD-EXCLUDED as a display fact (image-baseline
    /// content) while still being added to <paramref name="candidates"/> for hashing — so the caller can
    /// tally and disclose the suppression without re-walking anything.</summary>
    private static bool ClassifyLayerEntry(string moduleId, string layerId, bool isUpper, string path, ConcurrentBag<Fact> facts, ConcurrentBag<(string, long?)> candidates)
    {
        bool isDir;
        try { isDir = File.GetAttributes(path).HasFlag(FileAttributes.Directory); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }

        // Q3: whiteout check only makes sense for non-directory entries — see LinuxWhiteoutDetector.
        if (!isDir && isUpper && LinuxWhiteoutDetector.LooksLikeWhiteout(path))
        {
            facts.Add(new Fact(moduleId, SubWhiteout, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["layer_id"] = layerId,
                ["deleted_path"] = path,
                ["mechanism"] = "BCL heuristic: 0-byte non-directory entry whose File.OpenRead fails. Measured " +
                                 "on the real seeded whiteouts (elevated): System.IO.IOException 'No such " +
                                 "device or address' (errno ENXIO, HResult 6) — the overlayfs whiteout char " +
                                 "device (major/minor 0/0) has no registered driver to dispatch open() to. " +
                                 "No lstat P/Invoke (Gateway #21 §7 Q3).",
            }));
            return false;
        }

        long? size = null;
        string? mtime = null;
        try
        {
            if (!isDir) size = new FileInfo(path).Length;
            mtime = File.GetLastWriteTimeUtc(path).ToString("O");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        // Gateway #21 / CLAUDE.md §2a hard-exclude (2026-09-06): overlayfs's lower (image) layer is
        // mounted read-only to the running container by the KERNEL itself -- nothing short of
        // rebuilding the image can write here, so it is the vendor's manifest, never the suspect's
        // act. Measured on a real host: 1,335 of 1,473 layer rows (91%) were base-image files,
        // re-typing a Debian image's own shipped tree into the exhibit. Only the display Fact is
        // dropped for a lower-layer (!isUpper) entry -- candidates.Add below is UNCHANGED and
        // unconditional, so the walk and the known-bad-hash pipeline see every entry exactly as
        // before; a poisoned base image still surfaces as its own File Hash fact.
        if (isUpper)
            facts.Add(new Fact(moduleId, SubLayerContent, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["layer_id"] = layerId,
                ["path"] = path,
                ["entry_kind"] = isDir ? "directory" : "file",
                ["size_bytes"] = size?.ToString(),
                ["mtime_utc"] = mtime,
            }));

        if (!isDir)
            candidates.Add((path, size));

        return !isUpper;
    }

    private static (List<Fact> Facts, List<(string, long?)> Candidates) CollectVolumeContent(string moduleId, string storageRoot, CollectionContext context)
    {
        var volumesDir = Path.Combine(storageRoot, "volumes");
        var facts = new List<Fact>();
        var candidates = new List<(string, long?)>();
        if (!Directory.Exists(volumesDir))
            return (facts, candidates);

        try
        {
            var options = new EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (var path in Directory.EnumerateFiles(volumesDir, "*", options).Take(MaxVolumeFiles))
            {
                long? size = null;
                try { size = new FileInfo(path).Length; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                facts.Add(new Fact(moduleId, SubVolumeContent, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["path"] = path,
                    ["size_bytes"] = size?.ToString(),
                }));
                candidates.Add((path, size));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubVolumeContent}: walking '{volumesDir}' failed ({ex.GetType().Name}) — skipped.");
        }
        return (facts, candidates);
    }

    // Mirrors FileCategoryModule's exact known-bad-set-driven hashing discipline (§keyword-hash MAG24):
    // known-good sets never trigger hashing on their own, a sizeless known-bad set falls back to
    // hashing every remaining candidate, and NSRL suppression rides the resulting "File Hash" facts
    // through KeywordHashAnalyzerModule automatically.
    private static IReadOnlyList<Fact> HashCandidates(string moduleId, List<(string Path, long? SizeBytes)> candidates, CollectionContext context, CancellationToken ct)
    {
        var knownBad = HashsetLoader.LoadKnownBadSizeIndex(context.SidecarBaseDirectory, moduleId, context.Footprint);
        if (!knownBad.AnySetLoaded)
            return Array.Empty<Fact>();

        var hashFacts = new List<Fact>();
        if (knownBad.Sizes.Count > 0)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Containers Lab: operator-loaded known-bad hashset(s) enabled layer/volume-content hashing — " +
                $"{knownBad.Sizes.Count} distinct file size(s) in the MAG24 prefilter.");
            hashFacts.AddRange(FileHashProvider.ComputeHashFacts(moduleId, candidates, knownBad.Sizes, context, ct));
        }
        if (knownBad.HasSizelessSet)
        {
            var alreadyHashed = hashFacts.Select(f => f.Fields["path"]).ToHashSet(StringComparer.Ordinal);
            var remaining = candidates.Where(c => !alreadyHashed.Contains(c.Path));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Containers Lab: a size-less known-bad hashset was loaded — falling back to hashing every " +
                "remaining layer/volume candidate, bounded by FileHashProvider's per-file size cap.");
            hashFacts.AddRange(FileHashProvider.ComputeHashFacts(moduleId, remaining, sizeIndex: null, context, ct));
        }
        return hashFacts;
    }
}
