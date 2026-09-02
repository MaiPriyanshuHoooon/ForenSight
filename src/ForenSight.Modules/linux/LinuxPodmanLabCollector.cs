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
    private const string SubLayerContent = "Podman Layer Content";
    private const string SubWhiteout = "Podman Deleted File (Whiteout)";
    private const string SubVolumeContent = "Podman Volume Content";
    private const int MaxLayers = 20_000;
    private const int MaxEntriesPerLayer = 500_000;
    private const int LabLogScanLines = ContainerLogRules.MaxLinesScannedPerContainer;
    private const int MaxVolumeFiles = 200_000;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string storageRoot, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var containers = LinuxPodmanCollector.ListContainers(moduleId, storageRoot, context);
        var upperLayerIds = containers.Select(c => c.Layer).ToHashSet(StringComparer.Ordinal);

        if (containers.Count > 0 && !context.AllContainerLogsOptIn)
            ContainerLogRules.DiscloseRuleset(moduleId, LinuxPodmanCollector.SubLog, context);
        foreach (var c in containers)
        {
            var logPath = Path.Combine(storageRoot, "overlay-containers", c.Id, "userdata", "ctr.log");
            facts.AddRange(LinuxPodmanCollector.ReadCriLog(moduleId, context, logPath, c.Id, LabLogScanLines));
        }

        var candidates = new List<(string Path, long? SizeBytes)>();
        foreach (var layerId in ListLayerIds(moduleId, storageRoot, context))
        {
            ct.ThrowIfCancellationRequested();
            var diffDir = Path.Combine(storageRoot, "overlay", layerId, "diff");
            var isUpper = upperLayerIds.Contains(layerId);
            var (layerFacts, layerCandidates) = await WalkLayerAsync(moduleId, context, diffDir, layerId, isUpper, ct);
            facts.AddRange(layerFacts);
            candidates.AddRange(layerCandidates);
        }

        var (volumeFacts, volumeCandidates) = CollectVolumeContent(moduleId, storageRoot, context);
        facts.AddRange(volumeFacts);
        candidates.AddRange(volumeCandidates);

        facts.AddRange(HashCandidates(moduleId, candidates, context));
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

    private static async Task<(List<Fact> Facts, List<(string, long?)> Candidates)> WalkLayerAsync(
        string moduleId, CollectionContext context, string diffDir, string layerId, bool isUpper, CancellationToken ct)
    {
        var facts = new ConcurrentBag<Fact>();
        var candidates = new ConcurrentBag<(string, long?)>();
        if (!Directory.Exists(diffDir))
            return (new List<Fact>(), new List<(string, long?)>());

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
            return (new List<Fact>(), new List<(string, long?)>());
        }

        await Parallel.ForEachAsync(entries, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Environment.ProcessorCount }, (path, _) =>
        {
            ClassifyLayerEntry(moduleId, layerId, isUpper, path, facts, candidates);
            return ValueTask.CompletedTask;
        });

        return (facts.ToList(), candidates.ToList());
    }

    private static void ClassifyLayerEntry(string moduleId, string layerId, bool isUpper, string path, ConcurrentBag<Fact> facts, ConcurrentBag<(string, long?)> candidates)
    {
        bool isDir;
        try { isDir = File.GetAttributes(path).HasFlag(FileAttributes.Directory); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; }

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
            return;
        }

        long? size = null;
        string? mtime = null;
        try
        {
            if (!isDir) size = new FileInfo(path).Length;
            mtime = File.GetLastWriteTimeUtc(path).ToString("O");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        facts.Add(new Fact(moduleId, SubLayerContent, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["layer_id"] = layerId,
            ["is_container_upper"] = isUpper.ToString(),
            ["path"] = path,
            ["entry_kind"] = isDir ? "directory" : "file",
            ["size_bytes"] = size?.ToString(),
            ["mtime_utc"] = mtime,
        }));

        if (!isDir)
            candidates.Add((path, size));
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
    private static IReadOnlyList<Fact> HashCandidates(string moduleId, List<(string Path, long? SizeBytes)> candidates, CollectionContext context)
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
            hashFacts.AddRange(FileHashProvider.ComputeHashFacts(moduleId, candidates, knownBad.Sizes, context));
        }
        if (knownBad.HasSizelessSet)
        {
            var alreadyHashed = hashFacts.Select(f => f.Fields["path"]).ToHashSet(StringComparer.Ordinal);
            var remaining = candidates.Where(c => !alreadyHashed.Contains(c.Path));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                "Containers Lab: a size-less known-bad hashset was loaded — falling back to hashing every " +
                "remaining layer/volume candidate, bounded by FileHashProvider's per-file size cap.");
            hashFacts.AddRange(FileHashProvider.ComputeHashFacts(moduleId, remaining, sizeIndex: null, context));
        }
        return hashFacts;
    }
}
