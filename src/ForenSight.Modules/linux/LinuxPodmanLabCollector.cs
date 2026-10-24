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

        // L-PODMAN-SCAFFOLD: each container's own OCI spec names its bind-mount destinations
        // (/etc/hosts, /etc/resolv.conf, /etc/hostname, /run/.containerenv, /sys, /proc, plus any
        // volume mount) -- a write to one of those lands in the bind-mounted file/device, never in
        // this layer, so an upper-layer entry that IS one, or a directory that is an ANCESTOR of one,
        // is runtime scaffolding, not something the container did. No readable config.json for a
        // container => drop nothing for it (never fall back to a name list).
        var mountDestinationsByLayer = new Dictionary<string, HashSet<string>?>(StringComparer.Ordinal);
        foreach (var c in containers)
            mountDestinationsByLayer[c.Layer] = LoadMountDestinations(storageRoot, c.Id);

        var candidates = new List<(string Path, long? SizeBytes)>();
        var suppressedImageBaseline = 0;
        var imageBaselineLayerIds = new List<string>();
        var scaffoldSuppressed = 0;
        long fileHashSkippedLowerLayer = 0, fileHashSkippedEmpty = 0;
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
            var mountDestinations = mountDestinationsByLayer.GetValueOrDefault(layerId);
            var (layerFacts, layerCandidates, layerSuppressed, layerFhLower, layerFhEmpty, layerScaffold) =
                await WalkLayerAsync(moduleId, context, diffDir, layerId, isUpper, mountDestinations, ct);
            facts.AddRange(layerFacts);
            candidates.AddRange(layerCandidates);
            if (layerSuppressed > 0)
            {
                suppressedImageBaseline += layerSuppressed;
                imageBaselineLayerIds.Add(layerId);
            }
            fileHashSkippedLowerLayer += layerFhLower;
            fileHashSkippedEmpty += layerFhEmpty;
            scaffoldSuppressed += layerScaffold;
        }

        if (scaffoldSuppressed > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubLayerContent}: {scaffoldSuppressed:N0} upper-layer entrie(s) were NOT reported — each is a " +
                "bind-mount scaffold destination named in the container's OWN OCI spec " +
                "(overlay-containers/<id>/userdata/config.json, mounts[].destination — typically /etc/hosts, " +
                "/etc/resolv.conf, /etc/hostname, /run/.containerenv, /sys, /proc, plus any volume mount) or a " +
                "directory that is an ANCESTOR of one. A real write to a bind-mounted path lands in the mounted " +
                "file/device, never in this layer — this is runtime scaffolding, not something the container " +
                "did. A container with no readable config.json has nothing suppressed by this rule.");

        if (suppressedImageBaseline > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubImageBaseline}: {suppressedImageBaseline:N0} entrie(s) across layer(s) " +
                $"{string.Join(", ", imageBaselineLayerIds)} were NOT reported as '{SubImageBaseline}' facts — " +
                "overlayfs's lower (image) layer is mounted read-only to the running container by the kernel " +
                "itself, so nothing short of rebuilding the image can write here; it is the vendor's own file " +
                "tree, not the suspect's act. See the 'File Hash' disclosure below — as of L5-R3, the SAME test " +
                "also removes these entries from hashing, so this stops re-typing the vendor's manifest into the " +
                "exhibit AND stops re-hashing it once per storage root.");

        var (volumeFacts, volumeCandidates, volumeEmptySkipped) = CollectVolumeContent(moduleId, storageRoot, context);
        facts.AddRange(volumeFacts);
        candidates.AddRange(volumeCandidates);
        fileHashSkippedEmpty += volumeEmptySkipped;

        // L5-R3 (measured 2026-09-13: 1,341 File Hash rows, 92% of the artifact): 1,233 were the SAME
        // BusyBox binary re-hashed once per applet symlink across three storage roots, all inside ONE
        // overlayfs lower (image) layer — the exact signal 'Podman Image Baseline' already excludes
        // above, now reused here rather than a new one invented. A further 60 (here + volumes) were
        // empty files, whose hash is the fixed empty-file constant and can never match a known-bad set.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"File Hash: {fileHashSkippedLowerLayer:N0} lower-layer (image) entrie(s) and {fileHashSkippedEmpty:N0} " +
            "empty file(s) (0 bytes) were HARD-EXCLUDED from hashing at collection and are NOT in facts.json. The " +
            "lower-layer test is the SAME one 'Podman Image Baseline' applies (above): the entry sits in an " +
            "overlayfs layer mounted read-only to the running container by the kernel, so it is the vendor's own " +
            "file tree, never the suspect's act — repeatedly hashing it (once per storage root the container " +
            "shares) inflated this sub-artifact to 92% vendor content on a measured host. TRADE-OFF, stated " +
            "plainly: unlike the display-only exclusion above, this ALSO stops hashing that content, so a known-bad " +
            "match inside a poisoned base image layer will no longer surface through this pass — verify base-image " +
            "integrity independently (e.g. against its published digest) if that is in scope. A file in the " +
            "container's OWN writable upper layer, or in a mounted volume, is still hashed and reported regardless " +
            "of size.");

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

    private static async Task<(List<Fact> Facts, List<(string, long?)> Candidates, int SuppressedImageBaseline, long FileHashSkippedLowerLayer, long FileHashSkippedEmpty, int ScaffoldSuppressed)> WalkLayerAsync(
        string moduleId, CollectionContext context, string diffDir, string layerId, bool isUpper, IReadOnlySet<string>? mountDestinations, CancellationToken ct)
    {
        var facts = new ConcurrentBag<Fact>();
        var candidates = new ConcurrentBag<(string, long?)>();
        if (!Directory.Exists(diffDir))
            return (new List<Fact>(), new List<(string, long?)>(), 0, 0, 0, 0);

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
            return (new List<Fact>(), new List<(string, long?)>(), 0, 0, 0, 0);
        }

        var suppressed = 0L;
        var fhLower = 0L;
        var fhEmpty = 0L;
        var scaffold = 0L;
        await Parallel.ForEachAsync(entries, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = context.CapWorkers(Environment.ProcessorCount) }, (path, _) =>
        {
            var r = ClassifyLayerEntry(moduleId, layerId, isUpper, diffDir, mountDestinations, path, facts, candidates);
            if (r.ImageBaselineSuppressed) Interlocked.Increment(ref suppressed);
            if (r.FileHashSkippedLowerLayer) Interlocked.Increment(ref fhLower);
            if (r.FileHashSkippedEmpty) Interlocked.Increment(ref fhEmpty);
            if (r.ScaffoldSuppressed) Interlocked.Increment(ref scaffold);
            return ValueTask.CompletedTask;
        });

        return (facts.ToList(), candidates.ToList(), (int)suppressed, fhLower, fhEmpty, (int)scaffold);
    }

    internal readonly record struct LayerEntryResult(bool ImageBaselineSuppressed, bool FileHashSkippedLowerLayer, bool FileHashSkippedEmpty, bool ScaffoldSuppressed = false);

    /// <summary>L-PODMAN-SCAFFOLD: true when <paramref name="relPath"/> (forward-slash, no leading
    /// slash, relative to the layer's own diff root) IS one of the container's own OCI mount
    /// destinations, or — for a directory entry — is an ANCESTOR of one. Pure and unit-tested.</summary>
    internal static bool IsMountScaffoldEntry(string relPath, bool isDir, IReadOnlySet<string> mountDestinations)
    {
        if (mountDestinations.Contains(relPath))
            return true;
        if (!isDir)
            return false;
        var prefix = relPath + "/";
        foreach (var destination in mountDestinations)
            if (destination.StartsWith(prefix, StringComparison.Ordinal))
                return true;
        return false;
    }

    /// <summary>Reads a container's own OCI spec for its <c>mounts[].destination</c> list (relative,
    /// leading '/' trimmed). Null — never an empty set — when the spec is missing or malformed, so the
    /// caller can tell "no readable config.json, drop nothing" apart from "a config.json with no
    /// mounts at all".</summary>
    internal static HashSet<string>? LoadMountDestinations(string storageRoot, string containerId)
    {
        var specPath = Path.Combine(storageRoot, "overlay-containers", containerId, "userdata", "config.json");
        if (!File.Exists(specPath))
            return null;
        try
        {
            using var stream = File.OpenRead(specPath);
            using var doc = JsonDocument.Parse(BoundedFileReader.ReadAllBytesCapped(stream));
            var destinations = new HashSet<string>(StringComparer.Ordinal);
            if (doc.RootElement.TryGetProperty("mounts", out var mounts) && mounts.ValueKind == JsonValueKind.Array)
                foreach (var m in mounts.EnumerateArray())
                {
                    var destination = JsonHelpers.GetString(m, "destination");
                    if (!string.IsNullOrEmpty(destination))
                        destinations.Add(destination.TrimStart('/'));
                }
            return destinations;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return null; // unreadable/malformed -- drop nothing for this container, never guess
        }
    }

    /// <summary>L5-R3: the exact lower-layer/empty-file test for one non-directory layer entry, reusing
    /// the SAME <paramref name="isUpper"/> signal 'Podman Image Baseline' already applies rather than a
    /// new one. Pure and unit-tested — <see cref="ClassifyLayerEntry"/> calls this exact function, so a
    /// test against it fails if the real hashing exclusion ever regresses.</summary>
    internal static LayerEntryResult ClassifyFileEntry(bool isUpper, long? size)
    {
        if (!isUpper)
            return new LayerEntryResult(true, true, false);
        if (size == 0)
            return new LayerEntryResult(false, false, true);
        return default;
    }

    /// <summary>Classifies one layer entry, adding it to <paramref name="facts"/>/<paramref name="candidates"/>
    /// as appropriate. <see cref="LayerEntryResult.ImageBaselineSuppressed"/> is true when the entry was
    /// HARD-EXCLUDED as a display fact (image-baseline content); <see cref="LayerEntryResult.FileHashSkippedLowerLayer"/>
    /// and <see cref="LayerEntryResult.FileHashSkippedEmpty"/> report the SAME hard-exclude reused against the
    /// hashing candidate pool (L5-R3) — so the caller can tally and disclose both without re-walking anything.</summary>
    private static LayerEntryResult ClassifyLayerEntry(string moduleId, string layerId, bool isUpper, string diffDir,
        IReadOnlySet<string>? mountDestinations, string path, ConcurrentBag<Fact> facts, ConcurrentBag<(string, long?)> candidates)
    {
        bool isDir;
        try { isDir = File.GetAttributes(path).HasFlag(FileAttributes.Directory); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return default; }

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
            return default;
        }

        long? size = null;
        string? mtime = null;
        try
        {
            if (!isDir) size = new FileInfo(path).Length;
            mtime = File.GetLastWriteTimeUtc(path).ToString("O");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        // L-PODMAN-SCAFFOLD: computed once regardless of isUpper — only applied to the upper-layer
        // display fact below, but the relPath itself is cheap and the check is upper-layer-only by
        // construction (mountDestinations is only ever non-null for a container's OWN upper layer).
        var relPath = Path.GetRelativePath(diffDir, path).Replace(Path.DirectorySeparatorChar, '/');
        var isScaffold = isUpper && mountDestinations is not null && IsMountScaffoldEntry(relPath, isDir, mountDestinations);

        // Gateway #21 / CLAUDE.md §2a hard-exclude (2026-09-06): overlayfs's lower (image) layer is
        // mounted read-only to the running container by the KERNEL itself -- nothing short of
        // rebuilding the image can write here, so it is the vendor's manifest, never the suspect's
        // act. Measured on a real host: 1,335 of 1,473 layer rows (91%) were base-image files,
        // re-typing a Debian image's own shipped tree into the exhibit. Only the display Fact is
        // dropped here for a lower-layer (!isUpper) entry.
        if (isUpper && !isScaffold)
            facts.Add(new Fact(moduleId, SubLayerContent, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["layer_id"] = layerId,
                ["path"] = path,
                ["entry_kind"] = isDir ? "directory" : "file",
                ["size_bytes"] = size?.ToString(),
                ["mtime_utc"] = mtime,
            }));

        if (isDir)
            return new LayerEntryResult(!isUpper, false, false, isScaffold);

        // L5-R3: the SAME lower-layer test now also gates the hashing candidate pool, not just the
        // display fact — a lower-layer entry never reaches 'File Hash' at all (see the disclosure in
        // CollectAsync for the trade-off this makes against poisoned-base-image detection). An empty
        // file (0 bytes) is dropped too: its hash is the fixed empty-file constant and can never match.
        // Scaffold suppression is display-only (like the lower-layer test above) — hashing is
        // untouched, and a scaffold placeholder is typically 0 bytes anyway, already excluded there.
        var fileResult = ClassifyFileEntry(isUpper, size);
        if (!fileResult.ImageBaselineSuppressed && !fileResult.FileHashSkippedLowerLayer && !fileResult.FileHashSkippedEmpty)
            candidates.Add((path, size));
        return fileResult with { ScaffoldSuppressed = isScaffold };
    }

    private static (List<Fact> Facts, List<(string, long?)> Candidates, long EmptySkipped) CollectVolumeContent(string moduleId, string storageRoot, CollectionContext context)
    {
        var volumesDir = Path.Combine(storageRoot, "volumes");
        var facts = new List<Fact>();
        var candidates = new List<(string, long?)>();
        long emptySkipped = 0;
        if (!Directory.Exists(volumesDir))
            return (facts, candidates, emptySkipped);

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
                // L5-R3: an empty file's hash is the fixed empty-file constant and can never match a
                // known-bad set — dropped from the File Hash candidate pool, not from Volume Content.
                if (size == 0) { emptySkipped++; continue; }
                candidates.Add((path, size));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubVolumeContent}: walking '{volumesDir}' failed ({ex.GetType().Name}) — skipped.");
        }
        return (facts, candidates, emptySkipped);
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
