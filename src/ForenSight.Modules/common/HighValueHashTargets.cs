using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Candidate files for collection-time hashing beyond the catalog's own matches.
///
/// The File Category walk only ever promoted CATEGORY-MATCHED files to a hash, which meant a
/// known-bad sample sitting in Downloads was never hashed, never matched, and never reported —
/// even with a million-entry known-bad set loaded. A dropper does not match a wallet, VPN or P2P
/// rule, so the one directory that matters most in a malware or fraud case was invisible to the
/// hash tier.
///
/// This adds the directories an investigator would look in first: Downloads, Desktop, and the root
/// of each mounted removable volume. Still DEMAND-DRIVEN — the caller only asks for these when a
/// known-bad hashset is actually loaded, so with no set on the sidecar this reads nothing at all
/// and the module's no-extra-reads posture is unchanged.
/// </summary>
internal static class HighValueHashTargets
{
    // Bounded so a Downloads folder with a hundred thousand files cannot stall an on-scene pass.
    private const int MaxCandidatesPerRoot = 5000;
    private const int MaxRecursionDepth = 3;

    // Lab Mode --hash-all (docs/PLAN-MALWARE-DETECTION-PIPELINE.md §3): hash everything that
    // survives Stages 1-2, wherever it sits, and let KFF/YARA judge. Measured cost on a real
    // 800GB-used target is ~20-35 min on NVMe and up to ~13 hrs on a spinning disk — the deliberate
    // "scan time for stronger facts" trade every tier-1 lab tool makes.
    // ponytail: still a flat per-root candidate cap rather than a streaming enumeration, so a
    // multi-million-file root truncates (and says so) instead of building an unbounded list.
    // Upgrade path: make Resolve stream if a real target ever exceeds this.
    private const int WideMaxCandidatesPerRoot = 1_000_000;
    private const int WideMaxRecursionDepth = 64;

    public static IReadOnlyList<(string Path, long? SizeBytes)> Resolve(
        string moduleId, CollectionContext context, IReadOnlyCollection<string> removableRoots)
    {
        var wide = context.HashAllOptIn && context.LabMode;
        var candidates = new List<(string, long?)>();
        var searched = new List<string>();
        var truncated = new List<string>();
        var perRootCap = wide ? WideMaxCandidatesPerRoot : MaxCandidatesPerRoot;

        if (wide)
            RecordWideScopeDisclosure(moduleId, context);

        var ownPaths = OwnRunPaths.For(context);
        // A mount the operator did not select is pruned whole (2026-11-13); disclosed once below.
        var boundary = MountBoundary.For(context.TargetPath, context.HostOs);
        foreach (var (root, recursive) in Roots(moduleId, context, removableRoots, wide))
        {
            // Never hash what this scan itself writes: --output and our own scratch dirs are pruned whole.
            if (!Directory.Exists(root) || ownPaths.IsOwn(Path.GetFullPath(root)))
                continue;
            searched.Add(root);

            var before = candidates.Count;
            try
            {
                foreach (var file in ownPaths.Enumerate(root, directories: false, boundary, new EnumerationOptions
                         {
                             RecurseSubdirectories = recursive,
                             IgnoreInaccessible = true,
                             AttributesToSkip = FileAttributes.ReparsePoint,
                             MaxRecursionDepth = wide ? WideMaxRecursionDepth : MaxRecursionDepth,
                         }))
                {
                    if (candidates.Count - before >= perRootCap)
                    {
                        truncated.Add(root);
                        break;
                    }

                    // A PREVIOUS run's report folder is not evidence either.
                    if (wide && SystemPathExclusions.IsOwnReportOutput(file))
                        continue;

                    // Size comes from the directory entry, so a candidate that the MAG24 prefilter
                    // rejects costs no file open at all.
                    long? size = null;
                    try { size = new FileInfo(file).Length; }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                    candidates.Add((file, size));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"File Hash: high-value directory '{root}' could not be enumerated — {ex.GetType().Name}: {ex.Message}. " +
                    "No file in it was hashed or matched.");
            }
        }

        ownPaths.Disclose(context.Footprint, moduleId, "File Hash");
        boundary.Disclose(context.Footprint, moduleId, "File Hash", context.TargetPath);
        context.Footprint.Record(FootprintKind.Other, moduleId, searched.Count == 0
            ? "File Hash: no high-value directory (Downloads, Desktop, mounted removable media) resolved on this host, " +
              "so hashing covered CATEGORY-MATCHED files only. Anything outside the catalogue's categories was not hashed " +
              "and therefore could not be matched against any loaded hashset."
            : $"File Hash: high-value directory sweep covered {searched.Count} root{(searched.Count == 1 ? "" : "s")} — {string.Join(", ", searched)} — " +
              $"contributing {candidates.Count:N0} hash candidate{(candidates.Count == 1 ? "" : "s")} beyond the catalogue's own matches (depth " +
              $"{(wide ? WideMaxRecursionDepth : MaxRecursionDepth)}, {perRootCap:N0} files per root)." +
              (truncated.Count > 0
                  ? $" the following root(S) hit that cap and were only partially covered: {string.Join(", ", truncated)} — " +
                    "files past the cap were NOT hashed, so a non-match for this run is not a clearance for them."
                  : " No root hit the cap.") +
              " Only candidates whose size appears in a loaded known-bad set are actually opened.");

        return candidates;
    }

    private static IEnumerable<(string Dir, bool Recursive)> Roots(
        string moduleId, CollectionContext context, IReadOnlyCollection<string> removableRoots, bool wide)
    {
        if (wide)
        {
            foreach (var root in WideRoots(context.HostOs, context.HashScopeRoots, context.TargetPath))
                yield return root;

            foreach (var removable in removableRoots)
                yield return (removable, true);

            yield break;
        }

        // Every other collector in this stage resolves homes through BrowserHomes, which handles
        // the elevated multi-user case. Reading SpecialFolder directly here swept only the running
        // user's Downloads/Desktop — under the elevated-only posture that silently skipped every
        // other profile on the box.
        foreach (var home in BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            // .NET exposes no SpecialFolder for Downloads on Unix, and both names are stable
            // XDG/Windows conventions under the profile on all three platforms.
            yield return (Path.Combine(home, "Downloads"), true);
            yield return (Path.Combine(home, "Desktop"), true);
        }

        foreach (var removable in removableRoots)
            yield return (removable, true);
    }

    // The whole fixed-volume tree, expressed as its top-level subdirectories so the entries that
    // are NOT a real file tree can be dropped before recursion starts (EnumerateFiles cannot prune
    // a subtree mid-walk). These are NOT noise exclusions and must never grow into one: every entry
    // here is either a kernel pseudo-filesystem, a re-entry point onto a volume already being
    // walked, or backing store for RAM. Stock OS directories stay firmly IN scope — plan §0.
    /// <summary>Internal for the blind-spot test: stock system trees MUST stay in scope (plan §0).
    /// <paramref name="scopeRoots"/> empty means every fixed volume.</summary>
    internal static IEnumerable<(string Dir, bool Recursive)> WideRoots(
        HostOs os, IReadOnlyList<string>? scopeRoots = null, string? targetPath = null)
    {
        var skip = os switch
        {
            HostOs.Linux => new[] { "/proc", "/sys", "/dev", "/run", "/media", "/mnt" },
            HostOs.MacOS => new[] { "/dev", "/Volumes", "/System/Volumes", "/.vol", "/private/var/vm" },
            _ => Array.Empty<string>(),
        };

        foreach (var volume in ScopedVolumeRoots(os, scopeRoots, targetPath))
        {
            if (!Directory.Exists(volume))
                continue;

            // The volume root contributes its OWN loose files only; recursing from here would
            // re-enter the very subtrees the skip list exists to prune.
            yield return (volume, false);

            IEnumerable<string> children;
            try { children = Directory.EnumerateDirectories(volume); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

            foreach (var child in children)
            {
                if (os == HostOs.MacOS && child.StartsWith("/System", StringComparison.Ordinal))
                {
                    // /System holds the Data-volume re-entry point; walk its siblings, not the
                    // mount that would re-walk everything already covered via the firmlinks at /.
                    foreach (var grandchild in SafeChildren(child))
                    {
                        if (!skip.Contains(grandchild, StringComparer.Ordinal))
                            yield return (grandchild, true);
                    }
                    continue;
                }

                if (!skip.Contains(child.TrimEnd(Path.DirectorySeparatorChar), StringComparer.Ordinal))
                    yield return (child, true);
            }
        }
    }

    private static IEnumerable<string> SafeChildren(string dir)
    {
        try { return Directory.EnumerateDirectories(dir).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<string>(); }
    }

    // An operator-chosen subset, or every fixed volume when they chose none. A chosen root may be a
    // volume mount point or any directory (/Users, /Applications). Scoping is a COST decision, never
    // a relevance one — the disclosure below names what was left out.
    private static IEnumerable<string> ScopedVolumeRoots(HostOs os, IReadOnlyList<string>? scopeRoots, string? targetPath)
        => scopeRoots is { Count: > 0 } ? scopeRoots : VolumeRoots(os, targetPath);

    // No hardcoded absolute paths (§4): Windows resolves its fixed drives from the runtime, and the
    // Unix filesystem root is "/" by definition, not a guess about a particular install.
    internal static IEnumerable<string> VolumeRoots(HostOs os, string? targetPath = null)
    {
        var boundary = targetPath is null ? null : MountBoundary.For(targetPath, os);
        if (os != HostOs.Windows)
        {
            // The target's own mount: '/' only when the operator selected the system volume, never a sweep of it for an external target.
            yield return boundary is null || boundary.IsTargetVolume("/") ? "/" : boundary.TargetMount;
            yield break;
        }

        // Windows: only the drive the operator selected; another fixed drive letter is never swept (2026-11-13).
        foreach (var drive in DriveInfo.GetDrives())
        {
            var name = TryDriveName(drive);
            if (name is not null && (boundary is null || !boundary.ShouldSkipVolume(name)))
                yield return name;
        }
    }

    private static void RecordWideScopeDisclosure(string moduleId, CollectionContext context)
    {
        var all = VolumeRoots(context.HostOs).ToList();   // every fixed drive, only to NAME the ones left out
        var selected = VolumeRoots(context.HostOs, context.TargetPath).ToList();
        var scoped = context.HashScopeRoots;
        var scopeText = scoped.Count == 0
            ? $"the volume selected as --target ({(selected.Count == 0 ? "none resolved" : string.Join(", ", selected))})"
            : $"the {scoped.Count} operator-selected root{(scoped.Count == 1 ? "" : "s")}: {string.Join(", ", scoped)}";

        var omitted = scoped.Count == 0
            ? all.Where(v => !selected.Contains(v, StringComparer.OrdinalIgnoreCase)).ToArray()
            : all.Where(v => !scoped.Contains(v, StringComparer.OrdinalIgnoreCase)).ToArray();

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"File Hash: hashing covered every readable file, not just the high-value folders. Lab Mode --hash-all widened the hash sweep to every " +
            $"readable file, at full depth, on {scopeText}. This pipeline applies no path exclusions by design — " +
            "stock system directories are included, since that is where a planted binary blends in best. Only " +
            "pseudo-filesystems, mounted volume re-entry points and this scan's own output folder are skipped, none " +
            "of which are files on the target. Expect this pass to dominate the scan." +
            (omitted.Length > 0
                ? $" the following fixed volume(S) were not swept: {string.Join(", ", omitted)} — no " +
                  "file on them was hashed or matched against any hashset, so this run says nothing about them. " +
                  "That is a scope decision, not a result of no matches."
                : string.Empty));
    }

    private static string? TryDriveName(DriveInfo drive)
    {
        try { return drive.DriveType == DriveType.Fixed && drive.IsReady ? drive.RootDirectory.FullName : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }
}
