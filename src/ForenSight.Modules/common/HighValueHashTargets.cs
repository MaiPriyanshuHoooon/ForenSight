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

    public static IReadOnlyList<(string Path, long? SizeBytes)> Resolve(
        string moduleId, CollectionContext context, IReadOnlyCollection<string> removableRoots)
    {
        var candidates = new List<(string, long?)>();
        var searched = new List<string>();
        var truncated = new List<string>();

        foreach (var root in Roots(moduleId, context, removableRoots))
        {
            if (!Directory.Exists(root))
                continue;
            searched.Add(root);

            var before = candidates.Count;
            try
            {
                foreach (var file in Directory.EnumerateFiles(root, "*", new EnumerationOptions
                         {
                             RecurseSubdirectories = true,
                             IgnoreInaccessible = true,
                             AttributesToSkip = FileAttributes.ReparsePoint,
                             MaxRecursionDepth = MaxRecursionDepth,
                         }))
                {
                    if (candidates.Count - before >= MaxCandidatesPerRoot)
                    {
                        truncated.Add(root);
                        break;
                    }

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

        context.Footprint.Record(FootprintKind.Other, moduleId, searched.Count == 0
            ? "File Hash: no high-value directory (Downloads, Desktop, mounted removable media) resolved on this host, " +
              "so hashing covered CATEGORY-MATCHED files only. Anything outside the catalog's categories was NOT hashed " +
              "and therefore could not be matched against any loaded hashset."
            : $"File Hash: high-value directory sweep covered {searched.Count} root(s) — {string.Join(", ", searched)} — " +
              $"contributing {candidates.Count:N0} hash candidate(s) beyond the catalog's own matches (depth {MaxRecursionDepth}, " +
              $"{MaxCandidatesPerRoot:N0} files per root)." +
              (truncated.Count > 0
                  ? $" THE FOLLOWING ROOT(S) HIT THAT CAP AND WERE ONLY PARTIALLY COVERED: {string.Join(", ", truncated)} — " +
                    "files past the cap were NOT hashed, so a non-match for this run is not a clearance for them."
                  : " No root hit the cap.") +
              " Only candidates whose size appears in a loaded known-bad set are actually opened.");

        return candidates;
    }

    private static IEnumerable<string> Roots(
        string moduleId, CollectionContext context, IReadOnlyCollection<string> removableRoots)
    {
        // SpecialFolder rather than a literal path (§4) — correct across Windows/macOS/Linux and
        // across a redirected or non-English profile.
        foreach (var folder in new[]
                 {
                     Environment.SpecialFolder.UserProfile,
                     Environment.SpecialFolder.DesktopDirectory,
                 })
        {
            var resolved = context.HomeDirectoryOverride is { } home
                ? (folder == Environment.SpecialFolder.UserProfile ? home : Path.Combine(home, "Desktop"))
                : Environment.GetFolderPath(folder);
            if (string.IsNullOrEmpty(resolved))
                continue;
            if (folder == Environment.SpecialFolder.UserProfile)
            {
                // .NET exposes no SpecialFolder for Downloads on Unix; it is a stable, XDG-standard
                // name under the profile on all three platforms.
                yield return Path.Combine(resolved, "Downloads");
                continue;
            }
            yield return resolved;
        }

        foreach (var removable in removableRoots)
            yield return removable;
    }
}
