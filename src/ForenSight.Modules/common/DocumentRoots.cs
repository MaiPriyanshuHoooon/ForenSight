using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// The high-value document locations Content Extraction sweeps when the operator points
/// <c>--target</c> at a user's HOME rather than at one specific folder.
///
/// Why this exists. Pointing the module at a whole home directory and letting it walk everything is
/// the wrong shape twice over: it is enormously slow (a real macOS home is mostly
/// <c>~/Library</c> caches, application support and package trees, none of which hold user
/// documents), and the handful of files that matter drown in the result. Every tier-one triage tool
/// solves this the same way — by scoping to where user material actually lives — so this is the
/// "targeted enumeration, never a full-disk crawl" rule (CLAUDE.md) applied to the document sweep.
///
/// Two things keep it honest rather than a silent narrowing:
///   * it only applies when the target IS a home directory. An operator who points --target at a
///     specific folder gets exactly that folder walked, unchanged;
///   * every root swept, and the fact that the rest of the home was NOT swept, is written to the
///     footprint log, so an examiner reading the report can see the scope that was actually used.
///
/// Paths are resolved through <see cref="Environment.SpecialFolder"/> wherever the platform defines
/// one, never hardcoded (CLAUDE.md §"No hardcoded absolute paths"), so the same list maps correctly
/// on Windows, macOS and Linux. A root that does not exist on the host is skipped silently — that is
/// a normal shape, not an error.
/// </summary>
internal static class DocumentRoots
{
    /// <summary>Folder names under a home that hold user documents but have no SpecialFolder on
    /// every platform. Resolved as <c>home/&lt;name&gt;</c> and skipped when absent.
    ///
    /// ORDER IS THE POINT. The picture folders lead, because pictures are what a triage sweep is
    /// most often looking for — a photographed document, a screenshot of a chat, an ID card saved
    /// off a phone — and because this order decides which root a file is FILED under in the report
    /// (see <see cref="LabelFor"/>): a photo that sits in both Pictures and a synced Dropbox folder
    /// should read as Pictures, not as Dropbox. Everything listed is walked either way.</summary>
    private static readonly string[] HomeRelativeRoots =
    {
        // Where images actually land, in the order a person puts them there: the OS picture library,
        // then the two folders a saved or received image lands in by default, then the two names
        // desktop environments use for the same thing. Camera Roll, Screenshots and phone imports on
        // Windows live INSIDE Pictures and are reached by walking it, so they are not listed twice.
        "Pictures",
        "Downloads",
        "Desktop",
        "Photos",
        "Screenshots",
        "Documents",
        // Cloud-sync roots. These are where a suspect's material increasingly lives, and they are
        // ordinary directories on disk once the client has synced them. iCloud Drive is under
        // Library on macOS, which the rest of this list deliberately avoids — it is named
        // explicitly below rather than by walking Library.
        "Dropbox",
        "OneDrive",
        "Google Drive",
        "Nextcloud",
        "Sync",
        // Where keys and cloud logins are kept.
        ".ssh", ".aws", ".azure", ".kube", ".docker", ".gnupg", ".config/gcloud", ".config/gh",
    };

    /// <summary>The roots the platform can redirect elsewhere, asked for by name so the ordering in
    /// <see cref="HomeRelativeRoots"/> stays authoritative.</summary>
    private static readonly Dictionary<string, Environment.SpecialFolder> Redirectable =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["Pictures"] = Environment.SpecialFolder.MyPictures,
            ["Desktop"] = Environment.SpecialFolder.DesktopDirectory,
            ["Documents"] = Environment.SpecialFolder.MyDocuments,
        };

    /// <summary>macOS puts iCloud Drive inside Library, which is otherwise excluded wholesale.</summary>
    private const string MacICloudDriveRelative = "Library/Mobile Documents/com~apple~CloudDocs";

    /// <summary>Roots whose on-disk folder name is not the name anyone calls them. Only the report's
    /// filter LABEL is affected; the fact's own <c>path</c> keeps the real directory, so nothing an
    /// examiner has to cite is renamed.</summary>
    private static readonly Dictionary<string, string> FriendlyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["com~apple~CloudDocs"] = "iCloud Drive",
    };

    /// <summary>
    /// True when <paramref name="targetPath"/> is a user home directory — the signal that the
    /// operator meant "sweep this user's material", not "walk every byte under this path".
    /// </summary>
    public static bool IsHomeDirectory(string targetPath, CollectionContext context)
    {
        if (string.IsNullOrWhiteSpace(targetPath) || !Directory.Exists(targetPath))
            return false;

        var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetPath));
        foreach (var home in BrowserHomes.ResolveHomeDirectories("crossplatform.contentextraction", context))
        {
            if (string.Equals(full, Path.TrimEndingDirectorySeparator(Path.GetFullPath(home)), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsProcessUserHome(string home)
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(profile) || string.IsNullOrWhiteSpace(home))
            return false;
        var cmp = OperatingSystem.IsLinux() ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
        return string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(profile)),
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(home)), cmp);
    }

    /// <summary>
    /// The document roots to sweep under <paramref name="home"/>, in the order an investigator
    /// cares about them (most recently acquired material first). Only roots that exist are returned.
    /// </summary>
    public static IReadOnlyList<string> Resolve(string home)
    {
        var roots = new List<string>();

        void Add(string? path)
        {
            if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
                return;
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            if (!roots.Any(r => string.Equals(r, full, StringComparison.OrdinalIgnoreCase)))
                roots.Add(full);
        }

        // One ordered pass, so the declared order in HomeRelativeRoots is the order that survives.
        // Where the platform defines a SpecialFolder for a name it is asked FIRST, because a
        // redirected folder (a Windows roaming profile, a relocated home, a OneDrive-backed Desktop)
        // resolves correctly there and home/"Pictures" would not — but it is added in that name's
        // own slot rather than ahead of everything, which used to push Documents in front of
        // Downloads regardless of what this list said.
        var processIsHome = IsProcessUserHome(home);
        foreach (var name in HomeRelativeRoots)
        {
            // Special folders answer for the PROCESS user, so they are only valid when that user's home is the targeted one.
            if (processIsHome && Redirectable.TryGetValue(name, out var special))
                Add(Environment.GetFolderPath(special));
            Add(Path.Combine(home, name));
        }

        if (OperatingSystem.IsMacOS())
            Add(Path.Combine(home, MacICloudDriveRelative));

        return roots;
    }

    /// <summary>
    /// The label an investigator filters by: which document root a file came from ("Downloads",
    /// "Desktop"). The report's path facet is built on this rather than on the full directory,
    /// because a real sweep produces several hundred distinct directories and a chip row of several
    /// hundred long absolute paths is not a control — see the report's PATH filter.
    ///
    /// Falls back to the sweep root's own folder name when the operator targeted one specific
    /// folder, so the field is always populated and always means the same thing: the top of the
    /// tree this file was found under.
    /// </summary>
    public static string LabelFor(string filePath, IReadOnlyList<string> sweepRoots)
    {
        foreach (var root in sweepRoots)
        {
            // Either separator: macOS artifact paths ('/') are labelled on Windows hosts too. AltDirectorySeparatorChar
            // is '/' everywhere, so a Unix filename containing a literal '\' still cannot match.
            if (string.Equals(filePath, root, StringComparison.OrdinalIgnoreCase)
                || (filePath.Length > root.Length
                    && filePath.StartsWith(root, StringComparison.OrdinalIgnoreCase)
                    && (filePath[root.Length] == Path.DirectorySeparatorChar
                        || filePath[root.Length] == Path.AltDirectorySeparatorChar)))
            {
                var name = Path.GetFileName(root);
                return string.IsNullOrEmpty(name) ? root : FriendlyNames.GetValueOrDefault(name, name);
            }
        }
        return "(other)";
    }

    /// <summary>Footprint disclosure for a home-scoped sweep — states the scope that was used AND,
    /// explicitly, that the rest of the home was not walked. A narrowed scope an examiner cannot
    /// see is the failure mode this exists to prevent.</summary>
    public static void Disclose(string moduleId, string home, IReadOnlyList<string> roots, CollectionContext context)
    {
        // A target that is not itself a home gets its user document roots walked FIRST and then the
        // whole target — an ordering, not a narrowing — so it must not be described as a scope
        // restriction. Saying "everything else was NOT content-extracted" about a run that walked
        // everything would be a false statement in the evidentiary record.
        // The ordering case appends the target itself as the LAST root; the home case never does.
        if (string.Equals(Path.TrimEndingDirectorySeparator(home), Path.TrimEndingDirectorySeparator(roots[^1]), StringComparison.OrdinalIgnoreCase))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Content Extraction: the whole of --target '{home}' was walked, but the user document root(s) " +
                $"under it were listed first — {string.Join(", ", roots.Take(roots.Count - 1))}. Ordering only: " +
                "nothing is excluded, nothing is capped and no file is read twice. The picture folders lead, so a " +
                "photo held in both Pictures and a synced cloud folder is filed under Pictures, and the results an " +
                "examiner reads first are the ones most probably to matter.");
            return;
        }

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Content Extraction searched {roots.Count} document folder{(roots.Count == 1 ? "" : "s")} in the user's home folder, not all of it. --target '{home}' is a user HOME directory, so the sweep was scoped to the " +
            $"high-value document root(s) that exist on this host: {string.Join(", ", roots)}. " +
            "everything else under the HOME was not CONTENT-EXTRACTED, including ~/Library (caches, application " +
            "support, containers) and any project/source tree outside those roots. This is a deliberate scope, " +
            "not a failure: a whole-home walk is dominated by application data that holds no user documents. " +
            "To content-extract a directory outside this list, point --target at it directly and the whole of " +
            "that directory is walked instead.");
    }
}
