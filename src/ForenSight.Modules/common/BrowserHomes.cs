using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Elevation-split home-directory discovery, originally built for browser profile scanning
/// (docs/decisions/browser-artifacts.md §4/§5 #7, mirrors Gateway #1's normal-vs-admin split)
/// and reused verbatim by File Category Scanner's Home-rooted catalog rules
/// (docs/decisions/file-category.md §4 "never a hardcoded absolute path — home enumeration
/// only") — the same elevation split applies to both, so this stays a single shared helper
/// rather than being forked per caller. Unprivileged → current user's home only. Elevated → every
/// real user home on the host.
///
/// The elevated branch USED to enumerate siblings of the current user's home. That is correct only
/// while the current home sits beside the others, and ForenSight is elevated-only, so in its ONLY
/// supported mode `sudo` makes the current home `/root` — whose siblings are `/bin`, `/etc`, `/usr`,
/// `/proc`. Verified on the real Ubuntu 26.04 host: `/home/priyanshu` and `/home/evidence2` were
/// never enumerated, the seeded Chromium profile and Trash yielded zero facts, and the footprint
/// still announced "scope = all resolved user homes". Empty results plus a disclosure that claims
/// full coverage is the worst version of the broken-vs-legitimately-empty trap, so the sibling walk
/// is now Windows-only (there the elevated profile still lives under C:\Users beside the rest).
/// Unix resolves homes from the authoritative OS user list instead.
/// </summary>
internal static class BrowserHomes
{
    private static readonly HashSet<string> ExcludedHomeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Shared", "Public", "Default", "Default User", "All Users", "Guest", ".localized", "lost+found",
    };

    public static IReadOnlyList<string> ResolveHomeDirectories(string moduleId, CollectionContext context)
    {
        var current = context.HomeDirectoryOverride ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        // An explicit override means "these are the homes" — never widen it by enumerating the
        // real host's other users, which would silently escape the caller's chosen scope.
        var elevated = Environment.IsPrivilegedProcess && context.HomeDirectoryOverride is null;

        // Caller-agnostic wording (not "Browser profile discovery") — this same call now backs
        // File Category Scanner's home-rooted rules too, and the footprint log must describe
        // what actually happened for whichever module recorded it.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"Looked for user home folders {(elevated ? "with elevated rights, across all user homes" : "without elevated rights, for the current user only")}. " +
            $"Privilege: {(elevated ? "elevated" : "unprivileged")}. Scope: {(elevated ? "all resolved user homes" : "current user only")}.");

        if (!elevated || string.IsNullOrEmpty(current))
            return string.IsNullOrEmpty(current) ? Array.Empty<string>() : new[] { current };

        var homes = new List<string> { current };
        homes.AddRange(OperatingSystem.IsWindows() ? SiblingHomes(current, moduleId, context)
                                                   : UnixHomes(moduleId, context));

        var resolved = homes
            .Where(h => !string.IsNullOrEmpty(h) && Directory.Exists(h))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Found {resolved.Count} user home folder{(resolved.Count == 1 ? "" : "s")}: {string.Join(", ", resolved)}.");
        return resolved;
    }

    /// <summary>Windows: the elevated admin's own profile still sits under C:\Users beside every
    /// other profile, so the parent of the current home IS the profile root.</summary>
    private static IEnumerable<string> SiblingHomes(string current, string moduleId, CollectionContext context)
    {
        List<string> found = new();
        try
        {
            var parent = Directory.GetParent(current)?.FullName;
            if (parent is not null)
                found.AddRange(Directory.EnumerateDirectories(parent)
                    .Where(d => !ExcludedHomeNames.Contains(Path.GetFileName(d))));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Home directory discovery: could not list sibling user homes — {ex.GetType().Name}: {ex.Message}.");
        }
        return found;
    }

    /// <summary>Unix: read the OS user list rather than guessing from the current home's neighbours,
    /// because under sudo the current home is /root (Linux) or /var/root (macOS) and neither sits
    /// beside the real users. Linux's /etc/passwd is authoritative and is read directly — no `getent`
    /// child process, which Gateway #15 modules are barred from spawning. macOS keeps normal accounts
    /// in OpenDirectory rather than /etc/passwd, so the fixed OS location /Users is named explicitly.
    /// The conventional roots are ALSO swept, so a home whose account has since been deleted — a
    /// genuinely interesting forensic artifact — is still found.</summary>
    private static IEnumerable<string> UnixHomes(string moduleId, CollectionContext context)
    {
        var found = new List<string>();
        try
        {
            if (File.Exists("/etc/passwd"))
            {
                foreach (var line in ReadOnlyOpen.ReadLines("/etc/passwd"))
                {
                    var f = line.Split(':');
                    // username:x:uid:gid:comment:home:shell — skip service accounts and the shared
                    // placeholder homes (/, /nonexistent, /dev/null) they conventionally point at.
                    if (f.Length < 6 || !int.TryParse(f[2], out var uid)) continue;
                    if (uid != 0 && (uid < 1000 || uid >= 65534)) continue;
                    if (f[5].Length > 1 && !ExcludedHomeNames.Contains(Path.GetFileName(f[5])))
                        found.Add(f[5]);
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Home directory discovery: could not read /etc/passwd — {ex.GetType().Name}: {ex.Message}.");
        }

        foreach (var root in new[] { "/home", "/Users" })
        {
            try
            {
                if (Directory.Exists(root))
                    found.AddRange(Directory.EnumerateDirectories(root)
                        .Where(d => !ExcludedHomeNames.Contains(Path.GetFileName(d))));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Home directory discovery: could not list '{root}' — {ex.GetType().Name}: {ex.Message}.");
            }
        }
        return found;
    }

    /// <summary>The home FOLDER name (e.g. "priyanshu") — a folder label, not a resolved account name.</summary>
    public static string NameOf(string home) => Path.GetFileName(home.TrimEnd('/', '\\'));

    /// <summary>Adds a <c>home_folder</c> field (the owning home folder name) to facts[from..] so rows from different accounts are distinguishable.</summary>
    public static void StampUser(List<Fact> facts, int from, StampOnPublish stamper)
    {
        for (var i = from; i < facts.Count; i++)
            facts[i] = stamper.Apply(facts[i]);
    }

    /// <summary>The home_folder stamp; pass <see cref="StampOnPublish.Wrap"/> to the collection so live-published facts carry it too.</summary>
    public static StampOnPublish UserStamper(string user) => new(f => user.Length == 0 ? f
        : f with { Fields = new Dictionary<string, string?>(f.Fields, StringComparer.Ordinal) { ["home_folder"] = user } });

    /// <summary>The permission-denied exception for <paramref name="path"/> if it exists-but-is-unreadable, else null. Distinguishes TCC/EPERM from genuinely absent: Directory.Exists/File.Exists report both as false.</summary>
    public static UnauthorizedAccessException? ProbeDenied(string path)
    {
        try { File.GetAttributes(path); return null; }
        catch (UnauthorizedAccessException ex) { return ex; }
        catch (Exception) { return null; }
    }
}

/// <summary>Collects every browser root/store permission denial for one family so each becomes ONE "Collection Blocked" row per browser per user (never silently "not present").</summary>
internal sealed class BrowserDenials
{
    public const string SubBlocked = "Collection Blocked";
    private readonly List<(string Browser, string User, string Path, string Error)> _items = new();

    public void Add(CollectionContext context, string moduleId, string browser, string user, string path, Exception ex)
    {
        lock (_items) _items.Add((browser, user, path, $"{ex.GetType().Name}: {ex.Message}"));
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{browser} ('{user}'): access denied reading '{path}' — {ex.GetType().Name}: {ex.Message}. Not 'no browsing': the data was blocked.");
    }

    public static string Fix(HostOs os) => os == HostOs.MacOS
        ? "Grant ForenSight Full Disk Access: System Settings > Privacy & Security > Full Disk Access, then re-run the scan."
        : "Re-run ForenSight elevated or fix the permissions on this path, then re-run the scan.";

    public IEnumerable<Fact> ToFacts(string moduleId, CollectionContext context)
    {
        var fix = Fix(context.HostOs);
        foreach (var g in _items.GroupBy(i => (i.Browser, i.User)))
            yield return new Fact(moduleId, SubBlocked, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = g.Key.Browser,
                    ["home_folder"] = g.Key.User,
                    ["path"] = string.Join("; ", g.Select(x => x.Path).Distinct()),
                    ["error"] = string.Join("; ", g.Select(x => x.Error).Distinct()),
                    ["fix"] = fix,
                });
    }
}
