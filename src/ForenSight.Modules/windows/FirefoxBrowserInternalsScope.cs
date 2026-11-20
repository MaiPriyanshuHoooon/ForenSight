using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.Windows;

/// <summary>
/// W-BROWSERINT (docs/ANALYSIS-WINDOWS-NOISE-R2.md §1.4/§2.1/§2.2): inside the Firefox ROAMING
/// profile root that <see cref="FirefoxBrowserCollector"/> itself resolves from profiles.ini, a
/// SUBDIRECTORY the codebase already names as browser-internal plumbing
/// (<see cref="SystemPathExclusions.ContainsBrowserInternalFragment"/> — safebrowsing,
/// datareporting, crashpad, shadercache, features …) is machinery, not the user's browsing.
///
/// Deliberately scoped to a marker + fragment TEST, never a bare "anything under the profile
/// root minus a hand-picked allowlist" rule — a first draft shaped that way would eat
/// <c>tabnotes.sqlite</c>, <c>logins.db</c> and <c>credentialstate.sqlite</c>, loose files sitting
/// directly at the profile root. Reuses the SAME fragment list content-extraction already excludes,
/// rather than a second denylist that could drift from it.
/// </summary>
internal static class FirefoxBrowserInternalsScope
{
    /// <summary>Volume-relative Firefox ROAMING profile-root marker paths, e.g. <c>Users\alice\
    /// AppData\Roaming\Mozilla\Firefox\Profiles\abc123.default-release</c> — the actual browser-data
    /// root, never the disposable Local twin (that is <see cref="FirefoxLocalProfileScope"/>'s job).
    /// Built from the same per-user profiles.ini discovery, so a user with none contributes nothing.</summary>
    public static IReadOnlyList<string> Resolve(string moduleId, CollectionContext context, string? volumeRoot)
    {
        if (string.IsNullOrEmpty(volumeRoot))
            return Array.Empty<string>();

        var usersDir = Path.Combine(volumeRoot, "Users");
        string[] userDirs;
        try
        {
            if (!Directory.Exists(usersDir))
                return Array.Empty<string>();
            userDirs = Directory.GetDirectories(usersDir);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"The Users folder could not be listed, so the browser-internal folder rule excluded nothing. Could not enumerate '{usersDir}' ({ex.GetType().Name}) — the rule contributes " +
                "nothing this run rather than guessing at which users exist.");
            return Array.Empty<string>();
        }

        var markers = new List<string>();
        foreach (var userDir in userDirs)
        {
            var name = Path.GetFileName(userDir);
            if (string.IsNullOrEmpty(name))
                continue;
            foreach (var leaf in FirefoxBrowserCollector.DiscoverProfileLeafNames(HostOs.Windows, userDir, moduleId, context.Footprint))
                markers.Add(Path.Combine("Users", name, "AppData", "Roaming", "Mozilla", "Firefox", "Profiles", leaf));
        }
        return markers;
    }

    /// <summary>True when a volume-relative <paramref name="path"/> sits STRICTLY under one of the
    /// resolved profile-root markers (never the marker/root itself) AND the portion below the marker
    /// names a known browser-internal plumbing fragment. A loose file directly at the profile root —
    /// tabnotes.sqlite, logins.db, credentialstate.sqlite — has nothing below it to match and is
    /// therefore never touched, by construction rather than by an explicit allowlist.</summary>
    public static bool IsUnder(string? path, IReadOnlyList<string> markers)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        foreach (var marker in markers)
        {
            if (path.Length <= marker.Length || !path.StartsWith(marker, StringComparison.OrdinalIgnoreCase))
                continue;
            if (path[marker.Length] != '\\')
                continue;
            // Checked on the FULL path, not the truncated remainder: every fragment in the shared
            // list is anchored with a leading '/' (a directory boundary), which a bare remainder
            // like "safebrowsing/x" would never satisfy after the marker prefix is stripped off.
            if (SystemPathExclusions.ContainsBrowserInternalFragment(path))
                return true;
        }
        return false;
    }

    /// <summary>Classify-then-drop (CLAUDE.md §2a): the profile root is suspect-writable, so a
    /// matching fact is STAMPED, not hard-excluded — a Medium+ scored hit inside it still survives
    /// ScanRunner's drop. Shared by MftTimelineCollector and UsnJrnlCollector.</summary>
    public static Fact TryStamp(Fact fact, IReadOnlyList<string> markers, ref int stamped)
    {
        if (!IsUnder(fact.Fields.GetValueOrDefault("path"), markers))
            return fact;
        stamped++;
        var fields = new Dictionary<string, string?>(fact.Fields)
        {
            [NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise,
            [NoiseClassifier.NoiseReasonField] =
                "under a subdirectory of the Firefox profile root already recognised as browser-internal " +
                "plumbing (safebrowsing, datareporting, crashpad, shader cache and similar — the same fragment " +
                "list content-extraction already excludes), not the user's browsing data. A loose file directly " +
                "at the profile root (tabnotes.sqlite, logins.db, credentialstate.sqlite, places.sqlite …) is " +
                "never touched by this rule.",
        };
        return fact with { Fields = fields };
    }
}
