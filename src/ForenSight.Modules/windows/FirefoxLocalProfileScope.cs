using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.Windows;

/// <summary>
/// W-FFLOCAL (docs/ANALYSIS-WINDOWS-NOISE-R2.md §2.1/§2.2): Firefox's LOCAL profile directory —
/// <c>AppData\Local\Mozilla\Firefox\Profiles\&lt;dir&gt;</c> — is, by Mozilla's own design, the
/// disposable cache/telemetry store; the Roaming twin at the same leaf name is where user data
/// (history, bookmarks, logins) actually lives. This resolves, ONCE per scan rather than per
/// record, every real user's LOCAL profile marker path — built from that SAME user's OWN Roaming
/// profiles.ini via <see cref="FirefoxBrowserCollector.DiscoverProfileLeafNames"/> (no second ini
/// reader). A user with no profiles.ini contributes nothing, so nothing is dropped for them — this
/// never falls back to matching every folder under Local\Mozilla\Firefox\Profiles by guesswork.
/// </summary>
internal static class FirefoxLocalProfileScope
{
    /// <summary>Volume-relative marker paths, e.g. <c>Users\alice\AppData\Local\Mozilla\Firefox\
    /// Profiles\abc123.default-release</c> — one per (user, profile leaf) pair found. Never includes
    /// anything under the Roaming root; this rule must not touch the user's actual browser data.</summary>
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
                $"The Users folder could not be listed, so the Firefox local-profile rule excluded nothing. Could not enumerate '{usersDir}' ({ex.GetType().Name}) — the rule contributes " +
                "nothing this run rather than guessing at which users exist.");
            return Array.Empty<string>();
        }

        var markers = new List<string>();
        foreach (var userDir in userDirs)
        {
            var name = Path.GetFileName(userDir);
            if (string.IsNullOrEmpty(name))
                continue;
            // Same standard-file-API posture already disclosed for every other live profiles.ini read
            // in this suite (BrowserArtifactsModule) — reading a small ini file may touch its atime
            // unless NtfsDisableLastAccessUpdate is set; no write, ever.
            foreach (var leaf in FirefoxBrowserCollector.DiscoverProfileLeafNames(HostOs.Windows, userDir, moduleId, context.Footprint))
                markers.Add(Path.Combine("Users", name, "AppData", "Local", "Mozilla", "Firefox", "Profiles", leaf));
        }
        return markers;
    }

    /// <summary>True when a volume-relative <paramref name="path"/> sits at or under one of the
    /// resolved LOCAL-profile markers. Boundary-checked (a marker cannot match a sibling whose name
    /// merely starts with the same characters).</summary>
    public static bool IsUnder(string? path, IReadOnlyList<string> markers)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        foreach (var marker in markers)
        {
            if (path.Length < marker.Length || !path.StartsWith(marker, StringComparison.OrdinalIgnoreCase))
                continue;
            if (path.Length == marker.Length || path[marker.Length] == '\\')
                return true;
        }
        return false;
    }

    /// <summary>Classify-then-drop (CLAUDE.md §2a): AppData is suspect-writable, so a matching fact
    /// is STAMPED, not hard-excluded — a Medium+ scored hit inside it still survives ScanRunner's
    /// drop. Shared by both MftTimelineCollector and UsnJrnlCollector (a burst row's own <c>path</c>
    /// is its common folder, shared by every member, so checking the merged row is equivalent to
    /// checking each member) so the wording and the field names can never drift between the two.</summary>
    public static Fact TryStamp(Fact fact, IReadOnlyList<string> markers, ref int stamped)
    {
        if (!IsUnder(fact.Fields.GetValueOrDefault("path"), markers))
            return fact;
        stamped++;
        var fields = new Dictionary<string, string?>(fact.Fields)
        {
            [NoiseClassifier.NoiseClassField] = NoiseClassifier.ClassSystemNoise,
            [NoiseClassifier.NoiseReasonField] =
                "under a Firefox local profile directory (AppData\\Local\\Mozilla\\Firefox\\Profiles\\<dir>) " +
                "— Mozilla's own disposable cache/telemetry store; the Roaming twin at the same profile " +
                "leaf is where the user's actual browser data lives and is never touched by this rule.",
        };
        return fact with { Fields = fields };
    }
}
