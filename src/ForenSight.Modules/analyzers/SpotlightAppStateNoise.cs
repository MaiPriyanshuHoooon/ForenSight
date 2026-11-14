using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// S10 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §14 (operator decisions 1 and 2, 2026-11-14): a Spotlight
/// row for an app-private file with NO interaction attribute is the indexer describing application
/// machinery. The gate is LaunchServices' own record that a person acted (open, download, tag, comment,
/// share, Finder flag, deleted-but-indexed) - an attribute of the OBJECT, never of the writer (§1b).
/// Scope: ~/Library, /Library/Audio, /Library/Application Support, plus (decision 2) volume rows whose
/// parent chain did not resolve. CoreSpotlight rows carry neither path field and are never touched.
/// </summary>
internal static class SpotlightAppStateNoise
{
    internal const string ClassName = "app-state-no-interaction";
    internal const string PathedCode = "app-state-no-interaction";
    internal const string UnpathedCode = "unpathed-no-interaction";

    private const string Sub = "Spotlight Store";

    // Fields that exist only when a person acted on the file or the OS recorded the act.
    private static readonly string[] InteractionFields =
    {
        "last_opened_utc", "open_count", "opened_dates", "where_froms", "downloaded_utc", "user_tags",
        "finder_comment", "shared_via", "shared_with", "shared_from", "shared_from_handle", "finder_flags",
        "finder_label_raw", "risk_indicator",
    };

    // Investigator's view: things that run, install or hide a payload stay even when nobody opened them.
    private static readonly HashSet<string> KeepContentTypes = new(StringComparer.OrdinalIgnoreCase)
    {
        "public.unix-executable", "public.executable", "com.apple.mach-o-dylib", "com.apple.mach-o-binary",
        "com.apple.application-bundle", "com.apple.application-file", "public.shell-script", "public.python-script",
        "public.perl-script", "public.ruby-script", "com.apple.property-list", "public.zip-archive",
        "com.apple.disk-image-udif", "com.apple.disk-image", "com.apple.installer-package-archive",
        "com.apple.applescript.script", "com.apple.applescript.text", "com.apple.applescript.script-bundle",
    };

    private static readonly HashSet<string> KeepExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".app", ".dylib", ".dmg", ".pkg", ".zip", ".plist", ".sh", ".command", ".py", ".pl", ".rb", ".scpt",
        ".applescript", ".workflow", ".kext",
        ".sparsebundle", ".sparseimage", ".hc", ".vc", ".tc", ".iso", ".img", // disk containers, incl. encrypted ones
        ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", // archives a payload hides in
        ".kdbx", ".kdb", ".pem", ".p12", ".pfx", ".key", ".ovpn", ".asc", ".gpg", ".pgp", ".wallet", // vaults, keys, VPN profiles, wallets
    };

    // Exact file names that are a secret store whatever their extension says.
    private static readonly HashSet<string> KeepFileNames = new(StringComparer.OrdinalIgnoreCase) { "wallet.dat" };

    // Chat stores directly under Application Support (D1 keeps their document rows too): a person's conversations, never app machinery.
    private static readonly HashSet<string> ChatStores = new(StringComparer.OrdinalIgnoreCase)
    {
        "Skype", "Microsoft Teams", "Teams", "zoom.us", "Telegram", "Telegram Desktop", "Signal", "WhatsApp", "discord", "Slack",
    };

    // Directories that hold what a person received, kept or ran, wherever they sit under Library.
    private static readonly HashSet<string> CarveOutDirectories = new(StringComparer.OrdinalIgnoreCase)
    {
        "Mobile Documents", "Messages", "Mail", "CloudStorage", "Group Containers", "MobileSync",
        "ScreenRecordings", "Scripts", "Services", "Fonts", "Keychains", "LaunchAgents", "chatSessions",
    };

    private static readonly HashSet<string> LibraryAppSupportRoots = new(StringComparer.OrdinalIgnoreCase) { "Audio", "Application Support" };

    /// <summary>The disclosure code when the row is app-state noise, else null.</summary>
    internal static string? Code(Fact fact)
    {
        if (!string.Equals(fact.SubArtifact, Sub, StringComparison.Ordinal))
            return null;
        var f = fact.Fields;
        foreach (var name in InteractionFields)
            if (f.TryGetValue(name, out var v) && !string.IsNullOrWhiteSpace(v))
                return null;
        if (f.TryGetValue("liveness", out var liveness) && liveness is not null && liveness.StartsWith("ProvablyAbsent", StringComparison.Ordinal))
            return null;

        var fileName = f.GetValueOrDefault("file_name") ?? string.Empty;
        if (fileName.StartsWith('.'))
            return null;
        if (f.GetValueOrDefault("content_type") is { Length: > 0 } ct && KeepContentTypes.Contains(ct))
            return null;
        var dot = fileName.LastIndexOf('.');
        if (KeepFileNames.Contains(fileName) || (dot >= 0 && KeepExtensions.Contains(fileName[dot..])))
            return null;

        var path = f.GetValueOrDefault("reconstructed_path");
        if (!string.IsNullOrEmpty(path))
            return InScope(path) ? PathedCode : null;
        return f.GetValueOrDefault("path_complete") == "False" ? UnpathedCode : null;
    }

    internal static string Reason(string code) => code == UnpathedCode
        ? "[unpathed-no-interaction] The indexer holds a record for this file but its parent chain did not resolve, and nothing on the row shows a person acted on it (no open, download, tag, comment, share, Finder flag or deletion). Not an executable, script, archive, disk container, key or vault file, wallet, plist or dot-file. Kept if an analyzer scored a finding on it. Operator decision 2026-11-14."
        : "[app-state-no-interaction] An app-private file under a user or system Library tree that the indexer recorded with no sign a person acted on it (no open, download, tag, comment, share, Finder flag or deletion). Not an executable, script, archive, disk container, key or vault file, wallet, plist or dot-file, and not in a mail, message, chat-app, cloud, container-document, script, font or keychain folder. Kept if an analyzer scored a finding on it.";

    private static bool InScope(string path)
    {
        var s = path.Split('/', StringSplitOptions.RemoveEmptyEntries);
        int lib;
        if (s.Length >= 3 && s[0].Equals("Users", StringComparison.OrdinalIgnoreCase) && s[2].Equals("Library", StringComparison.OrdinalIgnoreCase))
            lib = 2;
        else if (s.Length >= 2 && s[0].Equals("Library", StringComparison.OrdinalIgnoreCase) && LibraryAppSupportRoots.Contains(s[1]))
            lib = 0;
        else
            return false;
        for (var i = lib + 1; i < s.Length; i++)
        {
            if (CarveOutDirectories.Contains(s[i]))
                return false;
            if (s[i - 1].Equals("Application Support", StringComparison.OrdinalIgnoreCase)
                && (ChatStores.Contains(s[i]) || (s[i].Equals("Microsoft", StringComparison.OrdinalIgnoreCase) && i + 1 < s.Length && s[i + 1].Equals("Teams", StringComparison.OrdinalIgnoreCase))))
                return false;
            if (s[i].Equals("Containers", StringComparison.OrdinalIgnoreCase) && i + 3 < s.Length
                && s[i + 2].Equals("Data", StringComparison.OrdinalIgnoreCase)
                && (s[i + 3].Equals("Documents", StringComparison.OrdinalIgnoreCase) || s[i + 3].Equals("Downloads", StringComparison.OrdinalIgnoreCase) || s[i + 3].Equals("Desktop", StringComparison.OrdinalIgnoreCase)))
                return false;
            if (s[i].Equals("Application Scripts", StringComparison.OrdinalIgnoreCase) && i + 1 < s.Length
                && !s[i + 1].StartsWith("com.apple.", StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }
}
