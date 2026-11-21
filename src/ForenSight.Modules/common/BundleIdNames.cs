namespace ForenSight.Modules.Common;

/// <summary>
/// Reverse-DNS bundle identifier to the name a person would recognise
/// (<c>com.microsoft.VSCode</c> -> "Visual Studio Code").
///
/// This is a LOOKUP, not a judgement: the raw identifier is always kept alongside the friendly
/// name in the same fact, and nothing here sets or influences severity. The point is scanning
/// speed — a reviewer reading a usage timeline should not have to mentally decode reverse-DNS on
/// every row, but must still be able to cite the exact identifier the artifact stored.
///
/// The table covers the identifiers that actually recur in triage — Apple's own bundled apps, the
/// mainstream browsers, the remote-access/virtualisation/anti-forensic tools that matter to an
/// investigator — and deliberately stops there. An unknown identifier resolves to null rather than
/// to a guess: a wrong friendly name in an evidence report is worse than no friendly name, so the
/// fallback is to show the raw identifier and nothing else. The vendor segment is exposed
/// separately so an unrecognised app can still be grouped by who shipped it.
/// </summary>
internal static class BundleIdNames
{
    private static readonly Dictionary<string, string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        // Browsers
        ["com.apple.Safari"] = "Safari",
        ["com.google.Chrome"] = "Google Chrome",
        ["com.brave.Browser"] = "Brave Browser",
        ["org.mozilla.firefox"] = "Firefox",
        ["com.microsoft.edgemac"] = "Microsoft Edge",
        ["com.operasoftware.Opera"] = "Opera",
        ["org.torproject.torbrowser"] = "Tor Browser",
        ["com.vivaldi.Vivaldi"] = "Vivaldi",

        // Developer / terminal — high interest: these are the apps that run other things
        ["com.microsoft.VSCode"] = "Visual Studio Code",
        ["com.apple.Terminal"] = "Terminal",
        ["com.googlecode.iterm2"] = "iTerm2",
        ["com.apple.dt.Xcode"] = "Xcode",
        ["com.electron.dockerdesktop"] = "Docker Desktop",
        ["com.jetbrains.intellij"] = "IntelliJ IDEA",
        ["com.sublimetext.4"] = "Sublime Text",

        // Virtualisation / remote access — relevant to scope and to off-host evidence
        ["com.vmware.fusion"] = "VMware Fusion",
        ["com.parallels.desktop.console"] = "Parallels Desktop",
        ["org.virtualbox.app.VirtualBox"] = "VirtualBox",
        ["com.utmapp.UTM"] = "UTM",
        ["com.philandro.anydesk"] = "AnyDesk",
        ["com.teamviewer.TeamViewer"] = "TeamViewer",
        ["com.realvnc.vncviewer"] = "VNC Viewer",

        // Messaging / transfer
        ["com.apple.MobileSMS"] = "Messages",
        ["com.tinyspeck.slackmacgap"] = "Slack",
        ["com.microsoft.teams2"] = "Microsoft Teams",
        ["com.skype.skype"] = "Skype",
        ["net.whatsapp.WhatsApp"] = "WhatsApp",
        ["ru.keepcoder.Telegram"] = "Telegram",
        ["com.hnc.Discord"] = "Discord",
        ["org.signal.Signal"] = "Signal",
        ["com.apple.mail"] = "Mail",

        // Cloud / sync
        ["com.getdropbox.dropbox"] = "Dropbox",
        ["com.google.GoogleDrive"] = "Google Drive",
        ["com.microsoft.OneDrive"] = "OneDrive",

        // System utilities investigators care about seeing run
        ["com.apple.finder"] = "Finder",
        ["com.apple.systempreferences"] = "System Settings",
        ["com.apple.ActivityMonitor"] = "Activity Monitor",
        ["com.apple.DiskUtility"] = "Disk Utility",
        ["com.apple.Console"] = "Console",
        ["com.apple.keychainaccess"] = "Keychain Access",
        ["com.apple.AppStore"] = "App Store",
        ["com.apple.Preview"] = "Preview",
        ["com.apple.TextEdit"] = "TextEdit",
        ["com.apple.QuickTimePlayerX"] = "QuickTime Player",
        ["com.apple.Photos"] = "Photos",
        ["com.apple.Notes"] = "Notes",
        ["com.apple.iCal"] = "Calendar",
        ["com.apple.AddressBook"] = "Contacts",
        ["com.apple.archiveutility"] = "Archive Utility",
        ["com.apple.installer"] = "Installer",
        ["com.apple.Dictionary"] = "Dictionary",
        ["com.apple.ScreenContinuity"] = "Screen Continuity",

        // Media / archiving / misc common third party
        ["org.videolan.vlc"] = "VLC",
        ["cx.c3.theunarchiver"] = "The Unarchiver",
        ["com.spotify.client"] = "Spotify",
        ["com.microsoft.Word"] = "Microsoft Word",
        ["com.microsoft.Excel"] = "Microsoft Excel",
        ["com.microsoft.Powerpoint"] = "Microsoft PowerPoint",
        ["com.adobe.Reader"] = "Adobe Acrobat Reader",
        ["com.anthropic.claudefordesktop"] = "Claude",
        ["com.macpaw.CleanMyMac"] = "CleanMyMac",
        ["com.bittorrent.uTorrent"] = "uTorrent",
        ["org.m0k.transmission"] = "Transmission",
        ["org.qbittorrent.qBittorrent"] = "qBittorrent",
    };

    // The browser subset of Known, named once here so callers classify against the SAME list the
    // friendly-name table already maintains rather than keeping a second one that drifts.
    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.apple.Safari", "com.google.Chrome", "com.brave.Browser", "org.mozilla.firefox",
        "com.microsoft.edgemac", "com.operasoftware.Opera", "org.torproject.torbrowser",
        "com.vivaldi.Vivaldi",
    };

    /// <summary>True when <paramref name="bundleId"/> is one of the browsers in <see cref="Known"/>.</summary>
    public static bool IsBrowser(string? bundleId) =>
        !string.IsNullOrEmpty(bundleId) && Browsers.Contains(bundleId);

    /// <summary>The recognised product name for <paramref name="bundleId"/>, or null when it is not
    /// in the table. Never guesses — an unknown identifier is reported raw.</summary>
    public static string? FriendlyName(string? bundleId) =>
        string.IsNullOrEmpty(bundleId) ? null : Known.GetValueOrDefault(bundleId);

    /// <summary>The vendor segment of a reverse-DNS identifier (<c>com.brave.Browser</c> ->
    /// "brave"), so unrecognised apps can still be grouped by who shipped them. Null when the
    /// identifier is not reverse-DNS shaped.</summary>
    public static string? Vendor(string? bundleId)
    {
        if (string.IsNullOrEmpty(bundleId))
            return null;
        var parts = bundleId.Split('.');
        return parts.Length < 3 ? null : parts[1];
    }

    private static readonly HashSet<string> CategoryBrowsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.apple.Safari", "com.google.Chrome", "com.brave.Browser", "org.mozilla.firefox", "com.microsoft.edgemac",
        "company.thebrowser.Browser", "org.torproject.torbrowser", "com.operasoftware.Opera", "com.vivaldi.Vivaldi",
    };

    private static readonly HashSet<string> Terminals = new(StringComparer.OrdinalIgnoreCase)
    {
        "com.apple.Terminal", "com.googlecode.iterm2", "dev.warp.Warp-Stable", "com.mitchellh.ghostty",
    };

    /// <summary>Report category for an app: its own Info.plist LSApplicationCategoryType first, then a small
    /// table for browsers and terminals (which declare nothing useful), else Other. Source says which won.</summary>
    public static (string Category, string Source) Category(string? bundleId, string? declared)
    {
        var mapped = MapDeclared(declared);
        if (mapped is not null && mapped != "Other")
            return (mapped, "app-declared");
        if (!string.IsNullOrEmpty(bundleId))
        {
            if (CategoryBrowsers.Contains(bundleId)) return ("Browsers", "Built-in category list");
            if (Terminals.Contains(bundleId)) return ("Developer", "Built-in category list");
        }
        return ("Other", mapped is null ? "none" : "app-declared");
    }

    private static string? MapDeclared(string? declared)
    {
        const string prefix = "public.app-category.";
        if (string.IsNullOrEmpty(declared) || !declared.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return null;
        var c = declared[prefix.Length..].ToLowerInvariant();
        return c switch
        {
            "developer-tools" => "Developer",
            "productivity" or "business" or "finance" => "Productivity",
            "social-networking" => "Social",
            "entertainment" or "music" or "video" or "photography" => "Entertainment",
            _ when c.EndsWith("games", StringComparison.Ordinal) => "Entertainment",
            _ => "Other",
        };
    }
}
