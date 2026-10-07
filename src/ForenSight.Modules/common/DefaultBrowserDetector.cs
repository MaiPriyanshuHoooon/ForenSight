using ForenSight.Core;
using ForenSight.Modules.Linux;

namespace ForenSight.Modules.Common;

/// <summary>
/// Which browser the OS routes <c>http</c>/<c>https</c> to — the machine's DEFAULT browser.
///
/// It matters because a triage exhibit that mixes several browsers into one table gives no clue
/// which one the suspect actually lived in: a stale Chrome profile from 2022 and the browser in
/// daily use look identical in a URL list. The report sorts the default browser's rows to the top
/// (see the <c>is_default_browser</c> field stamped by BrowserArtifactsModule).
///
/// Read-only and child-process-free on every OS — the registration is a per-user preference the OS
/// already persists, so it is read straight out of that file/key rather than by asking a helper
/// binary (<c>xdg-settings</c>, <c>defaults</c>) that would spawn a process and touch the target.
///
/// REAL-HOST VERIFICATION STATUS: the macOS path is verified against a real Catalina+ host
/// (LSHandlers → <c>com.brave.browser</c>). The Windows and Linux paths are written from the
/// documented registration locations and are NOT host-verified — see the footprint disclosure.
/// </summary>
internal static class DefaultBrowserDetector
{
    /// <summary>Detection outcome. <see cref="Browser"/> is null when nothing was registered or the
    /// registration named an application this build does not collect from.</summary>
    internal readonly record struct Result(string? Browser, string Source);

    // The handler identity every OS records is a bundle id / ProgId / .desktop name, so matching is
    // by substring on a lowercased id. Order matters: the first hit wins, so a family name that is a
    // substring of another ("opera" inside "operagx") comes after the longer one.
    private static readonly (string Needle, string Browser)[] HandlerMap =
    {
        ("safari", "Safari"),
        ("brave", "Brave"),
        ("edge", "Edge"),
        ("operagx", "Opera GX"),
        ("opera gx", "Opera GX"),
        ("opera", "Opera"),
        ("vivaldi", "Vivaldi"),
        ("firefox", "Firefox"),
        ("mozilla", "Firefox"),
        ("chromium", "Chromium"),
        ("chrome", "Chrome"),
    };

    public static Result Detect(HostOs hostOs, IReadOnlyList<string> homes)
    {
        try
        {
            return hostOs switch
            {
                HostOs.MacOS => DetectMacOs(homes),
                HostOs.Windows => DetectWindows(),
                HostOs.Linux => DetectLinux(homes),
                _ => new Result(null, "unsupported host OS"),
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Never take the browser module down over a preference lookup — an unknown default just
            // means no browser gets sorted to the top.
            return new Result(null, $"detection failed ({ex.GetType().Name}) — treated as unknown");
        }
    }

    /// <summary>Maps a handler id to the label the per-browser collectors stamp on their facts.</summary>
    internal static string? MapHandler(string? handlerId)
    {
        if (string.IsNullOrWhiteSpace(handlerId))
            return null;
        var id = handlerId.ToLowerInvariant();
        foreach (var (needle, browser) in HandlerMap)
            if (id.Contains(needle, StringComparison.Ordinal))
                return browser;
        return null;
    }

    // ---- macOS: LaunchServices' per-user handler registration ---------------------------------
    private static Result DetectMacOs(IReadOnlyList<string> homes)
    {
        foreach (var home in homes)
        {
            var path = Path.Combine(home, "Library", "Preferences", "com.apple.LaunchServices",
                "com.apple.launchservices.secure.plist");
            if (!File.Exists(path))
                continue;

            Dictionary<string, object?>? root;
            try
            {
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                root = PlistReader.ParseAny(BoundedFileReader.ReadAllBytesCapped(stream)) as Dictionary<string, object?>;
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { continue; } // one unreadable/odd home must not hide the others
            if (root is null)
                continue;
            if (root.GetValueOrDefault("LSHandlers") is not List<object?> handlers)
                continue;

            // https first: a machine can register a different handler per scheme, and https is the
            // one that actually carries browsing.
            foreach (var scheme in new[] { "https", "http" })
                foreach (var entry in handlers)
                {
                    if (entry is not Dictionary<string, object?> handler)
                        continue;
                    if (handler.GetValueOrDefault("LSHandlerURLScheme") as string != scheme)
                        continue;
                    var browser = MapHandler(handler.GetValueOrDefault("LSHandlerRoleAll") as string);
                    if (browser is not null)
                        return new Result(browser, $"LaunchServices '{scheme}' handler in {path}");
                }
        }
        return new Result(null, "no LaunchServices http/https handler registered in any resolved home");
    }

    // ---- Windows: the Shell's per-user UrlAssociations UserChoice -----------------------------
    private static Result DetectWindows()
    {
        if (!OperatingSystem.IsWindows())
            return new Result(null, "not a Windows host");

        foreach (var scheme in new[] { "https", "http" })
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                $@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\{scheme}\UserChoice");
            var browser = MapHandler(key?.GetValue("ProgId") as string);
            if (browser is not null)
                return new Result(browser, $@"HKCU\...\UrlAssociations\{scheme}\UserChoice\ProgId");
        }
        return new Result(null, "no UserChoice ProgId registered for http/https");
    }

    // ---- Linux: the XDG mimeapps.list chain ---------------------------------------------------
    private static Result DetectLinux(IReadOnlyList<string> homes)
    {
        var candidates = new List<string>();
        foreach (var home in homes)
        {
            candidates.Add(Path.Combine(home, ".config", "mimeapps.list"));
            candidates.Add(Path.Combine(home, ".local", "share", "applications", "mimeapps.list"));
        }
        // System-wide defaults last — a user's own choice always wins over the distro's.
        candidates.Add("/usr/share/applications/mimeapps.list");
        candidates.Add("/etc/xdg/mimeapps.list");

        foreach (var path in candidates)
        {
            if (!File.Exists(path))
                continue;
            var sections = LinuxIniParser.Parse(File.ReadLines(path));
            foreach (var section in new[] { "Default Applications", "Added Associations" })
            {
                if (!sections.TryGetValue(section, out var entries))
                    continue;
                foreach (var scheme in new[] { "x-scheme-handler/https", "x-scheme-handler/http" })
                {
                    // The value is a ';'-separated preference list — the first entry is the default.
                    var browser = MapHandler(entries.GetValueOrDefault(scheme)?.Split(';')[0]);
                    if (browser is not null)
                        return new Result(browser, $"[{section}] {scheme} in {path}");
                }
            }
        }
        return new Result(null, "no x-scheme-handler/http(s) default in any mimeapps.list");
    }
}
