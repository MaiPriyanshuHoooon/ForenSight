using System.Text.Json;
using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Chromium-family sub-collector for Browser Artifacts (docs/gateways/browser-artifacts.md,
/// approval rider: Chrome, Edge, Brave, Opera, Opera GX, Vivaldi — same on-disk format,
/// different profile roots per §4). Genuinely cross-platform: the acquisition and parsing code
/// is identical on every OS (Microsoft.Data.Sqlite + System.Text.Json), only the profile-root
/// resolution differs, so this lives as one file rather than three near-duplicate per-OS stubs.
///
/// Row caps on every SQL query are a deliberate Live Triage scope guard (§5 #8 — metadata +
/// parse only, minutes budget, not exhaustive reconstruction); Lab Mode paging/streaming is the
/// upgrade path if a profile's history genuinely exceeds the cap.
/// </summary>
internal static class ChromiumBrowserCollector
{
    private const int RowCap = 10_000;

    private const string SubHistory = "Browsing History";
    private const string SubDownloads = "Downloads";
    private const string SubSearchTerms = "Search Terms";
    private const string SubBookmarks = "Bookmarks";
    private const string SubCookies = "Cookies (Metadata)";
    private const string SubAutofill = "Autofill (Metadata)";
    private const string SubLogins = "Saved Logins (Metadata)";
    private const string SubExtensions = "Extensions";
    private const string SubSessions = "Open Tabs / Sessions";
    private const string SubCache = "Cache (Metadata)";
    private const string SubDisclosure = "Recoverability Disclosure";
    private const string SubDeletedHistory = "Deleted History (Recovered)";

    /// <summary>
    /// <see cref="CacheBase"/> is set only where the OS keeps browser cache OUTSIDE the profile
    /// directory (macOS ~/Library/Caches, Linux ~/.cache) — discovered against real Chrome/Brave
    /// installs on this Mac (§7's "cache metadata only" was returning zero facts because
    /// ReadCacheMetadata originally only ever looked under the profile dir; Windows genuinely
    /// keeps Cache nested under User Data\&lt;Profile&gt;\Cache so needs no separate base there).
    /// </summary>
    private readonly record struct ChromiumRoot(string Browser, string Path, bool MultiProfile, string? CacheBase = null);

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var anyProfile = false;

        foreach (var (browser, profileDir, cacheDir) in DiscoverAllProfiles(moduleId, context, BrowserHomes.ResolveHomeDirectories(moduleId, context)))
        {
            anyProfile = true;
            await CollectProfileAsync(moduleId, browser, profileDir, cacheDir, scratchDir, facts, context, ct);
        }

        if (!context.LabMode && anyProfile)
            facts.Add(DisclosureFact(moduleId, "Chromium-family"));

        return facts;
    }

    /// <summary>
    /// Every (browser, profileDir, cacheDir) this collector would visit, across every resolved
    /// home — the ONE discovery loop, reused by A3's Browser Wallet Extensions stage
    /// (docs/gateways/file-category.md §5) instead of a second copy that could drift. A
    /// permission-denied profile root is skipped and disclosed here, not silently dropped.
    /// </summary>
    public static IEnumerable<(string Browser, string ProfileDir, string? CacheDir)> DiscoverAllProfiles(
        string moduleId, CollectionContext context, IReadOnlyList<string> homes)
    {
        foreach (var home in homes)
        {
            foreach (var root in DiscoverRoots(context.HostOs, home))
            {
                // DiscoverProfileDirs already absorbs EPERM/IO failures internally; this is the
                // one call site with a FootprintLog, so the skip is disclosed here.
                List<(string Browser, string ProfileDir, string? CacheDir)> profiles;
                try
                {
                    profiles = DiscoverProfileDirs(root).ToList();
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{root.Browser} profile discovery: skipped root '{root.Path}' — {ex.GetType().Name}: {ex.Message}");
                    continue;
                }

                foreach (var p in profiles)
                    yield return p;
            }
        }
    }

    // ---- Profile discovery (gateway §4) ----------------------------------------------------
    private static IEnumerable<ChromiumRoot> DiscoverRoots(HostOs os, string home)
    {
        switch (os)
        {
            case HostOs.Windows:
                var local = System.IO.Path.Combine(home, "AppData", "Local");
                var roaming = System.IO.Path.Combine(home, "AppData", "Roaming");
                yield return new ChromiumRoot("Chrome", System.IO.Path.Combine(local, "Google", "Chrome", "User Data"), true);
                yield return new ChromiumRoot("Edge", System.IO.Path.Combine(local, "Microsoft", "Edge", "User Data"), true);
                yield return new ChromiumRoot("Brave", System.IO.Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data"), true);
                yield return new ChromiumRoot("Vivaldi", System.IO.Path.Combine(local, "Vivaldi", "User Data"), true);
                yield return new ChromiumRoot("Opera", System.IO.Path.Combine(roaming, "Opera Software", "Opera Stable"), false);
                yield return new ChromiumRoot("Opera GX", System.IO.Path.Combine(roaming, "Opera Software", "Opera GX Stable"), false);
                break;
            case HostOs.MacOS:
                var support = System.IO.Path.Combine(home, "Library", "Application Support");
                var macCaches = System.IO.Path.Combine(home, "Library", "Caches");
                yield return new ChromiumRoot("Chrome", System.IO.Path.Combine(support, "Google", "Chrome"), true, System.IO.Path.Combine(macCaches, "Google", "Chrome"));
                yield return new ChromiumRoot("Edge", System.IO.Path.Combine(support, "Microsoft Edge"), true, System.IO.Path.Combine(macCaches, "Microsoft Edge"));
                yield return new ChromiumRoot("Brave", System.IO.Path.Combine(support, "BraveSoftware", "Brave-Browser"), true, System.IO.Path.Combine(macCaches, "BraveSoftware", "Brave-Browser"));
                yield return new ChromiumRoot("Vivaldi", System.IO.Path.Combine(support, "Vivaldi"), true, System.IO.Path.Combine(macCaches, "Vivaldi"));
                yield return new ChromiumRoot("Opera", System.IO.Path.Combine(support, "com.operasoftware.Opera"), false);
                yield return new ChromiumRoot("Opera GX", System.IO.Path.Combine(support, "com.operasoftware.OperaGX"), false);
                break;
            case HostOs.Linux:
                var config = System.IO.Path.Combine(home, ".config");
                var linuxCache = System.IO.Path.Combine(home, ".cache");
                yield return new ChromiumRoot("Chrome", System.IO.Path.Combine(config, "google-chrome"), true, System.IO.Path.Combine(linuxCache, "google-chrome"));
                yield return new ChromiumRoot("Edge", System.IO.Path.Combine(config, "microsoft-edge"), true, System.IO.Path.Combine(linuxCache, "microsoft-edge"));
                yield return new ChromiumRoot("Brave", System.IO.Path.Combine(config, "BraveSoftware", "Brave-Browser"), true, System.IO.Path.Combine(linuxCache, "BraveSoftware", "Brave-Browser"));
                yield return new ChromiumRoot("Vivaldi", System.IO.Path.Combine(config, "vivaldi"), true, System.IO.Path.Combine(linuxCache, "vivaldi"));
                yield return new ChromiumRoot("Opera", System.IO.Path.Combine(config, "opera"), false);
                yield return new ChromiumRoot("Chromium", System.IO.Path.Combine(config, "chromium"), true, System.IO.Path.Combine(linuxCache, "chromium"));

                // Ubuntu ships Chromium ONLY as a snap and Flatpak is the other mainstream desktop
                // format, so on the most common Linux desktops nothing lives under ~/.config at all.
                // Verified on the real host: the seeded profile was at
                // ~/snap/chromium/common/chromium/Default/History and the ~/.config roots above found
                // nothing, which looked exactly like "this user never browsed".
                var snap = System.IO.Path.Combine(home, "snap");
                yield return new ChromiumRoot("Chromium (snap)", System.IO.Path.Combine(snap, "chromium", "common", "chromium"), true);
                yield return new ChromiumRoot("Chrome (snap)", System.IO.Path.Combine(snap, "chromium", "current", ".config", "chromium"), true);
                yield return new ChromiumRoot("Brave (snap)", System.IO.Path.Combine(snap, "brave", "current", ".config", "BraveSoftware", "Brave-Browser"), true);

                var flatpak = System.IO.Path.Combine(home, ".var", "app");
                yield return new ChromiumRoot("Chromium (flatpak)", System.IO.Path.Combine(flatpak, "org.chromium.Chromium", "config", "chromium"), true);
                yield return new ChromiumRoot("Chrome (flatpak)", System.IO.Path.Combine(flatpak, "com.google.Chrome", "config", "google-chrome"), true);
                yield return new ChromiumRoot("Brave (flatpak)", System.IO.Path.Combine(flatpak, "com.brave.Browser", "config", "BraveSoftware", "Brave-Browser"), true);
                yield return new ChromiumRoot("Edge (flatpak)", System.IO.Path.Combine(flatpak, "com.microsoft.Edge", "config", "microsoft-edge"), true);
                break;
        }
    }

    private static IEnumerable<(string Browser, string ProfileDir, string? CacheDir)> DiscoverProfileDirs(ChromiumRoot root)
    {
        if (!Directory.Exists(root.Path))
            yield break;

        if (!root.MultiProfile)
        {
            if (LooksLikeProfile(root.Path))
                yield return (root.Browser, root.Path, root.CacheBase);
            yield break;
        }

        // Materialized (not deferred) and try/caught here — a `yield return` may not appear
        // inside a try block with a catch clause, so the EPERM/IO failure has to be absorbed
        // before any yielding starts. A permission-denied or otherwise unreadable profile ROOT
        // (e.g. a "User Data" folder the current user can't list) must skip that root, never
        // throw out of profile discovery and abort the whole scan (gateway §4/§5).
        string[] entries;
        try
        {
            entries = Directory.GetDirectories(root.Path);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            entries = Array.Empty<string>();
        }

        foreach (var dir in entries)
        {
            var name = System.IO.Path.GetFileName(dir);
            if ((name == "Default" || name.StartsWith("Profile ", StringComparison.Ordinal)) && LooksLikeProfile(dir))
                yield return (root.Browser, dir, root.CacheBase is null ? null : System.IO.Path.Combine(root.CacheBase, name));
        }
    }

    private static bool LooksLikeProfile(string dir) =>
        File.Exists(System.IO.Path.Combine(dir, "Preferences")) || File.Exists(System.IO.Path.Combine(dir, "History"));

    // ---- Per-profile collection -------------------------------------------------------------
    private static async Task CollectProfileAsync(
        string moduleId, string browser, string profileDir, string? cacheDir, string scratchDir,
        List<Fact> facts, CollectionContext context, CancellationToken ct)
    {
        var historyPath = System.IO.Path.Combine(profileDir, "History");
        using (var historyConn = await BrowserSqliteAcquisition.OpenAsync(
                   historyPath, scratchDir, moduleId, SubHistory, context.Footprint, ct))
        {
            if (historyConn is not null)
            {
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubHistory,
                    () => Task.FromResult(ReadHistory(historyConn, moduleId, browser, profileDir)), ct);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDownloads,
                    () => Task.FromResult(ReadDownloads(historyConn, moduleId, browser, profileDir)), ct);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSearchTerms,
                    () => Task.FromResult(ReadSearchTerms(historyConn, moduleId, browser, profileDir)), ct);

                if (context.LabMode)
                    await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDeletedHistory,
                        () => Task.FromResult(ReadDeletedHistory(historyConn, moduleId, browser, profileDir, historyPath, context.Footprint, ct)), ct);
            }
            else if (context.LabMode)
            {
                facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields(browser, System.IO.Path.GetFileName(profileDir),
                        $"'{System.IO.Path.GetFileName(historyPath)}' could not be opened (see the footprint log for the acquisition failure)")));
            }
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubBookmarks,
            () => Task.FromResult(ReadBookmarks(moduleId, browser, profileDir)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubExtensions,
            () => Task.FromResult(ReadExtensions(moduleId, browser, profileDir)), ct);

        // Cookies live under Network/Cookies since Chrome ~96; fall back to the legacy path.
        var cookiesPath = System.IO.Path.Combine(profileDir, "Network", "Cookies");
        if (!File.Exists(cookiesPath))
            cookiesPath = System.IO.Path.Combine(profileDir, "Cookies");
        using (var cookiesConn = await BrowserSqliteAcquisition.OpenAsync(
                   cookiesPath, scratchDir, moduleId, SubCookies, context.Footprint, ct))
        {
            if (cookiesConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCookies,
                    () => Task.FromResult(ReadCookies(cookiesConn, moduleId, browser, profileDir)), ct);
        }

        using (var webDataConn = await BrowserSqliteAcquisition.OpenAsync(
                   System.IO.Path.Combine(profileDir, "Web Data"), scratchDir, moduleId, SubAutofill, context.Footprint, ct))
        {
            if (webDataConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubAutofill,
                    () => Task.FromResult(ReadAutofill(webDataConn, moduleId, browser, profileDir)), ct);
        }

        using (var loginConn = await BrowserSqliteAcquisition.OpenAsync(
                   System.IO.Path.Combine(profileDir, "Login Data"), scratchDir, moduleId, SubLogins, context.Footprint, ct))
        {
            if (loginConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubLogins,
                    () => Task.FromResult(ReadLogins(loginConn, moduleId, browser, profileDir)), ct);
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSessions,
            () => Task.FromResult(ReadSessionMetadata(moduleId, browser, profileDir)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCache,
            () => Task.FromResult(ReadCacheMetadata(moduleId, browser, profileDir, cacheDir)), ct);
    }

    // ---- History / Downloads / Search terms (History DB) ------------------------------------
    private static IReadOnlyList<Fact> ReadHistory(SqliteConnection conn, string moduleId, string browser, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT {RowCap};";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            facts.Add(new Fact(moduleId, SubHistory, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["url"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["title"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["visit_count"] = reader.IsDBNull(2) ? null : reader.GetInt64(2).ToString(),
                    ["visit_time_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                }));
        }
        return BrowsingHistoryGrouping.Collapse(facts, moduleId, SubHistory);
    }

    private static IReadOnlyList<Fact> ReadDownloads(SqliteConnection conn, string moduleId, string browser, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT target_path, tab_url, start_time, end_time, received_bytes, total_bytes FROM downloads LIMIT {RowCap};";
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                facts.Add(new Fact(moduleId, SubDownloads, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = browser,
                        ["profile"] = System.IO.Path.GetFileName(profileDir),
                        ["target_path"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                        ["source_url"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                        ["start_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                        ["end_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                        ["received_bytes"] = reader.IsDBNull(4) ? null : reader.GetInt64(4).ToString(),
                        ["total_bytes"] = reader.IsDBNull(5) ? null : reader.GetInt64(5).ToString(),
                    }));
            }
        }
        catch (SqliteException)
        {
            // Older/newer schema without this exact column set — skip this sub-artifact only.
        }
        return facts;
    }

    // Chrome writes one keyword_search_terms row per RESULT URL, so re-running the same search — or just
    // paging it — emits the same term many times with a different tracking-parameter URL each time. One
    // row per term, first URL shown, the rest carried in `other_urls` for the report's expand-row.
    private const int OtherUrlCap = 50;

    private static IReadOnlyList<Fact> ReadSearchTerms(SqliteConnection conn, string moduleId, string browser, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT kst.term, u.url, u.last_visit_time FROM keyword_search_terms kst JOIN urls u ON u.id = kst.url_id ORDER BY u.id LIMIT {RowCap};";
        var rows = new List<(string Term, string? Url, DateTimeOffset? SearchedAt)>();
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                rows.Add((reader.IsDBNull(0) ? "" : reader.GetString(0),
                          reader.IsDBNull(1) ? null : reader.GetString(1),
                          BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))));
        }
        catch (SqliteException)
        {
            return facts;
        }

        foreach (var group in rows.GroupBy(r => r.Term, StringComparer.OrdinalIgnoreCase))
        {
            var urls = group.Select(r => r.Url).OfType<string>().Distinct(StringComparer.Ordinal).ToList();
            facts.Add(new Fact(moduleId, SubSearchTerms, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["term"] = group.First().Term,
                    // keyword_search_terms itself is undated; the time comes from the RESULT URL's
                    // urls.last_visit_time, so this is when a result page for the term was last
                    // opened — the closest thing Chromium records to "when the search was run".
                    ["searched_at_utc"] = group.Max(r => r.SearchedAt)?.ToString("O"),
                    ["url"] = urls.FirstOrDefault(),
                    ["url_count"] = urls.Count.ToString(),
                    ["other_urls"] = urls.Count > 1 ? string.Join("\n", urls.Skip(1).Take(OtherUrlCap)) : null,
                }));
        }
        return facts;
    }

    // ---- Cookies / Autofill / Logins (metadata only, §5 #4) ---------------------------------
    private static IReadOnlyList<Fact> ReadCookies(SqliteConnection conn, string moduleId, string browser, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT host_key, name, path, creation_utc, expires_utc, is_secure, is_httponly FROM cookies LIMIT {RowCap};";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            facts.Add(new Fact(moduleId, SubCookies, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["host"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["name"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["path"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                    ["created_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                    ["expires_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(4) ? null : reader.GetInt64(4))?.ToString("O"),
                    ["site_category"] = BrowserSemantics.SiteCategory(reader.IsDBNull(0) ? null : reader.GetString(0)),
                    ["account_hint"] = BrowserSemantics.AccountHint(
                        reader.IsDBNull(1) ? null : reader.GetString(1),
                        reader.IsDBNull(2) ? null : reader.GetString(2)),
                    ["secure"] = reader.IsDBNull(5) ? null : (reader.GetInt64(5) != 0).ToString(),
                    ["http_only"] = reader.IsDBNull(6) ? null : (reader.GetInt64(6) != 0).ToString(),
                }));
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadAutofill(SqliteConnection conn, string moduleId, string browser, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT name, count, date_created, date_last_used FROM autofill LIMIT {RowCap};";
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                facts.Add(new Fact(moduleId, SubAutofill, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = browser,
                        ["profile"] = System.IO.Path.GetFileName(profileDir),
                        ["field_name"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                        ["field_category"] = BrowserSemantics.AutofillFieldCategory(reader.IsDBNull(0) ? null : reader.GetString(0)),
                        ["times_used"] = reader.IsDBNull(1) ? null : reader.GetInt64(1).ToString(),
                        ["date_created_utc"] = BrowserSqliteAcquisition.FromChromeAutofillTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                        ["date_last_used_utc"] = BrowserSqliteAcquisition.FromChromeAutofillTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                    }));
            }
        }
        catch (SqliteException)
        {
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadLogins(SqliteConnection conn, string moduleId, string browser, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT origin_url, username_value, date_created, length(password_value) FROM logins LIMIT {RowCap};";
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                facts.Add(new Fact(moduleId, SubLogins, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = browser,
                        ["profile"] = System.IO.Path.GetFileName(profileDir),
                        ["origin_url"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                        ["username_present"] = (!reader.IsDBNull(1) && reader.GetString(1).Length > 0).ToString(),
                        ["date_created_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                        ["password_blob_present"] = (!reader.IsDBNull(3) && reader.GetInt64(3) > 0).ToString(),
                    }));
            }
        }
        catch (SqliteException)
        {
            // Login Data is frequently locked more aggressively than History; a query-level
            // failure here degrades just this sub-artifact.
        }
        return facts;
    }

    // ---- Bookmarks (JSON) --------------------------------------------------------------------
    private static IReadOnlyList<Fact> ReadBookmarks(string moduleId, string browser, string profileDir)
    {
        var path = System.IO.Path.Combine(profileDir, "Bookmarks");
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        // Read-only, share-permissive — the profile may be open in a running browser.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var doc = JsonDocument.Parse(stream);
        var facts = new List<Fact>();
        if (doc.RootElement.TryGetProperty("roots", out var roots))
            foreach (var root in roots.EnumerateObject())
                WalkBookmarkNode(root.Value, root.Name, moduleId, browser, profileDir, facts);
        return facts;
    }

    private static void WalkBookmarkNode(JsonElement node, string folderPath, string moduleId, string browser, string profileDir, List<Fact> facts)
    {
        if (facts.Count >= RowCap)
            return;

        var type = JsonHelpers.GetString(node, "type");
        if (type == "url")
        {
            facts.Add(new Fact(moduleId, SubBookmarks, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["name"] = JsonHelpers.GetString(node, "name"),
                    ["url"] = JsonHelpers.GetString(node, "url"),
                    ["folder"] = folderPath,
                    ["date_added_utc"] = ParseChromeTimeString(JsonHelpers.GetString(node, "date_added"))?.ToString("O"),
                }));
        }
        else if (type == "folder" && node.TryGetProperty("children", out var children))
        {
            var name = JsonHelpers.GetString(node, "name") ?? folderPath;
            foreach (var child in children.EnumerateArray())
                WalkBookmarkNode(child, $"{folderPath}/{name}", moduleId, browser, profileDir, facts);
        }
    }

    private static DateTimeOffset? ParseChromeTimeString(string? value) =>
        long.TryParse(value, out var micros) ? BrowserSqliteAcquisition.FromChromeTime(micros) : null;

    // ---- Extensions (from Preferences JSON) --------------------------------------------------
    private static IReadOnlyList<Fact> ReadExtensions(string moduleId, string browser, string profileDir)
    {
        // Chrome writes per-extension settings (manifest, install state, from_webstore) into
        // "Secure Preferences", not "Preferences" — "Preferences" only carries a thin
        // extensions.{alerts,pinned_extensions,...} summary with no per-extension settings map.
        // Fall back to "Preferences" for older/rarer profiles that still keep it there.
        var path = System.IO.Path.Combine(profileDir, "Secure Preferences");
        if (!File.Exists(path))
            path = System.IO.Path.Combine(profileDir, "Preferences");
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var doc = JsonDocument.Parse(stream);
        var facts = new List<Fact>();
        if (doc.RootElement.TryGetProperty("extensions", out var extensions) &&
            extensions.TryGetProperty("settings", out var settings))
        {
            foreach (var entry in settings.EnumerateObject())
            {
                var manifest = entry.Value.TryGetProperty("manifest", out var m) ? m : (JsonElement?)null;
                facts.Add(new Fact(moduleId, SubExtensions, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = browser,
                        ["profile"] = System.IO.Path.GetFileName(profileDir),
                        ["extension_id"] = entry.Name,
                        ["name"] = manifest is { } man ? JsonHelpers.GetString(man, "name") : null,
                        ["version"] = manifest is { } man2 ? JsonHelpers.GetString(man2, "version") : null,
                        ["from_webstore"] = JsonHelpers.GetBool(entry.Value, "from_webstore")?.ToString(),
                        ["state"] = entry.Value.TryGetProperty("state", out var st) ? st.ToString() : null,
                    }));
            }
        }
        return facts;
    }

    // ---- Sessions/open tabs — directory metadata only (SNSS command parsing deferred) --------
    private static IReadOnlyList<Fact> ReadSessionMetadata(string moduleId, string browser, string profileDir)
    {
        // ponytail: full SNSS command-level parsing (extracting each tab's navigation URL)
        // is a meaningful binary-format investment beyond this round's "where cheaply
        // parseable" bar (gateway §"Freely-readable facts"); file-level metadata (which
        // session files exist, when they last changed) is the cheap slice and is what's
        // collected here. Upgrade path: SNSS command-stream parser if tab-level URLs become
        // a real triage need.
        var sessionsDir = System.IO.Path.Combine(profileDir, "Sessions");
        if (!Directory.Exists(sessionsDir))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var file in Directory.EnumerateFiles(sessionsDir).Take(RowCap))
        {
            FileInfo info;
            try { info = new FileInfo(file); }
            catch (IOException) { continue; }

            facts.Add(new Fact(moduleId, SubSessions, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["session_file"] = System.IO.Path.GetFileName(file),
                    ["size_bytes"] = info.Length.ToString(),
                    ["last_write_utc"] = info.LastWriteTimeUtc.ToString("O"),
                }));
        }
        return facts;
    }

    // ---- Cache — directory-level metadata only, never carved blob content -------------------
    private static IReadOnlyList<Fact> ReadCacheMetadata(string moduleId, string browser, string profileDir, string? externalCacheDir)
    {
        // externalCacheDir (when set) is the profile-named directory under the OS's real cache
        // root (macOS ~/Library/Caches/<vendor>/<product>/Default, Linux ~/.cache/...) — the
        // SAME shape as profileDir, just rooted differently. Chrome nests actual cache entries
        // one or two levels under THAT: <base>/Cache/Cache_Data/<entries> (Simple Cache, current
        // format) or <base>/Cache/<entries> (older block-file format). Confirmed against a real
        // ~27k-entry Cache_Data on this Mac — the base directory itself only ever holds a stray
        // .DS_Store, never the entries.
        var bases = new[] { externalCacheDir, profileDir }.Where(b => b is not null).Cast<string>();
        var candidates = bases.SelectMany(b => new[]
        {
            System.IO.Path.Combine(b, "Cache", "Cache_Data"),
            System.IO.Path.Combine(b, "Cache"),
        });
        var cacheDir = candidates.FirstOrDefault(Directory.Exists);
        if (cacheDir is null)
            return Array.Empty<Fact>();

        // A real Simple Cache directory routinely holds tens of thousands of entries (e.g.
        // ~27k on a normal daily-driver profile) — cap the walk so this stays a Live Triage
        // "minutes not hours" stat, not an unbounded directory crawl. Beyond the cap the
        // aggregate is an honest sample, not a full count (RowCap-consistent with every other
        // sub-artifact's row limit).
        long entryCount = 0, totalSize = 0;
        var sampled = false;
        DateTime mostRecent = DateTime.MinValue;
        try
        {
            foreach (var file in Directory.EnumerateFiles(cacheDir))
            {
                if (entryCount >= RowCap)
                {
                    sampled = true;
                    break;
                }
                entryCount++;
                var info = new FileInfo(file);
                totalSize += info.Length;
                if (info.LastWriteTimeUtc > mostRecent)
                    mostRecent = info.LastWriteTimeUtc;
            }
        }
        catch (IOException)
        {
            return Array.Empty<Fact>();
        }

        if (entryCount == 0)
            return Array.Empty<Fact>();

        return new List<Fact>
        {
            new(moduleId, SubCache, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["entry_count"] = sampled ? $"{entryCount}+ (sampled)" : entryCount.ToString(),
                    ["total_size_bytes"] = sampled ? $"{totalSize}+ (sampled)" : totalSize.ToString(),
                    ["most_recent_write_utc"] = mostRecent == DateTime.MinValue ? null : mostRecent.ToString("O"),
                    ["note"] = "directory-level metadata only — cache blob content never carved on-scene",
                }),
        };
    }

    // ---- Deleted history recovery (Lab Mode only, gateway §5 #8) ----------------------------
    private static IReadOnlyList<Fact> ReadDeletedHistory(
        SqliteConnection conn, string moduleId, string browser, string profileDir, string historyPath, FootprintLog footprint, CancellationToken ct)
    {
        try
        {
            return ReadDeletedHistoryCore(conn, moduleId, browser, profileDir, historyPath, footprint, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{SubDeletedHistory}: the recovery pass over '{System.IO.Path.GetFileName(historyPath)}' failed — " +
                $"{ex.GetType().Name}: {ex.Message}. Disclosed in the report as an unexamined store.");
            return new List<Fact>
            {
                new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields(browser, System.IO.Path.GetFileName(profileDir),
                        $"the recovery pass failed with {ex.GetType().Name}: {ex.Message}")),
            };
        }
    }

    private static IReadOnlyList<Fact> ReadDeletedHistoryCore(
        SqliteConnection conn, string moduleId, string browser, string profileDir, string historyPath, FootprintLog footprint, CancellationToken ct)
    {
        var outcome = SqliteDeletedRecords.Scan(historyPath, ct);
        SqliteDeletedRecords.RecordFailureFootprint(footprint, moduleId, SubDeletedHistory, browser, System.IO.Path.GetFileName(profileDir), outcome);
        var matchedCounts = new Dictionary<SqliteRecoverySource, int>();
        var facts = new List<Fact>();

        var candidates = new List<(SqliteRecoveredCell Cell, string? Url, string? Title, long? VisitCount, long LastVisitTime)>();
        foreach (var cell in outcome.Cells)
        {
            if (!LooksLikeChromiumUrlsRow(cell, out var candidateUrl, out var candidateTitle, out var candidateVisitCount, out var candidateLastVisit))
                continue;
            matchedCounts[cell.Source] = matchedCounts.GetValueOrDefault(cell.Source) + 1;
            candidates.Add((cell, candidateUrl, candidateTitle, candidateVisitCount, candidateLastVisit));
        }

        var liveUrlByRowId = new Dictionary<long, string?>();
        var liveUrls = new HashSet<string>(StringComparer.Ordinal);
        if (candidates.Count > 0)
        {
            var rowIdKeys = candidates.Where(c => c.Cell.RowIdKnown).Select(c => (object)c.Cell.RowId).Distinct().ToList();
            SqliteDeletedRecords.QueryByKeys(conn, "SELECT id, url FROM urls WHERE id", rowIdKeys,
                reader => liveUrlByRowId[reader.GetInt64(0)] = reader.IsDBNull(1) ? null : reader.GetString(1));

            var urlKeys = candidates.Where(c => c.Url is not null).Select(c => (object)c.Url!).Distinct().ToList();
            SqliteDeletedRecords.QueryByKeys(conn, "SELECT url FROM urls WHERE url", urlKeys,
                reader => { if (!reader.IsDBNull(0)) liveUrls.Add(reader.GetString(0)); });
        }

        int suppressedAsLive = 0;
        foreach (var (cell, url, title, visitCount, lastVisitTime) in candidates)
        {
            if (cell.RowIdKnown)
            {
                if (liveUrlByRowId.TryGetValue(cell.RowId, out var liveRowUrl) && liveRowUrl == url)
                {
                    suppressedAsLive++;
                    continue;
                }
            }
            else if (url is not null && liveUrls.Contains(url))
            {
                suppressedAsLive++;
                continue;
            }

            facts.Add(new Fact(moduleId, SubDeletedHistory, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["url"] = url,
                    ["title"] = title,
                    ["visit_count"] = visitCount?.ToString(),
                    ["visit_time_utc"] = BrowserSqliteAcquisition.FromChromeTime(lastVisitTime)?.ToString("O"),
                    ["recovered_from"] = cell.RowIdKnown
                        ? cell.Source.ToString().ToLowerInvariant()
                        : cell.Source.ToString().ToLowerInvariant() + "-resync",
                    ["source_page_number"] = cell.PageNumber.ToString(),
                    ["rowid"] = cell.RowIdKnown
                        ? cell.RowId.ToString()
                        : cell.RowId > 0
                            ? $"{cell.RowId} (INFERRED — recovered by scanning free space, where no cell pointer vouches for the record boundary; deduped on content, not on this id)"
                            : "unknown — the freeblock header overwrote this record's rowid varint; deduped on content, not on rowid",
                }));
        }

        facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            SqliteDeletedRecords.BuildMeasuredDisclosureFields(browser, System.IO.Path.GetFileName(profileDir), outcome, matchedCounts, suppressedAsLive)));

        return facts;
    }

    /// <summary>Chromium `urls` shape: id, url, title, visit_count, typed_count, last_visit_time
    /// NOT NULL, hidden — 7 payload columns, stable across Chromium versions. Real-host capture
    /// against a live Brave `urls` leaf cell (serials [0, 69, 99, 8, 8, 8, 8]) confirms SQLite
    /// writes an explicit serial-type 0 (NULL) placeholder for the INTEGER PRIMARY KEY / rowid-
    /// alias `id` column rather than omitting it — the payload is 7 serial types, not 6.
    /// typed_count is decoded but not surfaced as a fact field (matches the live
    /// <see cref="ReadHistory"/> field set).</summary>
    private static bool LooksLikeChromiumUrlsRow(
        SqliteRecoveredCell cell, out string? url, out string? title, out long? visitCount, out long lastVisitTime)
    {
        url = null; title = null; visitCount = null; lastVisitTime = 0;
        var v = cell.Values;
        if (v.Count != 7)
            return false;
        if (v[0].Kind != SqliteValueKind.Null)
            return false;
        if (v[1].Kind != SqliteValueKind.Text || string.IsNullOrEmpty(v[1].AsText) || v[1].AsText!.Length > 2048)
            return false;
        if (v[2].Kind != SqliteValueKind.Text && v[2].Kind != SqliteValueKind.Null)
            return false;
        if (v[3].Kind != SqliteValueKind.Integer && v[3].Kind != SqliteValueKind.Null)
            return false;
        if (v[4].Kind != SqliteValueKind.Integer && v[4].Kind != SqliteValueKind.Null)
            return false;
        if (v[5].Kind != SqliteValueKind.Integer)
            return false;
        if (v[6].Kind != SqliteValueKind.Integer && v[6].Kind != SqliteValueKind.Null)
            return false;

        if (!Uri.TryCreate(v[1].AsText, UriKind.Absolute, out _))
            return false;

        var candidateTime = v[5].AsInteger;
        if (candidateTime != 0)
        {
            var asDate = BrowserSqliteAcquisition.FromChromeTime(candidateTime);
            var plausibleStart = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
            var plausibleEnd = new DateTimeOffset(2035, 1, 1, 0, 0, 0, TimeSpan.Zero);
            if (asDate is not { } d || d <= plausibleStart || d >= plausibleEnd)
                return false;
        }

        url = v[1].AsText;
        title = v[2].Kind == SqliteValueKind.Text ? v[2].AsText : null;
        visitCount = v[3].Kind == SqliteValueKind.Integer ? v[3].AsInteger : null;
        lastVisitTime = candidateTime;
        return true;
    }

    private static Fact DisclosureFact(string moduleId, string family) =>
        new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser_family"] = family,
                ["statement"] = "Deleted browsing history and private/incognito sessions leave no on-disk " +
                                 "record in the profile stores this collector reads and are generally " +
                                 "unrecoverable without WAL/unallocated-space carving (Lab Mode / AXIOM-class " +
                                 "tooling). Not collected on-scene; flagged rather than silently omitted " +
                                 ".",
            });

}
