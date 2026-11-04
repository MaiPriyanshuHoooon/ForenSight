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
    private const string SubTopSites = "Top Sites";
    private const string SubDisclosure = "Recoverability Disclosure";
    private const string SubDeletedHistory = "Deleted History (Recovered)";
    // Deliberately NOT "(Recovered)": nothing is recovered here. Every row is an inference from a
    // site's ABSENCE from the history database, which is circumstantial — unlike
    // SubDeletedHistory, whose rows are actual deleted records read back out of the store.
    private const string SubResidue = "Sites Missing From History";

    /// <summary>
    /// <see cref="CacheBase"/> is set only where the OS keeps browser cache OUTSIDE the profile
    /// directory (macOS ~/Library/Caches, Linux ~/.cache) — discovered against real Chrome/Brave
    /// installs on this Mac (§7's "cache metadata only" was returning zero facts because
    /// ReadCacheMetadata originally only ever looked under the profile dir; Windows genuinely
    /// keeps Cache nested under User Data\&lt;Profile&gt;\Cache so needs no separate base there).
    /// </summary>
    private readonly record struct ChromiumRoot(string Browser, string Path, bool MultiProfile, string? CacheBase = null);

    // publishLive:false on every sub-artifact below: BrowserArtifactsModule.StampDefaultBrowser rewrites every
    // returned fact afterward, so a live-published pre-stamp copy would double every row (D-DOUBLE-BROWSER).
    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct,
        IReadOnlyList<string>? resolvedHomes = null)
    {
        var facts = new List<Fact>();
        var anyProfile = false;

        var homes = resolvedHomes ?? BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var denials = new BrowserDenials();
        foreach (var (home, browser, profileDir, cacheDir) in DiscoverAllProfilesWithHome(moduleId, context, homes,
                     (h, b, path, ex) => denials.Add(context, moduleId, b, BrowserHomes.NameOf(h), path, ex)))
        {
            anyProfile = true;
            var profileTimer = System.Diagnostics.Stopwatch.StartNew();
            var factsBefore = facts.Count;
            try { await CollectProfileAsync(moduleId, browser, profileDir, cacheDir, scratchDir, facts, context, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException) // one profile must not cost every other profile's facts
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{browser} profile '{System.IO.Path.GetFileName(profileDir)}': skipped the remainder — {ex.GetType().Name}: {ex.Message}");
            }
            BrowserHomes.StampUser(facts, factsBefore, BrowserHomes.NameOf(home));
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Browser timing: {browser} profile '{System.IO.Path.GetFileName(profileDir)}' (every store: History, Downloads, Search Terms, Top Sites, Cookies/Login Data/Favicons etc.{(context.LabMode ? ", residue and deleted-record recovery" : "")}) took {profileTimer.Elapsed.TotalSeconds:0.0}s for {facts.Count - factsBefore:N0} fact(s).");
        }

        facts.AddRange(denials.ToFacts(moduleId, context));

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
        string moduleId, CollectionContext context, IReadOnlyList<string> homes) =>
        DiscoverAllProfilesWithHome(moduleId, context, homes, null).Select(p => (p.Browser, p.ProfileDir, p.CacheDir));

    /// <summary>Same discovery, also yielding the owning home; <paramref name="onDenied"/> receives (home, browser, path, exception) for every permission denial.</summary>
    internal static IEnumerable<(string Home, string Browser, string ProfileDir, string? CacheDir)> DiscoverAllProfilesWithHome(
        string moduleId, CollectionContext context, IReadOnlyList<string> homes,
        Action<string, string, string, Exception>? onDenied)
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
                    profiles = DiscoverProfileDirsReporting(root, onDenied is null ? null : (b, path, ex) => onDenied(home, b, path, ex)).ToList();
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"{root.Browser} profile discovery: skipped root '{root.Path}' — {ex.GetType().Name}: {ex.Message}");
                    if (ex is UnauthorizedAccessException) onDenied?.Invoke(home, root.Browser, root.Path, ex);
                    continue;
                }

                foreach (var p in profiles)
                    yield return (home, p.Browser, p.ProfileDir, p.CacheDir);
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

    private static IEnumerable<(string Browser, string ProfileDir, string? CacheDir)> DiscoverProfileDirs(ChromiumRoot root) =>
        DiscoverProfileDirsReporting(root, null);

    private static IEnumerable<(string Browser, string ProfileDir, string? CacheDir)> DiscoverProfileDirsReporting(ChromiumRoot root, Action<string, string, Exception>? onDenied)
    {
        if (!Directory.Exists(root.Path))
        {
            // Exists() is false for BOTH absent and TCC-denied; only the latter is a finding.
            if (BrowserHomes.ProbeDenied(root.Path) is { } denied)
                onDenied?.Invoke(root.Browser, root.Path, denied);
            yield break;
        }

        if (!root.MultiProfile)
        {
            if (LooksLikeProfile(root.Path))
                yield return (root.Browser, root.Path, root.CacheBase);
            else
            {
                try { _ = Directory.GetFileSystemEntries(root.Path); }
                catch (UnauthorizedAccessException ex) { onDenied?.Invoke(root.Browser, root.Path, ex); }
                catch (IOException) { }
            }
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
            if (ex is UnauthorizedAccessException) onDenied?.Invoke(root.Browser, root.Path, ex);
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
                   historyPath, scratchDir, moduleId, SubHistory, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (historyConn is not null)
            {
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubHistory,
                    () => Task.FromResult(ReadHistory(historyConn, moduleId, browser, profileDir)), ct, publishLive: false);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDownloads,
                    () => Task.FromResult(ReadDownloads(historyConn, moduleId, browser, profileDir, ct)), ct, publishLive: false);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSearchTerms,
                    () => Task.FromResult(ReadSearchTerms(historyConn, moduleId, browser, profileDir, ct)), ct, publishLive: false);

                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubTopSites,
                    () => ReadTopSitesAsync(historyConn, moduleId, browser, profileDir, scratchDir, context, ct), ct, publishLive: false);

                if (context.LabMode)
                    await SubArtifactRunner.RunAsync(moduleId, context, facts, SubResidue,
                        () => ReadHistoryResidueAsync(historyConn, moduleId, browser, profileDir, scratchDir, context, ct), ct, publishLive: false);

                if (context.LabMode)
                    await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDeletedHistory,
                        () => Task.FromResult(ReadDeletedHistory(historyConn, moduleId, browser, profileDir, historyPath, context.Footprint, ct)), ct, publishLive: false);
            }
            else if (context.LabMode)
            {
                facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields(browser, System.IO.Path.GetFileName(profileDir),
                        $"'{System.IO.Path.GetFileName(historyPath)}' could not be opened (see the footprint log for the acquisition failure)")));
            }
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubBookmarks,
            () => Task.FromResult(ReadBookmarks(moduleId, browser, profileDir)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubExtensions,
            () => Task.FromResult(ReadExtensions(moduleId, browser, profileDir)), ct, publishLive: false);

        // Cookies live under Network/Cookies since Chrome ~96; fall back to the legacy path.
        var cookiesPath = System.IO.Path.Combine(profileDir, "Network", "Cookies");
        if (!File.Exists(cookiesPath))
            cookiesPath = System.IO.Path.Combine(profileDir, "Cookies");
        using (var cookiesConn = await BrowserSqliteAcquisition.OpenAsync(
                   cookiesPath, scratchDir, moduleId, SubCookies, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (cookiesConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCookies,
                    () => Task.FromResult(ReadCookies(cookiesConn, moduleId, browser, profileDir)), ct, publishLive: false);
        }

        using (var webDataConn = await BrowserSqliteAcquisition.OpenAsync(
                   System.IO.Path.Combine(profileDir, "Web Data"), scratchDir, moduleId, SubAutofill, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (webDataConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubAutofill,
                    () => Task.FromResult(ReadAutofill(webDataConn, moduleId, browser, profileDir, ct)), ct, publishLive: false);
        }

        using (var loginConn = await BrowserSqliteAcquisition.OpenAsync(
                   System.IO.Path.Combine(profileDir, "Login Data"), scratchDir, moduleId, SubLogins, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (loginConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubLogins,
                    () => Task.FromResult(ReadLogins(loginConn, moduleId, browser, profileDir, ct)), ct, publishLive: false);
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSessions,
            () => Task.FromResult(ReadSessionMetadata(moduleId, browser, profileDir)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCache,
            () => Task.FromResult(ReadCacheMetadata(moduleId, browser, profileDir, cacheDir)), ct, publishLive: false);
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

    private static IReadOnlyList<Fact> ReadDownloads(SqliteConnection conn, string moduleId, string browser, string profileDir, CancellationToken ct)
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
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
            // Older/newer schema without this exact column set — skip this sub-artifact only.
        }
        return facts;
    }

    // Chrome writes one keyword_search_terms row per RESULT URL, so re-running the same search — or just
    // paging it — emits the same term many times with a different tracking-parameter URL each time. One
    // row per term, first URL shown, the rest carried in `other_urls` for the report's expand-row.
    private const int OtherUrlCap = 50;

    private static IReadOnlyList<Fact> ReadSearchTerms(SqliteConnection conn, string moduleId, string browser, string profileDir, CancellationToken ct)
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
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
            // A schema variant without urls.last_visit_time must cost the TIMESTAMP, not every
            // search term in the profile — dropping the whole sub-artifact over one missing column
            // is indistinguishable from "this user never searched".
            rows.Clear();
            using var fallback = conn.CreateCommand();
            fallback.CommandText = $"SELECT kst.term, u.url FROM keyword_search_terms kst JOIN urls u ON u.id = kst.url_id ORDER BY u.id LIMIT {RowCap};";
            try
            {
                using var reader = fallback.ExecuteReader();
                while (reader.Read())
                    rows.Add((reader.IsDBNull(0) ? "" : reader.GetString(0),
                              reader.IsDBNull(1) ? null : reader.GetString(1),
                              null));
            }
            catch (SqliteException inner) when (!ct.IsCancellationRequested && inner.SqliteErrorCode is not (9 or 23))
            {
                return facts;
            }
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

    // ---- Top Sites --------------------------------------------------------------------------
    /// <summary>
    /// The most-visited sites Chromium itself ranks, so the report shows the same "where did this
    /// person actually spend their time" shortlist Safari already had.
    ///
    /// Verified against real Chrome and Brave profiles on this host: the modern `Top Sites` DB holds
    /// ONLY <c>top_sites(url, url_rank, title[, redirects])</c>. It carries NO visit counts, NO
    /// timestamps, and — despite widely-copied guidance to the contrary — NO thumbnail blobs; the
    /// old <c>thumbnails(thumbnail, boring_score, ...)</c> table was removed from Chromium years ago
    /// and does not exist in either profile here. Visit/typed counts and last-visit times are
    /// therefore JOINED from the History DB's `urls` table, which is where they actually live.
    ///
    /// When the ranked table is missing or empty the ranking is derived from History directly
    /// (top <see cref="TopSitesCap"/> by visit_count), and the row says which of the two it was.
    /// </summary>
    private const int TopSitesCap = 20;

    private static async Task<IReadOnlyList<Fact>> ReadTopSitesAsync(
        SqliteConnection historyConn, string moduleId, string browser, string profileDir,
        string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var ranked = new List<(string Url, long Rank, string? Title)>();
        using (var topConn = await BrowserSqliteAcquisition.OpenAsync(
                   System.IO.Path.Combine(profileDir, "Top Sites"), scratchDir, moduleId, SubTopSites, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (topConn is not null)
            {
                using var cmd = topConn.CreateCommand();
                cmd.CommandText = $"SELECT url, url_rank, title FROM top_sites ORDER BY url_rank LIMIT {TopSitesCap};";
                try
                {
                    using var reader = cmd.ExecuteReader();
                    while (reader.Read())
                        if (!reader.IsDBNull(0))
                            ranked.Add((reader.GetString(0),
                                        reader.IsDBNull(1) ? 0 : reader.GetInt64(1),
                                        reader.IsDBNull(2) ? null : reader.GetString(2)));
                }
                catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
                {
                    // Schema older/newer than top_sites(url, url_rank, title) — fall through to History.
                }
            }
        }

        if (ranked.Count == 0)
        {
            using var cmd = historyConn.CreateCommand();
            cmd.CommandText = $"SELECT url, title FROM urls ORDER BY visit_count DESC LIMIT {TopSitesCap};";
            using var reader = cmd.ExecuteReader();
            long rank = 0;
            while (reader.Read())
                if (!reader.IsDBNull(0))
                    ranked.Add((reader.GetString(0), rank++, reader.IsDBNull(1) ? null : reader.GetString(1)));
        }

        // One lookup for the whole shortlist rather than a query per row.
        var stats = new Dictionary<string, (long Visits, long Typed, DateTimeOffset? Last)>(StringComparer.Ordinal);
        if (ranked.Count > 0)
        {
            using var cmd = historyConn.CreateCommand();
            var names = new List<string>();
            for (var i = 0; i < ranked.Count; i++)
            {
                names.Add($"$u{i}");
                cmd.Parameters.AddWithValue($"$u{i}", ranked[i].Url);
            }
            cmd.CommandText = $"SELECT url, visit_count, typed_count, last_visit_time FROM urls WHERE url IN ({string.Join(",", names)});";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                stats[reader.GetString(0)] = (
                    reader.IsDBNull(1) ? 0 : reader.GetInt64(1),
                    reader.IsDBNull(2) ? 0 : reader.GetInt64(2),
                    BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(3) ? null : reader.GetInt64(3)));
        }

        var facts = new List<Fact>();
        foreach (var (url, rank, title) in ranked)
        {
            stats.TryGetValue(url, out var stat);
            facts.Add(new Fact(moduleId, SubTopSites, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["rank"] = (rank + 1).ToString(),
                    ["url"] = url,
                    ["title"] = title,
                    ["site_category"] = BrowserSemantics.SiteCategory(SafeHost(url)),
                    ["visit_count"] = stats.ContainsKey(url) ? stat.Visits.ToString() : null,
                    ["typed_count"] = stats.ContainsKey(url) ? stat.Typed.ToString() : null,
                    ["last_visit_utc"] = stat.Last?.ToString("O"),
                }));
        }
        return facts;
    }

    private static string? SafeHost(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : null;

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

    private static IReadOnlyList<Fact> ReadAutofill(SqliteConnection conn, string moduleId, string browser, string profileDir, CancellationToken ct)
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
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadLogins(SqliteConnection conn, string moduleId, string browser, string profileDir, CancellationToken ct)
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
                        // The username is stored in PLAINTEXT in this table — no decryption, no
                        // keychain/DPAPI call. It is the account identifier an examiner needs to tie
                        // a site to a person, so the real string is emitted; only the password blob
                        // stays a presence flag. Disclosed in the footprint, not silently widened.
                        ["username_value"] = reader.IsDBNull(1) || reader.GetString(1).Length == 0
                            ? "[empty]"
                            : reader.GetString(1),
                        ["date_created_utc"] = BrowserSqliteAcquisition.FromChromeTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                        ["password_blob_present"] = (!reader.IsDBNull(3) && reader.GetInt64(3) > 0).ToString(),
                    }));
            }
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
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
    /// <summary>
    /// Installed extensions, merged from the two places Chromium splits the information across.
    ///
    /// "Secure Preferences" alone is not enough: on a real Brave profile here, 34 of its
    /// extensions.settings entries exist but 22 carry only an `active_permissions` or `allowlist`
    /// fragment — no manifest and no state — so a prefs-only reader shows a bare id with a blank
    /// name and a blank state. The authoritative name/version live in the ON-DISK manifest at
    /// Extensions/&lt;id&gt;/&lt;version&gt;/manifest.json, which this now reads as the primary source and
    /// falls back to prefs for.
    ///
    /// Manifest names are frequently the i18n placeholder "__MSG_extName__" rather than a literal
    /// (3 of 11 on-disk extensions here), which must be resolved against
    /// _locales/&lt;default_locale&gt;/messages.json — otherwise the report shows the placeholder.
    /// </summary>
    private static IReadOnlyList<Fact> ReadExtensions(string moduleId, string browser, string profileDir)
    {
        var onDisk = ReadExtensionManifests(profileDir);
        var prefs = ReadExtensionPreferences(profileDir);

        var facts = new List<Fact>();
        foreach (var id in onDisk.Keys.Concat(prefs.Keys).Distinct(StringComparer.Ordinal).Take(RowCap))
        {
            onDisk.TryGetValue(id, out var disk);
            prefs.TryGetValue(id, out var pref);
            facts.Add(new Fact(moduleId, SubExtensions, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["extension_id"] = id,
                    ["name"] = disk.Name ?? pref.Name ?? "[name not recorded]",
                    ["version"] = disk.Version ?? pref.Version,
                    ["state"] = StateLabel(pref.State, onDisk.ContainsKey(id)),
                    ["from_webstore"] = pref.FromWebstore,
                    ["description"] = disk.Description,
                    ["installed_on_disk"] = (disk.Name is not null || disk.Version is not null).ToString(),
                }));
        }
        return facts;
    }

    private readonly record struct ExtensionDiskInfo(string? Name, string? Version, string? Description);
    private readonly record struct ExtensionPrefInfo(string? Name, string? Version, int? State, string? FromWebstore);

    /// <summary>
    /// Chromium's Extension::State enum. A missing state is NOT the same as disabled — it means the
    /// profile holds only a settings fragment for this id (a permission or allow-list record left
    /// behind), which is itself worth stating rather than leaving the column blank.
    /// </summary>
    private static string StateLabel(int? state, bool installedOnDisk) => state switch
    {
        0 => "Disabled",
        1 => "Enabled",
        2 => "Uninstalled (external)",
        3 => "Enabled (component)",
        null when installedOnDisk =>
            "Not recorded — the extension is installed on disk, but this profile stores no enable/disable flag for it",
        null =>
            "Not installed — this profile holds only a leftover settings fragment for this id (a permission or " +
            "allow-list record), with no extension files on disk",
        _ => $"Unrecognised state code {state}",
    };

    private static Dictionary<string, ExtensionPrefInfo> ReadExtensionPreferences(string profileDir)
    {
        var result = new Dictionary<string, ExtensionPrefInfo>(StringComparer.Ordinal);

        // Chrome writes per-extension settings into "Secure Preferences"; older/rarer profiles keep
        // them in "Preferences".
        var path = System.IO.Path.Combine(profileDir, "Secure Preferences");
        if (!File.Exists(path))
            path = System.IO.Path.Combine(profileDir, "Preferences");
        if (!File.Exists(path))
            return result;

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var doc = JsonDocument.Parse(stream);
            if (!doc.RootElement.TryGetProperty("extensions", out var extensions) ||
                !extensions.TryGetProperty("settings", out var settings) ||
                settings.ValueKind != JsonValueKind.Object)
                return result;

            foreach (var entry in settings.EnumerateObject())
            {
                if (entry.Value.ValueKind != JsonValueKind.Object)
                    continue;
                var manifest = entry.Value.TryGetProperty("manifest", out var m) && m.ValueKind == JsonValueKind.Object
                    ? m
                    : (JsonElement?)null;
                int? state = entry.Value.TryGetProperty("state", out var st) && st.TryGetInt32(out var code) ? code : null;
                result[entry.Name] = new ExtensionPrefInfo(
                    manifest is { } man ? JsonHelpers.GetString(man, "name") : null,
                    manifest is { } man2 ? JsonHelpers.GetString(man2, "version") : null,
                    state,
                    JsonHelpers.GetBool(entry.Value, "from_webstore")?.ToString());
            }
        }
        catch (JsonException) { /* malformed target JSON — degrade to the on-disk manifests alone */ }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        return result;
    }

    private static Dictionary<string, ExtensionDiskInfo> ReadExtensionManifests(string profileDir)
    {
        var result = new Dictionary<string, ExtensionDiskInfo>(StringComparer.Ordinal);
        var root = System.IO.Path.Combine(profileDir, "Extensions");
        if (!Directory.Exists(root))
            return result;

        IEnumerable<string> idDirs;
        try { idDirs = Directory.EnumerateDirectories(root).Take(RowCap); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return result; }

        foreach (var idDir in idDirs)
        {
            var id = System.IO.Path.GetFileName(idDir);
            if (id == "Temp")
                continue;

            string? versionDir;
            try { versionDir = Directory.EnumerateDirectories(idDir).OrderBy(d => d, StringComparer.Ordinal).LastOrDefault(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            if (versionDir is null)
                continue;

            var manifestPath = System.IO.Path.Combine(versionDir, "manifest.json");
            if (!File.Exists(manifestPath))
                continue;

            try
            {
                using var stream = new FileStream(manifestPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var doc = JsonDocument.Parse(stream);
                var rootEl = doc.RootElement;
                var locale = JsonHelpers.GetString(rootEl, "default_locale");
                result[id] = new ExtensionDiskInfo(
                    ResolveI18n(JsonHelpers.GetString(rootEl, "name"), versionDir, locale),
                    JsonHelpers.GetString(rootEl, "version"),
                    ResolveI18n(JsonHelpers.GetString(rootEl, "description"), versionDir, locale));
            }
            catch (JsonException) { }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return result;
    }

    /// <summary>
    /// Turns "__MSG_extName__" into the real string from _locales/&lt;locale&gt;/messages.json, whose
    /// shape is { "extName": { "message": "..." } }. Tries the manifest's declared default_locale
    /// first, then "en" and "en_US", since a manifest may name a locale whose folder is absent.
    /// Returns the input unchanged when it is not a placeholder or cannot be resolved — a visible
    /// "__MSG_..." is more honest than a silently blanked name.
    /// </summary>
    private static string? ResolveI18n(string? value, string versionDir, string? defaultLocale)
    {
        if (value is null || !value.StartsWith("__MSG_", StringComparison.Ordinal) || !value.EndsWith("__", StringComparison.Ordinal))
            return value;

        var key = value[6..^2];
        if (key.Length == 0)
            return value;

        foreach (var locale in new[] { defaultLocale, "en", "en_US" })
        {
            if (string.IsNullOrEmpty(locale))
                continue;
            var messages = System.IO.Path.Combine(versionDir, "_locales", locale, "messages.json");
            if (!File.Exists(messages))
                continue;
            try
            {
                using var stream = new FileStream(messages, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var doc = JsonDocument.Parse(stream);
                // Message keys are case-insensitive in the extension i18n system.
                foreach (var entry in doc.RootElement.EnumerateObject())
                {
                    if (!string.Equals(entry.Name, key, StringComparison.OrdinalIgnoreCase))
                        continue;
                    var message = JsonHelpers.GetString(entry.Value, "message");
                    if (!string.IsNullOrEmpty(message))
                        return message;
                }
            }
            catch (JsonException) { }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        return value;
    }

    // ---- Sessions/open tabs — directory metadata only (SNSS command parsing deferred) --------
    /// <summary>
    /// The tabs that were actually open, parsed out of the profile's SNSS session files (see
    /// <see cref="SnssSessionParser"/>) — title, URL, which window it sat in, its position in that
    /// window, whether it was the frontmost tab, and when it was last active.
    ///
    /// This replaces the previous file-level listing (which session files exist, how big they are),
    /// which told an examiner nothing about what the suspect had on screen. Every Session_* file in
    /// the directory is parsed, not just the newest, so prior sessions are recovered too — each row
    /// names the file it came from. `Tabs_*` files use the tab-restore service's different command
    /// numbering and are counted in a disclosure rather than parsed with the wrong table.
    /// </summary>
    private static IReadOnlyList<Fact> ReadSessionMetadata(string moduleId, string browser, string profileDir)
    {
        var sessionsDir = System.IO.Path.Combine(profileDir, "Sessions");
        if (!Directory.Exists(sessionsDir))
            return Array.Empty<Fact>();

        List<string> files;
        try { files = Directory.EnumerateFiles(sessionsDir).Take(RowCap).ToList(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<Fact>(); }

        var facts = new List<Fact>();
        var unparsed = 0;
        foreach (var file in files)
        {
            var name = System.IO.Path.GetFileName(file);
            if (!name.StartsWith("Session_", StringComparison.Ordinal))
            {
                unparsed++;
                continue;
            }

            DateTime fileWritten;
            try { fileWritten = new FileInfo(file).LastWriteTimeUtc; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

            var tabs = SnssSessionParser.Parse(file);
            if (tabs.Count == 0)
            {
                unparsed++;
                continue;
            }

            foreach (var tab in tabs)
            {
                facts.Add(new Fact(moduleId, SubSessions, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = browser,
                        ["profile"] = System.IO.Path.GetFileName(profileDir),
                        ["title"] = tab.Title,
                        ["url"] = tab.Url,
                        ["window_group"] = $"window {tab.WindowId}",
                        ["tab_index"] = tab.TabIndex?.ToString(),
                        ["is_active"] = tab.IsActive.ToString(),
                        ["site_category"] = BrowserSemantics.SiteCategory(tab.Url is null ? null : SafeHost(tab.Url)),
                        ["last_accessed_utc"] = tab.LastActive?.ToString("O"),
                        ["session_file"] = name,
                        ["session_file_written_utc"] = fileWritten.ToString("O"),
                    }));
                if (facts.Count >= RowCap)
                    return facts;
            }
        }

        if (unparsed > 0)
            facts.Add(new Fact(moduleId, SubSessions, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["title"] = "[session files not parsed]",
                    ["disclosure"] = $"{unparsed} saved session file(s) for this profile yielded no tabs. Some hold " +
                                     "recently-closed tabs in a format this report does not cover, and are skipped " +
                                     "rather than reported inaccurately. A session file can also be legitimately " +
                                     "empty when the browser had just started a new session. Recorded rather than " +
                                     "omitted from the report.",
                }));

        return facts;
    }

    /// <summary>
    /// What the browser cache says the suspect actually FETCHED — the cached request URLs, grouped
    /// by domain, with the document/image/media entries in each called out.
    ///
    /// This used to emit one row of directory statistics (entry count, total bytes), which told an
    /// examiner nothing they could act on. Each Simple Cache entry file carries its request URL in
    /// plaintext in its header (see <see cref="SimpleCacheKey"/>), so the domains are readable for
    /// the cost of a 20-byte header read per entry. Response BODIES are still never read or carved
    /// on-scene — the classification is by URL extension only, and is labelled as such.
    /// </summary>
    private const int CacheDomainCap = 500;

    private static IReadOnlyList<Fact> ReadCacheMetadata(string moduleId, string browser, string profileDir, string? externalCacheDir)
    {
        // externalCacheDir (when set) is the profile-named directory under the OS's real cache
        // root (macOS ~/Library/Caches/<vendor>/<product>/Default, Linux ~/.cache/...) — the
        // SAME shape as profileDir, just rooted differently. Chrome nests actual cache entries
        // one or two levels under THAT: <base>/Cache/Cache_Data/<entries> (Simple Cache, current
        // format) or <base>/Cache/<entries> (older block-file format).
        var bases = new[] { externalCacheDir, profileDir }.Where(b => b is not null).Cast<string>();
        var candidates = bases.SelectMany(b => new[]
        {
            System.IO.Path.Combine(b, "Cache", "Cache_Data"),
            System.IO.Path.Combine(b, "Cache"),
        });
        var cacheDir = candidates.FirstOrDefault(Directory.Exists);
        if (cacheDir is null)
            return Array.Empty<Fact>();

        // A real Simple Cache directory routinely holds tens of thousands of entries (58,422 in the
        // Brave profile on this host) — cap the walk so this stays a Live Triage "minutes not hours"
        // stat. Beyond the cap the aggregate is an honest sample, not a full count, and says so.
        var domains = new Dictionary<string, CacheDomainStat>(StringComparer.OrdinalIgnoreCase);
        long entryCount = 0, totalSize = 0, unreadableKeys = 0;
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

                long length;
                DateTime written;
                try
                {
                    var info = new FileInfo(file);
                    length = info.Length;
                    written = info.LastWriteTimeUtc;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }

                totalSize += length;
                if (written > mostRecent)
                    mostRecent = written;

                var url = SimpleCacheKey.ReadUrl(file);
                var host = url is null ? null : SafeHost(url);
                if (host is null)
                {
                    // Block-file-format cache, an index/journal file, or a key that is not a URL.
                    unreadableKeys++;
                    continue;
                }

                if (!domains.TryGetValue(host, out var stat))
                {
                    if (domains.Count >= CacheDomainCap)
                        continue;
                    stat = new CacheDomainStat();
                    domains[host] = stat;
                }
                stat.Entries++;
                stat.Bytes += length;
                if (written > stat.MostRecent)
                    stat.MostRecent = written;
                switch (BrowserSemantics.UrlContentKind(url))
                {
                    case "Document": stat.Documents++; break;
                    case "Image": stat.Images++; break;
                    case "Media": stat.Media++; break;
                    case "Archive or installer": stat.Archives++; break;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Array.Empty<Fact>();
        }

        if (entryCount == 0)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var (host, stat) in domains.OrderByDescending(d => d.Value.Entries))
        {
            facts.Add(new Fact(moduleId, SubCache, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = browser,
                    ["profile"] = System.IO.Path.GetFileName(profileDir),
                    ["domain"] = host,
                    ["site_category"] = BrowserSemantics.SiteCategory(host),
                    ["cached_entries"] = stat.Entries.ToString(),
                    ["documents"] = stat.Documents.ToString(),
                    ["images"] = stat.Images.ToString(),
                    ["media"] = stat.Media.ToString(),
                    ["archives"] = stat.Archives.ToString(),
                    ["size_bytes"] = stat.Bytes.ToString(),
                    ["most_recent_write_utc"] = stat.MostRecent == DateTime.MinValue ? null : stat.MostRecent.ToString("O"),
                }));
        }

        facts.Add(new Fact(moduleId, SubCache, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser"] = browser,
                ["profile"] = System.IO.Path.GetFileName(profileDir),
                ["domain"] = "[cache summary]",
                ["cached_entries"] = sampled ? $"{entryCount}+ (sampled)" : entryCount.ToString(),
                ["size_bytes"] = sampled ? $"{totalSize}+ (sampled)" : totalSize.ToString(),
                ["most_recent_write_utc"] = mostRecent == DateTime.MinValue ? null : mostRecent.ToString("O"),
                ["disclosure"] =
                    $"{domains.Count} distinct sites identified from {entryCount - unreadableKeys} stored items; " +
                    $"{unreadableKeys} further items carried no readable web address and could not be attributed to " +
                    "a site. " +
                    (sampled
                        ? $"Examination STOPPED at {RowCap} items — this profile holds more, so every count here is a " +
                          "sample, not a total. "
                        : "") +
                    (domains.Count >= CacheDomainCap
                        ? $"The site list also reached its {CacheDomainCap}-site limit; items for sites beyond that were " +
                          "counted in the summary but not listed individually. "
                        : "") +
                    "Document, image and media counts are based on the web address only, so an item served from an " +
                    "address without a file extension is not counted here. Recorded rather than omitted from the report.",
            }));
        return facts;
    }

    private sealed class CacheDomainStat
    {
        public long Entries, Bytes, Documents, Images, Media, Archives;
        public DateTime MostRecent = DateTime.MinValue;
    }

    // ---- Browsing not in history (Lab Mode) ---------------------------------------------------
    /// <summary>
    /// Browsing the history database no longer contains, recovered from the OTHER stores the
    /// browser keeps alongside it.
    ///
    /// Why this exists: clearing browsing history removes rows from the history database, but the
    /// browser also records the same sites in its icon store, its most-visited list and its
    /// address-bar shortcuts, and those are not always cleared with it. Measured on a real host: one
    /// Chrome profile whose history held only 20 addresses still had icon-store records for banking
    /// and share-trading sites appearing nowhere in its history, and a Brave profile had 45 such.
    ///
    /// It also covers the case that defeats record-level recovery entirely — every browser store on
    /// that host erases deleted data as it removes it, so nothing survives inside the history file
    /// itself, yet these sibling stores still hold the evidence.
    ///
    /// A site is reported only when its HOST appears nowhere in the history database. Matching on
    /// the full address instead would flag ordinary rewrites of the same page (tracking parameters
    /// differ between the two stores), which on the measured host would have produced 357 false
    /// positives in one profile and 0 real ones.
    /// </summary>
    private static async Task<IReadOnlyList<Fact>> ReadHistoryResidueAsync(
        SqliteConnection historyConn, string moduleId, string browser, string profileDir,
        string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var liveHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var cmd = historyConn.CreateCommand())
        {
            cmd.CommandText = "SELECT url FROM urls;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                if (!reader.IsDBNull(0) && SafeHost(reader.GetString(0)) is { } host)
                    liveHosts.Add(host);
        }

        // Column 2 is a per-source timestamp where the store keeps one. The icon store's
        // last_updated is when the browser last fetched that site's icon, which happens on a visit,
        // so it dates the last visit to the site rather than merely proving one happened. Both were
        // confirmed to hold real dates on a real host. Top Sites keeps no timestamp at all, which
        // the row states rather than leaving the reader to wonder.
        var sources = new (string File, string Query, string Source)[]
        {
            ("Favicons",
             $"""
              SELECT im.page_url, NULL, MAX(MAX(COALESCE(fb.last_updated, 0)), MAX(COALESCE(fb.last_requested, 0)))
              FROM icon_mapping im JOIN favicon_bitmaps fb ON fb.icon_id = im.icon_id
              GROUP BY im.page_url LIMIT {RowCap};
              """,
             "site icon store"),
            ("Top Sites", "SELECT url, title, NULL FROM top_sites;", "most-visited list"),
            ("Shortcuts", $"SELECT url, text, last_access_time FROM omni_box_shortcuts LIMIT {RowCap};", "address-bar shortcuts"),
        };

        var byHost = new Dictionary<string, ResidueHost>(StringComparer.OrdinalIgnoreCase);
        foreach (var (file, query, source) in sources)
        {
            ct.ThrowIfCancellationRequested();
            using var conn = await BrowserSqliteAcquisition.OpenAsync(
                System.IO.Path.Combine(profileDir, file), scratchDir, moduleId, SubResidue, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
            if (conn is null)
                continue;

            using var cmd = conn.CreateCommand();
            cmd.CommandText = query;
            SqliteDataReader reader;
            try { reader = cmd.ExecuteReader(); }
            catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23)) { continue; } // schema variant without this table — skip this source only

            using (reader)
            {
                while (reader.Read())
                {
                    if (reader.IsDBNull(0))
                        continue;
                    var url = reader.GetString(0);
                    var host = SafeHost(url);
                    if (host is null || liveHosts.Contains(host) || IsNotARealSite(host))
                        continue;

                    if (!byHost.TryGetValue(host, out var entry))
                    {
                        if (byHost.Count >= RowCap)
                            break;
                        byHost[host] = entry = new ResidueHost();
                    }
                    entry.Urls.Add(url);
                    entry.Sources.Add(source);
                    if (!reader.IsDBNull(1) && reader.GetValue(1)?.ToString() is { Length: > 0 } typed)
                        entry.TypedText.Add(typed);

                    var seenAt = reader.FieldCount > 2 && !reader.IsDBNull(2)
                        ? BrowserSqliteAcquisition.FromChromeTime(reader.GetInt64(2))
                        : null;
                    if (seenAt is not null && (entry.LastSeen is null || seenAt > entry.LastSeen))
                        entry.LastSeen = seenAt;
                }
            }
        }

        return byHost.OrderByDescending(h => h.Value.Urls.Count).Select(pair => new Fact(
            moduleId, SubResidue, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser"] = browser,
                ["profile"] = System.IO.Path.GetFileName(profileDir),
                ["host"] = pair.Key,
                ["site_category"] = BrowserSemantics.SiteCategory(pair.Key),
                ["page_count"] = pair.Value.Urls.Count.ToString(),
                ["last_seen_utc"] = pair.Value.LastSeen?.ToString("O"),
                ["timestamp_note"] = pair.Value.LastSeen is null
                    ? "No date is available for this site — the record it was recovered from does not carry one."
                    : "This is when the browser last recorded activity for this site outside its history, which " +
                      "dates the visit but is not the visit time itself.",
                ["url"] = pair.Value.Urls.First(),
                ["other_urls"] = pair.Value.Urls.Count > 1
                    ? string.Join("\n", pair.Value.Urls.Skip(1).Take(OtherUrlCap))
                    : null,
                ["typed_text"] = pair.Value.TypedText.Count > 0 ? string.Join(", ", pair.Value.TypedText.Take(20)) : null,
                ["recovered_from"] = string.Join(", ", pair.Value.Sources),
                ["statement"] = "This site is recorded elsewhere in the browser's own data but does NOT appear " +
                                "in its browsing history, which is consistent with the history having been cleared " +
                                "while this record was left behind. It is not proof of deletion on its own — a site " +
                                "can also be recorded here without ever having had a history entry. Recorded rather " +
                                "than omitted from the report.",
            })).ToList();
    }

    private sealed class ResidueHost
    {
        public readonly HashSet<string> Urls = new(StringComparer.Ordinal);
        public readonly SortedSet<string> Sources = new(StringComparer.Ordinal);
        public readonly SortedSet<string> TypedText = new(StringComparer.OrdinalIgnoreCase);
        public DateTimeOffset? LastSeen;
    }

    /// <summary>
    /// Hosts that are browser bookkeeping rather than a site anyone visited. Brave fills its icon
    /// store with "&lt;uuid&gt;.invalid" placeholder mappings — 34 of the first 64 rows this collector
    /// produced on a real host were those, i.e. more than half the output was noise. `.invalid` is
    /// reserved by RFC 2606 and can never resolve, so nothing real is lost by dropping it.
    /// </summary>
    private static bool IsNotARealSite(string host) =>
        host.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase) ||
        host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase);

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
        var scanTimer = System.Diagnostics.Stopwatch.StartNew();
        var outcome = SqliteDeletedRecords.Scan(historyPath, ct);
        SqliteDeletedRecords.RecordScanTiming(footprint, moduleId, SubDeletedHistory, browser, System.IO.Path.GetFileName(profileDir), outcome, scanTimer.Elapsed);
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
                ["statement"] = "Deleted browsing history and private-browsing sessions cannot be recovered from this " +
                                 "store. This limitation is recorded here rather than omitted from the report.",
            });

}
