using System.Text.Json;
using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Firefox sub-collector for Browser Artifacts (docs/gateways/browser-artifacts.md §"Firefox").
/// profiles.ini discovery → places.sqlite (history/downloads/bookmarks), cookies.sqlite
/// (metadata), formhistory.sqlite (metadata), extensions.json, sessionstore.jsonlz4 (Mozilla
/// LZ4 — decoded in-process via <see cref="MozLz4"/>, no new NuGet dependency). Cross-platform
/// like the Chromium collector: only the profiles.ini root differs by OS.
/// </summary>
internal static class FirefoxBrowserCollector
{
    private const int RowCap = 10_000;
    private const int DownloadVisitType = 7; // moz_historyvisits.visit_type == TRANSITION_DOWNLOAD

    private const string SubHistory = "Browsing History";
    private const string SubDownloads = "Downloads";
    private const string SubBookmarks = "Bookmarks";
    private const string SubCookies = "Cookies (Metadata)";
    private const string SubFormHistory = "Autofill (Metadata)";
    private const string SubExtensions = "Extensions";
    private const string SubSessions = "Open Tabs / Sessions";
    private const string SubDisclosure = "Recoverability Disclosure";
    private const string SubDeletedHistory = "Deleted History (Recovered)";

    // publishLive:false on every sub-artifact below: BrowserArtifactsModule.StampDefaultBrowser rewrites every
    // returned fact afterward, so a live-published pre-stamp copy would double every row (D-DOUBLE-BROWSER).
    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var anyProfile = false;

        foreach (var home in homes)
        {
            foreach (var root in FirefoxRoots(context.HostOs, home))
            foreach (var profileDir in DiscoverProfileDirs(root, moduleId, context.Footprint))
            {
                anyProfile = true;
                await CollectProfileAsync(moduleId, profileDir, scratchDir, facts, context, ct);
            }
        }

        if (!context.LabMode && anyProfile)
            facts.Add(DisclosureFact(moduleId));

        return facts;
    }

    // ---- Profile discovery (gateway §4 — profiles.ini) --------------------------------------
    /// <summary>All Firefox profile roots for one home. Linux needs more than the classic
    /// ~/.mozilla: Ubuntu ships Firefox as a SNAP and Flatpak is the other mainstream desktop
    /// format, and neither writes to ~/.mozilla at all — on those hosts the classic path alone
    /// returns nothing, which is indistinguishable from "this user never browsed".</summary>
    private static IEnumerable<string> FirefoxRoots(HostOs os, string home)
    {
        switch (os)
        {
            case HostOs.Windows:
                yield return Path.Combine(home, "AppData", "Roaming", "Mozilla", "Firefox");
                break;
            case HostOs.MacOS:
                yield return Path.Combine(home, "Library", "Application Support", "Firefox");
                break;
            case HostOs.Linux:
                yield return Path.Combine(home, ".mozilla", "firefox");
                yield return Path.Combine(home, "snap", "firefox", "common", ".mozilla", "firefox");
                yield return Path.Combine(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox");
                break;
        }
    }

    private static IEnumerable<string> DiscoverProfileDirs(string firefoxRoot, string moduleId, FootprintLog footprint)
    {
        var iniPath = Path.Combine(firefoxRoot, "profiles.ini");
        if (!File.Exists(iniPath))
            yield break;

        string[] lines;
        try { lines = File.ReadAllLines(iniPath); }
        catch (IOException) { yield break; }
        catch (UnauthorizedAccessException) { yield break; }

        // profiles.ini is suspect-controlled data (§0.2 untrusted input), not our own state. A
        // planted "IsRelative=0" absolute Path=, or a relative Path= containing "../", would
        // otherwise let the ini point discovery at ANY readable directory (/etc, another user's
        // profile) — which the report would then misattribute as "the current user's Firefox
        // profile" and which quietly bypasses the elevation split. Every resolved candidate must
        // stay under firefoxRoot; anything that escapes it is rejected and logged, never followed.
        var normalizedRoot = Path.GetFullPath(firefoxRoot);
        var rootPrefix = normalizedRoot.EndsWith(Path.DirectorySeparatorChar)
            ? normalizedRoot
            : normalizedRoot + Path.DirectorySeparatorChar;

        var inProfileSection = false;
        string? path = null;
        var isRelative = true;

        foreach (var raw in lines.Append("[__end__]"))
        {
            var line = raw.Trim();
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                if (inProfileSection && path is not null)
                {
                    var candidate = isRelative ? Path.Combine(firefoxRoot, path) : path;
                    string? fullPath;
                    try { fullPath = Path.GetFullPath(candidate); }
                    catch (ArgumentException) { fullPath = null; } // malformed Path= value

                    var inTree = fullPath is not null &&
                        (fullPath == normalizedRoot || fullPath.StartsWith(rootPrefix, StringComparison.Ordinal));

                    if (inTree)
                    {
                        if (Directory.Exists(fullPath))
                            yield return fullPath!;
                    }
                    else
                    {
                        footprint.Record(FootprintKind.Other, moduleId,
                            $"Firefox profile discovery: rejected profiles.ini Path '{path}' — resolves outside " +
                            $"'{firefoxRoot}' (possible path-traversal / profile-provenance spoof), not followed.");
                    }
                }
                inProfileSection = line.StartsWith("[Profile", StringComparison.Ordinal);
                path = null;
                isRelative = true;
                continue;
            }

            if (!inProfileSection)
                continue;

            var eq = line.IndexOf('=');
            if (eq < 0)
                continue;
            var key = line[..eq].Trim();
            var value = line[(eq + 1)..].Trim();
            if (key.Equals("Path", StringComparison.OrdinalIgnoreCase))
                path = value;
            else if (key.Equals("IsRelative", StringComparison.OrdinalIgnoreCase))
                isRelative = value == "1";
        }
    }

    /// <summary>W-FFLOCAL/W-BROWSERINT: every profile LEAF directory NAME this one home's own
    /// profiles.ini declares — the same validated, security-audited discovery <see cref="Collect"/>
    /// itself uses (path-traversal rejection included), reused verbatim rather than a second ini
    /// reader. A leaf name is what a <c>Profiles\&lt;dir&gt;</c> tree is called under EITHER the
    /// Roaming root (user data) or its disposable Local twin — Firefox uses the identical leaf name
    /// in both, which is what lets a caller derive one from the other.</summary>
    internal static IReadOnlyList<string> DiscoverProfileLeafNames(
        HostOs os, string home, string moduleId, FootprintLog footprint) =>
        FirefoxRoots(os, home)
            .SelectMany(root => DiscoverProfileDirs(root, moduleId, footprint))
            .Select(dir => Path.GetFileName(dir.TrimEnd('\\', '/')))
            .Where(name => !string.IsNullOrEmpty(name))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    // ---- Per-profile collection -------------------------------------------------------------
    private static async Task CollectProfileAsync(
        string moduleId, string profileDir, string scratchDir,
        List<Fact> facts, CollectionContext context, CancellationToken ct)
    {
        var placesPath = Path.Combine(profileDir, "places.sqlite");
        using (var placesConn = await BrowserSqliteAcquisition.OpenAsync(
                   placesPath, scratchDir, moduleId, SubHistory, context.Footprint, ct))
        {
            if (placesConn is not null)
            {
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubHistory,
                    () => Task.FromResult(ReadHistory(placesConn, moduleId, profileDir)), ct, publishLive: false);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDownloads,
                    () => Task.FromResult(ReadDownloads(placesConn, moduleId, profileDir)), ct, publishLive: false);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubBookmarks,
                    () => Task.FromResult(ReadBookmarks(placesConn, moduleId, profileDir)), ct, publishLive: false);

                if (context.LabMode)
                    await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDeletedHistory,
                        () => Task.FromResult(ReadDeletedHistory(placesConn, moduleId, profileDir, placesPath, context.Footprint, ct)), ct, publishLive: false);
            }
            else if (context.LabMode)
            {
                facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields("Firefox", Path.GetFileName(profileDir),
                        "'places.sqlite' could not be opened (see the footprint log for the acquisition failure)")));
            }
        }

        using (var cookiesConn = await BrowserSqliteAcquisition.OpenAsync(
                   Path.Combine(profileDir, "cookies.sqlite"), scratchDir, moduleId, SubCookies, context.Footprint, ct))
        {
            if (cookiesConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCookies,
                    () => Task.FromResult(ReadCookies(cookiesConn, moduleId, profileDir, context.Footprint)), ct, publishLive: false);
        }

        using (var formConn = await BrowserSqliteAcquisition.OpenAsync(
                   Path.Combine(profileDir, "formhistory.sqlite"), scratchDir, moduleId, SubFormHistory, context.Footprint, ct))
        {
            if (formConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubFormHistory,
                    () => Task.FromResult(ReadFormHistory(formConn, moduleId, profileDir)), ct, publishLive: false);
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubExtensions,
            () => Task.FromResult(ReadExtensions(moduleId, profileDir)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSessions,
            () => Task.FromResult(ReadSessionTabs(moduleId, profileDir, context)), ct, publishLive: false);
    }

    // ---- History / Downloads / Bookmarks (places.sqlite) ------------------------------------
    private static IReadOnlyList<Fact> ReadHistory(SqliteConnection conn, string moduleId, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT {RowCap};";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            facts.Add(new Fact(moduleId, SubHistory, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Firefox",
                    ["profile"] = Path.GetFileName(profileDir),
                    ["url"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["title"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["visit_count"] = reader.IsDBNull(2) ? null : reader.GetInt64(2).ToString(),
                    ["visit_time_utc"] = BrowserSqliteAcquisition.FromFirefoxTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                }));
        }
        return BrowsingHistoryGrouping.Collapse(facts, moduleId, SubHistory);
    }

    private static IReadOnlyList<Fact> ReadDownloads(SqliteConnection conn, string moduleId, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT p.url, p.title, h.visit_date FROM moz_historyvisits h
            JOIN moz_places p ON p.id = h.place_id
            WHERE h.visit_type = {DownloadVisitType}
            LIMIT {RowCap};
            """;
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                facts.Add(new Fact(moduleId, SubDownloads, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Firefox",
                        ["profile"] = Path.GetFileName(profileDir),
                        ["source_url"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                        ["title"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                        ["visit_time_utc"] = BrowserSqliteAcquisition.FromFirefoxTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                    }));
            }
        }
        catch (SqliteException)
        {
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadBookmarks(SqliteConnection conn, string moduleId, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT b.title, p.url, b.dateAdded FROM moz_bookmarks b
            JOIN moz_places p ON p.id = b.fk
            WHERE b.type = 1
            LIMIT {RowCap};
            """;
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                facts.Add(new Fact(moduleId, SubBookmarks, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Firefox",
                        ["profile"] = Path.GetFileName(profileDir),
                        ["name"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                        ["url"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                        ["date_added_utc"] = BrowserSqliteAcquisition.FromFirefoxTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                    }));
            }
        }
        catch (SqliteException)
        {
        }
        return facts;
    }

    // ---- Cookies (metadata only, §5 #4) ------------------------------------------------------
    // D3: ReadCookies must never let ONE row's bad field abort every other cookie in the profile —
    // see BrowserSqliteAcquisition.FromUnixSecondsSafe for the ArgumentOutOfRangeException this
    // used to throw straight out of the row loop.
    internal static IReadOnlyList<Fact> ReadCookies(SqliteConnection conn, string moduleId, string profileDir, FootprintLog? footprint = null)
    {
        var facts = new List<Fact>();
        var unconvertibleExpiry = 0;
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT host, name, path, creationTime, expiry, isSecure, isHttpOnly FROM moz_cookies LIMIT {RowCap};";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            // expiry is seconds (not microseconds) since the Unix epoch in Firefox's schema.
            long? expiryRaw = reader.IsDBNull(4) ? null : reader.GetInt64(4);
            var expiresUtc = BrowserSqliteAcquisition.FromUnixSecondsSafe(expiryRaw);
            if (expiryRaw is not null && expiresUtc is null)
                unconvertibleExpiry++;

            facts.Add(new Fact(moduleId, SubCookies, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Firefox",
                    ["profile"] = Path.GetFileName(profileDir),
                    ["host"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["name"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["path"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                    ["created_utc"] = BrowserSqliteAcquisition.FromFirefoxTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                    ["expires_utc"] = expiresUtc?.ToString("O"),
                    ["site_category"] = BrowserSemantics.SiteCategory(reader.IsDBNull(0) ? null : reader.GetString(0)),
                    ["account_hint"] = BrowserSemantics.AccountHint(
                        reader.IsDBNull(1) ? null : reader.GetString(1),
                        reader.IsDBNull(2) ? null : reader.GetString(2)),
                    ["secure"] = reader.IsDBNull(5) ? null : (reader.GetInt64(5) != 0).ToString(),
                    ["http_only"] = reader.IsDBNull(6) ? null : (reader.GetInt64(6) != 0).ToString(),
                }));
        }

        if (unconvertibleExpiry > 0)
            footprint?.Record(FootprintKind.Other, moduleId,
                $"{SubCookies}: {unconvertibleExpiry} cookie(s) carried an expiry timestamp outside the " +
                "representable date range (a malformed/adversarial value) — that field alone was set to null; " +
                "every other field on those rows, and every other cookie in the profile, is still reported.");

        return facts;
    }

    // ---- Form history / autofill (metadata only) ---------------------------------------------
    private static IReadOnlyList<Fact> ReadFormHistory(SqliteConnection conn, string moduleId, string profileDir)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT fieldname, timesUsed, firstUsed, lastUsed FROM moz_formhistory LIMIT {RowCap};";
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                facts.Add(new Fact(moduleId, SubFormHistory, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Firefox",
                        ["profile"] = Path.GetFileName(profileDir),
                        ["field_name"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                        ["field_category"] = BrowserSemantics.AutofillFieldCategory(reader.IsDBNull(0) ? null : reader.GetString(0)),
                        ["times_used"] = reader.IsDBNull(1) ? null : reader.GetInt64(1).ToString(),
                        ["first_used_utc"] = BrowserSqliteAcquisition.FromFirefoxTime(reader.IsDBNull(2) ? null : reader.GetInt64(2))?.ToString("O"),
                        ["last_used_utc"] = BrowserSqliteAcquisition.FromFirefoxTime(reader.IsDBNull(3) ? null : reader.GetInt64(3))?.ToString("O"),
                    }));
            }
        }
        catch (SqliteException)
        {
        }
        return facts;
    }

    // ---- Extensions (extensions.json) --------------------------------------------------------
    private static IReadOnlyList<Fact> ReadExtensions(string moduleId, string profileDir)
    {
        var path = Path.Combine(profileDir, "extensions.json");
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var doc = JsonDocument.Parse(stream);
        var facts = new List<Fact>();
        if (doc.RootElement.TryGetProperty("addons", out var addons) && addons.ValueKind == JsonValueKind.Array)
        {
            foreach (var addon in addons.EnumerateArray())
            {
                facts.Add(new Fact(moduleId, SubExtensions, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Firefox",
                        ["profile"] = Path.GetFileName(profileDir),
                        ["extension_id"] = JsonHelpers.GetString(addon, "id"),
                        ["name"] = JsonHelpers.GetString(addon, "defaultLocale") ?? JsonHelpers.GetString(addon, "id"),
                        ["version"] = JsonHelpers.GetString(addon, "version"),
                        ["active"] = JsonHelpers.GetBool(addon, "active")?.ToString(),
                        ["source_uri"] = JsonHelpers.GetString(addon, "sourceURI"),
                    }));
            }
        }
        return facts;
    }

    // ---- Open tabs (sessionstore.jsonlz4 — Mozilla LZ4) --------------------------------------
    private static IReadOnlyList<Fact> ReadSessionTabs(string moduleId, string profileDir, CollectionContext context)
    {
        var path = Path.Combine(profileDir, "sessionstore-backups", "recovery.jsonlz4");
        if (!File.Exists(path))
            path = Path.Combine(profileDir, "sessionstore.jsonlz4");
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        byte[] raw;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            raw = BoundedFileReader.ReadAllBytesCapped(stream);
        }

        var json = MozLz4.Decompress(raw);
        using var doc = JsonDocument.Parse(json);
        var facts = new List<Fact>();

        if (!doc.RootElement.TryGetProperty("windows", out var windows) || windows.ValueKind != JsonValueKind.Array)
            return facts;

        foreach (var window in windows.EnumerateArray())
        {
            if (!window.TryGetProperty("tabs", out var tabs) || tabs.ValueKind != JsonValueKind.Array)
                continue;
            foreach (var tab in tabs.EnumerateArray())
            {
                if (facts.Count >= RowCap)
                    return facts;
                if (!tab.TryGetProperty("entries", out var entries) || entries.ValueKind != JsonValueKind.Array)
                    continue;
                var entryList = entries.EnumerateArray().ToList();
                if (entryList.Count == 0)
                    continue;
                var last = entryList[^1]; // the active navigation entry = the tab's current URL
                facts.Add(new Fact(moduleId, SubSessions, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Firefox",
                        ["profile"] = Path.GetFileName(profileDir),
                        ["url"] = JsonHelpers.GetString(last, "url"),
                        ["title"] = JsonHelpers.GetString(last, "title"),
                    }));
            }
        }
        return facts;
    }

    // ---- Deleted history recovery (Lab Mode only, gateway §5 #8) ----------------------------
    private static IReadOnlyList<Fact> ReadDeletedHistory(
        SqliteConnection conn, string moduleId, string profileDir, string placesPath, FootprintLog footprint, CancellationToken ct)
    {
        try
        {
            return ReadDeletedHistoryCore(conn, moduleId, profileDir, placesPath, footprint, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{SubDeletedHistory}: the recovery pass over '{Path.GetFileName(placesPath)}' failed — " +
                $"{ex.GetType().Name}: {ex.Message}. Disclosed in the report as an unexamined store.");
            return new List<Fact>
            {
                new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields("Firefox", Path.GetFileName(profileDir),
                        $"the recovery pass failed with {ex.GetType().Name}: {ex.Message}")),
            };
        }
    }

    private static IReadOnlyList<Fact> ReadDeletedHistoryCore(
        SqliteConnection conn, string moduleId, string profileDir, string placesPath, FootprintLog footprint, CancellationToken ct)
    {
        var outcome = SqliteDeletedRecords.Scan(placesPath, ct);
        SqliteDeletedRecords.RecordFailureFootprint(footprint, moduleId, SubDeletedHistory, "Firefox", Path.GetFileName(profileDir), outcome);
        var matchedCounts = new Dictionary<SqliteRecoverySource, int>();
        var facts = new List<Fact>();

        var candidates = new List<(SqliteRecoveredCell Cell, string? Url, string? Title, long? VisitCount, long? LastVisitDate)>();
        foreach (var cell in outcome.Cells)
        {
            if (!LooksLikeFirefoxPlacesRow(cell, out var candidateUrl, out var candidateTitle, out var candidateVisitCount, out var candidateDate))
                continue;
            matchedCounts[cell.Source] = matchedCounts.GetValueOrDefault(cell.Source) + 1;
            candidates.Add((cell, candidateUrl, candidateTitle, candidateVisitCount, candidateDate));
        }

        var liveUrlByRowId = new Dictionary<long, string?>();
        var liveUrls = new HashSet<string>(StringComparer.Ordinal);
        if (candidates.Count > 0)
        {
            var rowIdKeys = candidates.Where(c => c.Cell.RowIdKnown).Select(c => (object)c.Cell.RowId).Distinct().ToList();
            SqliteDeletedRecords.QueryByKeys(conn, "SELECT id, url FROM moz_places WHERE id", rowIdKeys,
                reader => liveUrlByRowId[reader.GetInt64(0)] = reader.IsDBNull(1) ? null : reader.GetString(1));

            var urlKeys = candidates.Where(c => c.Url is not null).Select(c => (object)c.Url!).Distinct().ToList();
            SqliteDeletedRecords.QueryByKeys(conn, "SELECT url FROM moz_places WHERE url", urlKeys,
                reader => { if (!reader.IsDBNull(0)) liveUrls.Add(reader.GetString(0)); });
        }

        int suppressedAsLive = 0;
        foreach (var (cell, url, title, visitCount, lastVisitDate) in candidates)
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
                    ["browser"] = "Firefox",
                    ["profile"] = Path.GetFileName(profileDir),
                    ["url"] = url,
                    ["title"] = title,
                    ["visit_count"] = visitCount?.ToString(),
                    ["visit_time_utc"] = lastVisitDate is { } lvd ? BrowserSqliteAcquisition.FromFirefoxTime(lvd)?.ToString("O") : null,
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
            SqliteDeletedRecords.BuildMeasuredDisclosureFields("Firefox", Path.GetFileName(profileDir), outcome, matchedCounts, suppressedAsLive)));

        return facts;
    }

    /// <summary>Firefox `moz_places` shape: id, url, title, rev_host, visit_count, hidden, typed,
    /// frecency, last_visit_date, guid, foreign_count, url_hash, description, preview_image_url,
    /// site_name, origin_id — column count has drifted across Firefox versions (older builds
    /// carry fewer trailing columns), so only the stable leading id/url/title/rev_host shape is
    /// position-matched; last_visit_date is found by scanning for the one integer column that
    /// decodes to a plausible 2000-2035 date, not by fixed position. id is expected to decode as
    /// an explicit NULL placeholder, not be omitted — confirmed against a real Chromium/Safari
    /// INTEGER PRIMARY KEY rowid-alias column on this host (see
    /// <see cref="ChromiumBrowserCollector"/>'s equivalent matcher) and assumed to hold for
    /// Firefox's own stock-SQLite writer too.</summary>
    private static bool LooksLikeFirefoxPlacesRow(
        SqliteRecoveredCell cell, out string? url, out string? title, out long? visitCount, out long? lastVisitDate)
    {
        url = null; title = null; visitCount = null; lastVisitDate = null;
        var v = cell.Values;
        if (v.Count < 11 || v.Count > 19)
            return false;
        if (v[0].Kind != SqliteValueKind.Null)
            return false;
        if (v[1].Kind != SqliteValueKind.Text || string.IsNullOrEmpty(v[1].AsText) || v[1].AsText!.Length > 2048)
            return false;
        if (v[2].Kind != SqliteValueKind.Text && v[2].Kind != SqliteValueKind.Null)
            return false;
        if (v[3].Kind != SqliteValueKind.Text && v[3].Kind != SqliteValueKind.Null)
            return false;

        if (!Uri.TryCreate(v[1].AsText, UriKind.Absolute, out _))
            return false;

        url = v[1].AsText;
        title = v[2].Kind == SqliteValueKind.Text ? v[2].AsText : null;
        visitCount = v[4].Kind == SqliteValueKind.Integer ? v[4].AsInteger : null;

        var plausibleStart = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var plausibleEnd = new DateTimeOffset(2035, 1, 1, 0, 0, 0, TimeSpan.Zero);
        for (int i = 5; i < v.Count; i++)
        {
            if (v[i].Kind != SqliteValueKind.Integer)
                continue;
            var asDate = BrowserSqliteAcquisition.FromFirefoxTime(v[i].AsInteger);
            if (asDate is { } d && d > plausibleStart && d < plausibleEnd)
            {
                lastVisitDate = v[i].AsInteger;
                break;
            }
        }

        return lastVisitDate is not null;
    }

    private static Fact DisclosureFact(string moduleId) =>
        new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser_family"] = "Firefox",
                ["statement"] = "Deleted browsing history and private-browsing sessions cannot be recovered from this " +
                                 "store. This limitation is recorded here rather than omitted from the report.",
            });
}
