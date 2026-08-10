using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Safari sub-collector for Browser Artifacts (docs/gateways/browser-artifacts.md §5 #6,
/// macOS-only, TCC/Full Disk Access gated). History.db (SQLite, same acquisition mechanism as
/// every other browser store), Downloads.plist/Bookmarks.plist/TopSites.plist (binary plist,
/// parsed in-process via <see cref="BinaryPlist"/> — no `plutil` shell-out per §5 #6),
/// Cookies.binarycookies (metadata only, via <see cref="SafariBinaryCookies"/>).
///
/// Runtime OS gate first (§4): returns empty cleanly on Windows/Linux, never throws. On macOS,
/// a TCC/FDA denial (EPERM/UnauthorizedAccessException reading ~/Library/Safari) is caught per
/// sub-artifact and surfaced as the same "grant Full Disk Access" guidance Gateway #1 uses,
/// logged to the footprint — never a crash.
/// </summary>
internal static class SafariBrowserCollector
{
    private const int RowCap = 10_000;
    private static readonly DateTimeOffset MacEpoch = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private const string SubHistory = "Browsing History";
    private const string SubDownloads = "Downloads";
    private const string SubBookmarks = "Bookmarks";
    private const string SubCookies = "Cookies (Metadata)";
    private const string SubTopSites = "Top Sites";
    private const string SubDisclosure = "Recoverability Disclosure";
    private const string SubDeletedHistory = "Deleted History (Recovered)";
    private const string FdaGuidance =
        "Safari data is protected by macOS Full Disk Access (TCC). Grant this application Full " +
        "Disk Access in System Settings > Privacy & Security > Full Disk Access, then re-run the scan.";

    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        // Runtime OS gate (§4): never executes a macOS-only code path off-host, never throws.
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var safariDir = Path.Combine(home, "Library", "Safari");
        var cookiesDir = Path.Combine(home, "Library", "Cookies");

        var facts = new List<Fact>();
        var anyData = false;

        // Whole-directory FDA probe up front: ~/Library/Safari is TCC-protected, and on some
        // configurations even Directory.Exists/enumeration is denied, not just individual file
        // opens. One clear guidance entry here (rather than four near-duplicate per-sub-artifact
        // ones) covers that case; per-file probes below still catch the more common case where
        // stat() succeeds but open() is denied.
        if (Directory.Exists(safariDir))
        {
            try { _ = Directory.GetFileSystemEntries(safariDir); }
            catch (UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"Safari (all sub-artifacts): {FdaGuidance}");
                return Array.Empty<Fact>();
            }
            catch (IOException ex)
            {
                // Non-TCC I/O failure enumerating the directory (e.g. a transient device
                // error) — same "skip, log, never throw" rule as the FDA case, just not FDA
                // specifically, so it gets a plain diagnostic instead of the FDA prompt.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Safari (all sub-artifacts): skipped — {ex.GetType().Name}: {ex.Message}");
                return Array.Empty<Fact>();
            }
        }

        var historyDbPath = Path.Combine(safariDir, "History.db");
        using (var historyConn = await OpenWithFdaHandlingAsync(
                   historyDbPath, scratchDir, moduleId, SubHistory, context, ct))
        {
            if (historyConn is not null)
            {
                anyData = true;
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubHistory,
                    () => Task.FromResult(ReadHistory(historyConn, moduleId)), ct);

                if (context.LabMode)
                    await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDeletedHistory,
                        () => Task.FromResult(ReadDeletedHistory(historyConn, moduleId, historyDbPath, context.Footprint)), ct);
            }
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDownloads,
            () => Task.FromResult(ReadDownloads(moduleId, safariDir, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubBookmarks,
            () => Task.FromResult(ReadBookmarks(moduleId, safariDir, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubTopSites,
            () => Task.FromResult(ReadTopSites(moduleId, safariDir, context)), ct);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCookies,
            () => Task.FromResult(ReadCookies(moduleId, cookiesDir, context)), ct);

        if (!context.LabMode && (anyData || facts.Count > 0))
            facts.Add(DisclosureFact(moduleId));

        return facts;
    }

    /// <summary>
    /// Probes <paramref name="dbPath"/> with a plain read-only open BEFORE handing off to
    /// <see cref="BrowserSqliteAcquisition.OpenAsync"/> — that shared helper already catches
    /// (and silently swallows, with a generic message) UnauthorizedAccessException as one of
    /// several "skip this artifact" reasons, so a TCC/FDA denial would otherwise be
    /// indistinguishable from an ordinary missing-file skip. This probe exists purely to give
    /// FDA denials the specific, non-technical guidance Gateway #1 established.
    /// </summary>
    private static async Task<SqliteConnection?> OpenWithFdaHandlingAsync(
        string dbPath, string scratchDir, string moduleId, string subArtifact, CollectionContext context, CancellationToken ct)
    {
        if (File.Exists(dbPath))
        {
            try
            {
                using var probe = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            }
            catch (UnauthorizedAccessException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: {FdaGuidance}");
                return null;
            }
        }
        return await BrowserSqliteAcquisition.OpenAsync(dbPath, scratchDir, moduleId, subArtifact, context.Footprint, ct);
    }

    // ---- History.db (SQLite) ------------------------------------------------------------------
    private static IReadOnlyList<Fact> ReadHistory(SqliteConnection conn, string moduleId)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT hi.url, hv.title, hv.visit_time, hi.visit_count FROM history_visits hv
            JOIN history_items hi ON hi.id = hv.history_item
            ORDER BY hv.visit_time DESC
            LIMIT {RowCap};
            """;
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            facts.Add(new Fact(moduleId, SubHistory, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["url"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["title"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["visit_utc"] = reader.IsDBNull(2) ? null : SafeMacDate(reader.GetDouble(2))?.ToString("O"),
                    ["visit_count"] = reader.IsDBNull(3) ? null : reader.GetInt64(3).ToString(),
                }));
        }
        return facts;
    }

    // ---- Downloads.plist / Bookmarks.plist / TopSites.plist (binary plist) -------------------
    private static IReadOnlyList<Fact> ReadDownloads(string moduleId, string safariDir, CollectionContext context)
    {
        var root = ReadPlistDict(Path.Combine(safariDir, "Downloads.plist"), moduleId, SubDownloads, context);
        if (root is null)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        if (root.TryGetValue("DownloadHistory", out var historyObj) && historyObj is List<object?> entries)
        {
            foreach (var entry in entries)
            {
                if (entry is not Dictionary<string, object?> dict)
                    continue;
                facts.Add(new Fact(moduleId, SubDownloads, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Safari",
                        ["source_url"] = PlistString(dict, "DownloadEntryURL"),
                        ["target_path"] = PlistString(dict, "DownloadEntryPath"),
                        ["date_added_utc"] = PlistDate(dict, "DownloadEntryDateAddedKey")?.ToString("O")
                                              ?? PlistDate(dict, "DownloadEntryDateFinishedKey")?.ToString("O"),
                    }));
                if (facts.Count >= RowCap)
                    break;
            }
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadBookmarks(string moduleId, string safariDir, CollectionContext context)
    {
        var root = ReadPlistDict(Path.Combine(safariDir, "Bookmarks.plist"), moduleId, SubBookmarks, context);
        if (root is null)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        WalkBookmarkNode(root, "/", moduleId, facts);
        return facts;
    }

    private static void WalkBookmarkNode(Dictionary<string, object?> node, string folderPath, string moduleId, List<Fact> facts)
    {
        if (facts.Count >= RowCap)
            return;

        var type = PlistString(node, "WebBookmarkType");
        if (type == "WebBookmarkTypeLeaf")
        {
            var url = PlistString(node, "URLString");
            string? title = null;
            if (node.TryGetValue("URIDictionary", out var uriDictObj) && uriDictObj is Dictionary<string, object?> uriDict)
                title = PlistString(uriDict, "title");

            if (url is not null)
                facts.Add(new Fact(moduleId, SubBookmarks, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Safari",
                        ["name"] = title,
                        ["url"] = url,
                        ["folder"] = folderPath,
                    }));
        }
        else if (node.TryGetValue("Children", out var childrenObj) && childrenObj is List<object?> children)
        {
            var folderName = PlistString(node, "Title") ?? folderPath;
            foreach (var child in children)
                if (child is Dictionary<string, object?> childDict)
                    WalkBookmarkNode(childDict, $"{folderPath.TrimEnd('/')}/{folderName}", moduleId, facts);
        }
    }

    private static IReadOnlyList<Fact> ReadTopSites(string moduleId, string safariDir, CollectionContext context)
    {
        var root = ReadPlistDict(Path.Combine(safariDir, "TopSites.plist"), moduleId, SubTopSites, context);
        if (root is null)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        if (root.TryGetValue("TopSites", out var sitesObj) && sitesObj is List<object?> sites)
        {
            foreach (var site in sites)
            {
                if (site is not Dictionary<string, object?> dict)
                    continue;
                facts.Add(new Fact(moduleId, SubTopSites, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Safari",
                        ["url"] = PlistString(dict, "TopSiteURLString"),
                        ["title"] = PlistString(dict, "TopSiteTitle"),
                    }));
                if (facts.Count >= RowCap)
                    break;
            }
        }
        return facts;
    }

    private static Dictionary<string, object?>? ReadPlistDict(string path, string moduleId, string subArtifact, CollectionContext context)
    {
        if (!File.Exists(path))
            return null;
        try
        {
            byte[] bytes;
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                bytes = BoundedFileReader.ReadAllBytesCapped(stream);
            }
            return BinaryPlist.Parse(bytes) as Dictionary<string, object?>;
        }
        catch (UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: {FdaGuidance}");
            return null;
        }
    }

    private static string? PlistString(Dictionary<string, object?> dict, string key) =>
        dict.TryGetValue(key, out var v) ? v as string : null;

    private static DateTimeOffset? PlistDate(Dictionary<string, object?> dict, string key) =>
        dict.TryGetValue(key, out var v) ? v as DateTimeOffset? : null;

    // ---- Cookies.binarycookies (metadata only, §5 #4) ------------------------------------------
    private static IReadOnlyList<Fact> ReadCookies(string moduleId, string cookiesDir, CollectionContext context)
    {
        var path = Path.Combine(cookiesDir, "Cookies.binarycookies");
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        byte[] bytes;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            bytes = BoundedFileReader.ReadAllBytesCapped(stream);
        }
        catch (UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{SubCookies}: {FdaGuidance}");
            return Array.Empty<Fact>();
        }

        var records = SafariBinaryCookies.Parse(bytes);
        var facts = new List<Fact>();
        foreach (var record in records.Take(RowCap))
        {
            facts.Add(new Fact(moduleId, SubCookies, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["host"] = record.Url,
                    ["name"] = record.Name,
                    ["path"] = record.Path,
                    ["created_utc"] = record.CreationUtc?.ToString("O"),
                    ["expires_utc"] = record.ExpiryUtc?.ToString("O"),
                    ["secure"] = record.Secure.ToString(),
                    ["http_only"] = record.HttpOnly.ToString(),
                    ["value"] = "not collected (metadata only)",
                }));
        }
        return facts;
    }

    private static DateTimeOffset? SafeMacDate(double secondsSince2001)
    {
        if (double.IsNaN(secondsSince2001) || double.IsInfinity(secondsSince2001))
            return null;
        try { return MacEpoch.AddSeconds(secondsSince2001); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    // ---- Deleted history recovery (Lab Mode only, gateway §5 #8) ----------------------------
    private static IReadOnlyList<Fact> ReadDeletedHistory(SqliteConnection conn, string moduleId, string historyDbPath, FootprintLog footprint)
    {
        var liveVisitIds = new HashSet<long>();
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id FROM history_visits;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                liveVisitIds.Add(reader.GetInt64(0));
        }

        var liveItemUrlById = new Dictionary<long, string>();
        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id, url FROM history_items;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                if (!reader.IsDBNull(1))
                    liveItemUrlById[reader.GetInt64(0)] = reader.GetString(1);
        }

        var outcome = SqliteDeletedRecords.Scan(historyDbPath);
        SqliteDeletedRecords.RecordFailureFootprint(footprint, moduleId, SubDeletedHistory, "Safari", "History.db", outcome);
        var matchedCounts = new Dictionary<SqliteRecoverySource, int>();
        var facts = new List<Fact>();

        foreach (var cell in outcome.Cells)
        {
            if (!LooksLikeSafariHistoryVisitRow(cell, out var historyItem, out var visitTime, out var title))
                continue;

            matchedCounts[cell.Source] = matchedCounts.GetValueOrDefault(cell.Source) + 1;

            if (liveVisitIds.Contains(cell.RowId))
                continue;

            liveItemUrlById.TryGetValue(historyItem, out var url);

            facts.Add(new Fact(moduleId, SubDeletedHistory, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["url"] = url,
                    ["title"] = title,
                    ["visit_utc"] = SafeMacDate(visitTime)?.ToString("O"),
                    ["recovered_from"] = cell.Source.ToString().ToLowerInvariant(),
                    ["source_page_number"] = cell.PageNumber.ToString(),
                    ["rowid"] = cell.RowId.ToString(),
                    ["history_item_id"] = historyItem.ToString(),
                }));
        }

        facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            SqliteDeletedRecords.BuildMeasuredDisclosureFields("Safari", "History.db", outcome, matchedCounts)));

        return facts;
    }

    /// <summary>Safari `history_visits` shape: id, history_item INTEGER NOT NULL, visit_time REAL
    /// NOT NULL, title TEXT, load_successful/http_non_get/synthesized/redirect_source/
    /// redirect_destination/origin/generation/attributes/score — 10-15 payload columns depending
    /// on macOS version. id decodes as an explicit NULL placeholder rather than being omitted —
    /// confirmed against a real, live `history_visits` leaf cell on this host (serials
    /// [0, 3, 7, 69, 9, 8, 8, 0, 0, 9, 2, 8, 1] — position 0 NULL, position 2 float64/REAL for
    /// visit_time). visit_time being a REAL at position 2 is a rare, distinguishing fingerprint
    /// among these stores; the plausible-date range check on it is a second, independent filter
    /// against a false-positive freeblock/page-gap guess.</summary>
    private static bool LooksLikeSafariHistoryVisitRow(
        SqliteRecoveredCell cell, out long historyItem, out double visitTime, out string? title)
    {
        historyItem = 0; visitTime = 0; title = null;
        var v = cell.Values;
        if (v.Count < 10 || v.Count > 15)
            return false;
        if (v[0].Kind != SqliteValueKind.Null)
            return false;
        if (v[1].Kind != SqliteValueKind.Integer)
            return false;
        if (v[2].Kind != SqliteValueKind.Float)
            return false;
        if (v[3].Kind != SqliteValueKind.Text && v[3].Kind != SqliteValueKind.Null)
            return false;

        historyItem = v[1].AsInteger;
        visitTime = v[2].AsFloat;
        title = v[3].Kind == SqliteValueKind.Text ? v[3].AsText : null;

        if (!double.IsFinite(visitTime))
            return false;
        var asDate = SafeMacDate(visitTime);
        var plausibleStart = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var plausibleEnd = new DateTimeOffset(2035, 1, 1, 0, 0, 0, TimeSpan.Zero);
        return asDate is { } d && d > plausibleStart && d < plausibleEnd;
    }

    private static Fact DisclosureFact(string moduleId) =>
        new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser_family"] = "Safari",
                ["statement"] = "Deleted browsing history and private-browsing sessions leave no on-disk " +
                                 "record in History.db and are generally unrecoverable without WAL/unallocated-" +
                                 "space carving (Lab Mode / AXIOM-class tooling). Not collected on-scene; " +
                                 "flagged rather than silently omitted.",
            });
}
