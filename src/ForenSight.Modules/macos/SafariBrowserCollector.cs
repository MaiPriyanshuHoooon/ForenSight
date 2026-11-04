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
    private const string SubSearchTerms = "Search Terms";
    private const string SubAutofill = "Autofill (Metadata)";
    private const string SubLogins = "Saved Logins (Metadata)";
    private const string SubSessions = "Open Tabs / Sessions";
    private const string SubCache = "Cache (Metadata)";
    private const string SubExtensions = "Extensions";
    private const string SubTopSites = "Top Sites";
    private const string SubDisclosure = "Recoverability Disclosure";
    private const string SubDeletedHistory = "Deleted History (Recovered)";
    private const string FdaGuidance =
        "Safari data is protected by macOS Full Disk Access (TCC). Grant this application Full " +
        "Disk Access in System Settings > Privacy & Security > Full Disk Access, then re-run the scan.";

    // publishLive:false on every sub-artifact below: BrowserArtifactsModule.StampDefaultBrowser rewrites every
    // returned fact afterward, so a live-published pre-stamp copy would double every row (D-DOUBLE-BROWSER).
    public static async Task<IReadOnlyList<Fact>> CollectAsync(string moduleId, string scratchDir, CollectionContext context, CancellationToken ct,
        IReadOnlyList<string>? resolvedHomes = null)
    {
        // Runtime OS gate (§4): never executes a macOS-only code path off-host, never throws.
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var anyData = false;
        var denials = new BrowserDenials();

        // Every resolved home (all users when elevated), each contained so one user's failure keeps the others' facts.
        foreach (var home in resolvedHomes ?? BrowserHomes.ResolveHomeDirectories(moduleId, context))
        {
            var before = facts.Count;
            try { anyData |= await CollectHomeAsync(moduleId, scratchDir, home, facts, context, denials, ct); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Safari ('{home}'): skipped — {ex.GetType().Name}: {ex.Message}");
            }
            BrowserHomes.StampUser(facts, before, BrowserHomes.NameOf(home));
        }

        var blocked = denials.ToFacts(moduleId, context).ToList();
        facts.AddRange(blocked);

        if (!context.LabMode && (anyData || facts.Count > 0))
            facts.Add(DisclosureFact(moduleId));

        return facts;
    }

    private static async Task<bool> CollectHomeAsync(
        string moduleId, string scratchDir, string home, List<Fact> facts, CollectionContext context, BrowserDenials denials, CancellationToken ct)
    {
        var safariDir = Path.Combine(home, "Library", "Safari");
        var anyData = false;

        // Whole-directory FDA probe up front: ~/Library/Safari is TCC-protected, and on some
        // configurations even Directory.Exists/enumeration is denied, not just individual file
        // opens. One clear guidance entry here (rather than four near-duplicate per-sub-artifact
        // ones) covers that case; per-file probes below still catch the more common case where
        // stat() succeeds but open() is denied.
        var user = BrowserHomes.NameOf(home);
        if (!Directory.Exists(safariDir) && BrowserHomes.ProbeDenied(safariDir) is { } probeDenied)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Safari ('{home}', all sub-artifacts): {FdaGuidance}");
            denials.Add(context, moduleId, "Safari", user, safariDir, probeDenied);
            return false;
        }
        if (Directory.Exists(safariDir))
        {
            try { _ = Directory.GetFileSystemEntries(safariDir); }
            catch (UnauthorizedAccessException ex)
            {
                denials.Add(context, moduleId, "Safari", user, safariDir, ex);
                context.Footprint.Record(FootprintKind.Other, moduleId, $"Safari ('{home}', all sub-artifacts): {FdaGuidance}");
                return false;
            }
            catch (IOException ex)
            {
                // Non-TCC I/O failure enumerating the directory (e.g. a transient device
                // error) — same "skip, log, never throw" rule as the FDA case, just not FDA
                // specifically, so it gets a plain diagnostic instead of the FDA prompt.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Safari ('{home}', all sub-artifacts): skipped — {ex.GetType().Name}: {ex.Message}");
                return false;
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
                    () => Task.FromResult(ReadHistory(historyConn, moduleId)), ct, publishLive: false);

                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSearchTerms,
                    () => Task.FromResult(ReadSearchTerms(historyConn, moduleId)), ct, publishLive: false);

                if (context.LabMode)
                    await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDeletedHistory,
                        () => Task.FromResult(ReadDeletedHistory(historyConn, moduleId, historyDbPath, context.Footprint, ct)), ct, publishLive: false);
            }
            else if (context.LabMode)
            {
                facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields("Safari", "History.db",
                        "'History.db' could not be opened — on macOS this is usually a Full Disk Access (TCC) denial; " +
                        "see the footprint log for the acquisition failure")));
            }
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDownloads,
            () => Task.FromResult(ReadDownloads(moduleId, safariDir, context)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubBookmarks,
            () => Task.FromResult(ReadBookmarks(moduleId, safariDir, context)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubTopSites,
            () => Task.FromResult(ReadTopSites(moduleId, safariDir, context)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubAutofill,
            () => Task.FromResult(ReadAutofill(moduleId, safariDir)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubLogins,
            () => Task.FromResult(ReadLogins(moduleId, home)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubExtensions,
            () => Task.FromResult(ReadExtensions(moduleId, home, context)), ct, publishLive: false);

        var containerSafari = Path.Combine(home, "Library", "Containers", "com.apple.Safari", "Data", "Library", "Safari");
        using (var tabsConn = await BrowserSqliteAcquisition.OpenAsync(
                   Path.Combine(containerSafari, "SafariTabs.db"), scratchDir, moduleId, SubSessions, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (tabsConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSessions,
                    () => Task.FromResult(ReadOpenTabs(tabsConn, moduleId)), ct, publishLive: false);
        }

        var cachePath = Path.Combine(home, "Library", "Containers", "com.apple.Safari", "Data",
                                     "Library", "Caches", "com.apple.Safari", "Cache.db");
        using (var cacheConn = await BrowserSqliteAcquisition.OpenAsync(
                   cachePath, scratchDir, moduleId, SubCache, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (cacheConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCache,
                    () => Task.FromResult(ReadCache(cacheConn, moduleId, home, ct)), ct, publishLive: false);
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCookies,
            () => Task.FromResult(ReadCookies(moduleId, home, context)), ct, publishLive: false);

        return anyData;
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
        return await BrowserSqliteAcquisition.OpenAsync(dbPath, scratchDir, moduleId, subArtifact, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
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
                    ["visit_time_utc"] = reader.IsDBNull(2) ? null : SafeMacDate(reader.GetDouble(2))?.ToString("O"),
                    ["visit_count"] = reader.IsDBNull(3) ? null : reader.GetInt64(3).ToString(),
                }));
        }
        return BrowsingHistoryGrouping.Collapse(facts, moduleId, SubHistory);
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

    // ---- Search terms (derived from History.db result URLs) ----------------------------------
    /// <summary>
    /// Safari has no keyword_search_terms table — the only record of a search is the result page
    /// left in History.db — so the term is read back out of the URL's own query string. One row
    /// per distinct term, matching the Chromium collector's shape, with the term's most recent
    /// visit as its timestamp.
    /// </summary>
    private static IReadOnlyList<Fact> ReadSearchTerms(SqliteConnection conn, string moduleId)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT hi.url, MAX(hv.visit_time) FROM history_visits hv
            JOIN history_items hi ON hi.id = hv.history_item
            GROUP BY hi.url
            ORDER BY 2 DESC
            LIMIT {RowCap};
            """;

        var rows = new List<(string Term, string Engine, string Url, DateTimeOffset? At)>();
        using (var reader = cmd.ExecuteReader())
        {
            while (reader.Read())
            {
                if (reader.IsDBNull(0))
                    continue;
                var url = reader.GetString(0);
                var (term, engine) = BrowserSemantics.SearchTermFromUrl(url);
                if (term is null)
                    continue;
                rows.Add((term, engine ?? "", url, reader.IsDBNull(1) ? null : SafeMacDate(reader.GetDouble(1))));
            }
        }

        var facts = new List<Fact>();
        foreach (var group in rows.GroupBy(r => r.Term, StringComparer.OrdinalIgnoreCase))
        {
            var urls = group.Select(r => r.Url).Distinct(StringComparer.Ordinal).ToList();
            facts.Add(new Fact(moduleId, SubSearchTerms, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["term"] = group.First().Term,
                    ["searched_at_utc"] = group.Max(r => r.At)?.ToString("O"),
                    ["engine"] = group.First().Engine,
                    ["url"] = urls.FirstOrDefault(),
                    ["url_count"] = urls.Count.ToString(),
                    ["other_urls"] = urls.Count > 1 ? string.Join("\n", urls.Skip(1).Take(50)) : null,
                }));
            if (facts.Count >= RowCap)
                break;
        }
        return facts;
    }

    // ---- Autofill ('Form Values') --------------------------------------------------------------
    /// <summary>
    /// Safari's saved form values live in ~/Library/Safari/Form Values, which — unlike Chromium's
    /// plaintext `autofill` table — is ENCRYPTED against a Safari keychain item. Verified on a real
    /// host: the file's first bytes are high-entropy, with no bplist00 header. No field names or
    /// values are recoverable from it without that key, so rather than emit nothing (which reads
    /// identically to "this user never used autofill"), the store's EXISTENCE and last-write time
    /// are reported with the reason its contents are absent.
    /// </summary>
    private static IReadOnlyList<Fact> ReadAutofill(string moduleId, string safariDir)
    {
        var path = Path.Combine(safariDir, "Form Values");
        if (!File.Exists(path))
            return Array.Empty<Fact>();

        var info = new FileInfo(path);
        return new List<Fact>
        {
            new(moduleId, SubAutofill, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["field_name"] = "not recoverable — store is encrypted",
                    ["field_category"] = null,
                    ["date_last_used_utc"] = info.LastWriteTimeUtc.ToString("O"),
                    ["store"] = path,
                    ["size_bytes"] = info.Length.ToString(),
                    ["disclosure"] = "Saved form entries exist for Safari on this machine, but they are encrypted " +
                                     "and cannot be read. No field names or values can be recovered. This is recorded " +
                                     "rather than omitted from the report, so an empty Safari autofill list is not " +
                                     "mistaken for a user who never used autofill. The timestamp shown is when the " +
                                     "saved-form data was last changed, not when any single entry was last used.",
                }),
        };
    }

    // ---- Extensions -----------------------------------------------------------------------------
    /// <summary>
    /// Safari extensions, from the two Extensions.plist files the Safari container keeps: one for
    /// legacy App Extensions and one for the modern Web Extensions. Verified on a real host — the
    /// dictionary key is the extension's bundle identifier with its developer Team ID in
    /// parentheses, e.g. "de.APPenzeller.PiPifier.PiPifier-Safari-Extension (AW9CBV6SY7)", and each
    /// value carries Enabled, AddedDate and a WebsiteAccess level describing how much of the user's
    /// browsing the extension could see.
    ///
    /// Safari has no per-extension manifest to read a display name from, so the bundle id IS the
    /// name; the last dotted component is surfaced separately as the readable label.
    /// </summary>
    private static IReadOnlyList<Fact> ReadExtensions(string moduleId, string home, CollectionContext context)
    {
        var container = Path.Combine(home, "Library", "Containers", "com.apple.Safari", "Data", "Library", "Safari");
        var sources = new (string Path, string Kind)[]
        {
            (Path.Combine(container, "WebExtensions", "Extensions.plist"), "Web Extension"),
            (Path.Combine(container, "AppExtensions", "Extensions.plist"), "App Extension"),
        };

        var facts = new List<Fact>();
        foreach (var (path, kind) in sources)
        {
            var root = ReadPlistDict(path, moduleId, SubExtensions, context);
            if (root is null)
                continue;

            foreach (var (bundleId, value) in root)
            {
                if (value is not Dictionary<string, object?> entry)
                    continue;

                var enabled = entry.TryGetValue("Enabled", out var en) ? en : null;
                facts.Add(new Fact(moduleId, SubExtensions, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["browser"] = "Safari",
                        ["extension_id"] = bundleId,
                        ["name"] = ReadableExtensionName(bundleId),
                        ["state"] = enabled switch
                        {
                            true or 1L or 1 => "Enabled",
                            false or 0L or 0 => "Disabled",
                            _ => "Not recorded — Safari stores no enabled/disabled flag for this extension",
                        },
                        ["kind"] = kind,
                        ["added_utc"] = PlistDate(entry, "AddedDate")?.ToString("O"),
                        ["website_access"] = entry.TryGetValue("WebsiteAccess", out var wa) &&
                                             wa is Dictionary<string, object?> access
                            ? PlistString(access, "Level")
                            : null,
                        ["installed_on_disk"] = "True",
                    }));
                if (facts.Count >= RowCap)
                    return facts;
            }
        }
        return facts;
    }

    /// <summary>"de.APPenzeller.PiPifier.PiPifier-Safari-Extension (AW9CBV6SY7)" → "PiPifier-Safari-
    /// Extension". The Team ID suffix and the reverse-DNS prefix are noise in a name column; the
    /// full identifier is still carried in extension_id.</summary>
    // Trailing components that name the bundle TYPE rather than the product, so
    // "com.NeatDownloadManager-Extension.Extension" reads as "NeatDownloadManager" and not "Extension".
    private static readonly string[] GenericBundleWords =
        { "extension", "safari-extension", "safariextension", "safariwebextension", "app", "extensions", "macos" };

    private static string ReadableExtensionName(string bundleId)
    {
        var withoutTeam = bundleId;
        var paren = withoutTeam.IndexOf(" (", StringComparison.Ordinal);
        if (paren > 0)
            withoutTeam = withoutTeam[..paren];

        var parts = withoutTeam.Split('.', StringSplitOptions.RemoveEmptyEntries);
        for (var i = parts.Length - 1; i >= 0; i--)
        {
            var part = parts[i];
            if (GenericBundleWords.Contains(part.ToLowerInvariant()))
                continue;
            // "NeatDownloadManager-Extension" -> "NeatDownloadManager"
            foreach (var word in GenericBundleWords)
                if (part.EndsWith("-" + word, StringComparison.OrdinalIgnoreCase))
                    part = part[..^(word.Length + 1)];
            if (part.Length > 0)
                return part;
        }
        return bundleId;
    }

    // ---- Saved logins ---------------------------------------------------------------------------
    /// <summary>
    /// Safari keeps saved website credentials in the user's LOGIN KEYCHAIN, not in a file store —
    /// there is no Safari equivalent of Chromium's `Login Data` table. Verified on a real host:
    /// ~/Library/Safari and the Safari container hold no credential database of any kind; the only
    /// candidate is ~/Library/Keychains/login.keychain-db, which is encrypted with the account's
    /// own login password and cannot be opened without it. (This is materially different from the
    /// SYSTEM keychain the Wi-Fi-password module unwraps against /private/var/db/SystemKey — that
    /// key is on disk; this one is not.) Reported as an explicit gap so an empty Safari logins list
    /// is never read as "this user saved no passwords in Safari".
    /// </summary>
    private static IReadOnlyList<Fact> ReadLogins(string moduleId, string home)
    {
        var keychain = Path.Combine(home, "Library", "Keychains", "login.keychain-db");
        if (!File.Exists(keychain))
            return Array.Empty<Fact>();

        var info = new FileInfo(keychain);
        return new List<Fact>
        {
            new(moduleId, SubLogins, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["origin_url"] = "not recoverable — credentials are in the login keychain",
                    ["username_value"] = "not recoverable — see disclosure",
                    ["password_blob_present"] = "unknown",
                    ["store"] = keychain,
                    ["size_bytes"] = info.Length.ToString(),
                    ["last_write_utc"] = info.LastWriteTimeUtc.ToString("O"),
                    ["disclosure"] = "Safari's saved website logins are held in an encrypted system store that can " +
                                     "only be opened with the user account's own login password. Without that " +
                                     "password neither usernames nor the presence of saved passwords can be listed. " +
                                     "Its existence and last-changed time are reported instead. An empty Safari row " +
                                     "here means UNREADABLE, not absent. Recorded rather than omitted from the report.",
                }),
        };
    }

    // ---- Open tabs (SafariTabs.db) --------------------------------------------------------------
    /// <summary>
    /// Safari's open/restorable tabs, from the container's SafariTabs.db. Schema confirmed on a real
    /// host: one `bookmarks` row per tab (type=0) parented to a tab-group row (type=1, titled
    /// "Local" or "Private"), with `order_index` giving the tab's position and the GROUP's
    /// `last_selected_child` naming the tab that was frontmost in it.
    ///
    /// The `windows` table is empty whenever Safari is not holding a live session, so the tab GROUP
    /// is used as the grouping unit rather than a window id — it is the unit Safari actually
    /// persists. Per-tab timestamps are NOT available: `last_modified` and `date_closed` are NULL
    /// on every tab row on this host, so `last_accessed_utc` is deliberately absent rather than
    /// filled with a substitute time that would misrepresent when the tab was last viewed.
    /// </summary>
    private static IReadOnlyList<Fact> ReadOpenTabs(SqliteConnection conn, string moduleId)
    {
        var activeByGroup = new Dictionary<long, long>();
        var groupTitle = new Dictionary<long, string?>();
        using (var groups = conn.CreateCommand())
        {
            groups.CommandText = "SELECT id, title, last_selected_child FROM bookmarks WHERE type = 1;";
            using var reader = groups.ExecuteReader();
            while (reader.Read())
            {
                var id = reader.GetInt64(0);
                groupTitle[id] = reader.IsDBNull(1) ? null : reader.GetString(1);
                if (!reader.IsDBNull(2))
                    activeByGroup[id] = reader.GetInt64(2);
            }
        }

        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT id, parent, title, url, order_index FROM bookmarks
            WHERE type = 0 AND url IS NOT NULL AND deleted = 0
            ORDER BY parent DESC, order_index
            LIMIT {RowCap};
            """;
        using var reader2 = cmd.ExecuteReader();
        while (reader2.Read())
        {
            var id = reader2.GetInt64(0);
            var parent = reader2.IsDBNull(1) ? 0L : reader2.GetInt64(1);
            var group = groupTitle.GetValueOrDefault(parent);
            facts.Add(new Fact(moduleId, SubSessions, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["title"] = reader2.IsDBNull(2) ? null : reader2.GetString(2),
                    ["url"] = reader2.IsDBNull(3) ? null : reader2.GetString(3),
                    ["window_group"] = group is null ? parent.ToString() : $"{group} #{parent}",
                    ["tab_index"] = reader2.IsDBNull(4) ? null : reader2.GetInt64(4).ToString(),
                    ["is_active"] = (activeByGroup.TryGetValue(parent, out var active) && active == id).ToString(),
                    ["site_category"] = BrowserSemantics.SiteCategory(
                        reader2.IsDBNull(3) ? null : SafeHostOf(reader2.GetString(3))),
                    ["last_accessed_utc"] = null,
                    ["timestamp_note"] = "Safari does not record when an individual tab was last viewed, so no " +
                                         "last-viewed time can be reported. The order tabs were arranged in is " +
                                         "preserved; the time is not. Recorded rather than omitted from the report.",
                }));
        }
        return facts;
    }

    private static string? SafeHostOf(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host : null;

    // ---- Cache (CFURL Cache.db) -----------------------------------------------------------------
    /// <summary>
    /// Safari's CFURL cache index, grouped by domain to match the Chromium cache rows in the same
    /// table. MEASURED CAVEAT, stated in the row rather than discovered later: on a real host this
    /// store held only Apple's own Safari configuration downloads (configuration.apple.com plists),
    /// NOT the user's page traffic. Safari's actual page cache is the WebKit NetworkCache blob
    /// store, whose Blobs directory holds response BODIES with no recoverable URL key alongside
    /// them, so no domain can be attributed to those entries without reading body content — which
    /// this tool does not do on-scene. Both facts are disclosed on the summary row.
    /// </summary>
    private static IReadOnlyList<Fact> ReadCache(SqliteConnection conn, string moduleId, string home, CancellationToken ct)
    {
        var domains = new Dictionary<string, (long Entries, long Documents, long Images, long Media, DateTimeOffset? Recent)>(StringComparer.OrdinalIgnoreCase);
        long total = 0;

        using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT request_key, time_stamp FROM cfurl_cache_response LIMIT {RowCap};";
            SqliteDataReader reader;
            try { reader = cmd.ExecuteReader(); }
            catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23)) { return Array.Empty<Fact>(); }

            using (reader)
            {
                while (reader.Read())
                {
                    if (reader.IsDBNull(0))
                        continue;
                    var url = reader.GetString(0);
                    var host = SafeHostOf(url);
                    if (host is null)
                        continue;
                    total++;

                    // time_stamp is a 'YYYY-MM-DD HH:MM:SS' UTC string, not a numeric epoch.
                    DateTimeOffset? stamp = null;
                    if (!reader.IsDBNull(1) &&
                        DateTimeOffset.TryParse(reader.GetValue(1)?.ToString(),
                            System.Globalization.CultureInfo.InvariantCulture,
                            System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                            out var parsed))
                        stamp = parsed;

                    domains.TryGetValue(host, out var stat);
                    var kind = BrowserSemantics.UrlContentKind(url);
                    domains[host] = (stat.Entries + 1,
                                     stat.Documents + (kind == "Document" ? 1 : 0),
                                     stat.Images + (kind == "Image" ? 1 : 0),
                                     stat.Media + (kind == "Media" ? 1 : 0),
                                     stamp > stat.Recent ? stamp : stat.Recent);
                }
            }
        }

        var facts = new List<Fact>();
        foreach (var (host, stat) in domains.OrderByDescending(d => d.Value.Entries))
        {
            facts.Add(new Fact(moduleId, SubCache, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["domain"] = host,
                    ["site_category"] = BrowserSemantics.SiteCategory(host),
                    ["cached_entries"] = stat.Entries.ToString(),
                    ["documents"] = stat.Documents.ToString(),
                    ["images"] = stat.Images.ToString(),
                    ["media"] = stat.Media.ToString(),
                    ["most_recent_write_utc"] = stat.Recent?.ToString("O"),
                }));
        }

        var blobDir = Path.Combine(home, "Library", "Containers", "com.apple.Safari", "Data",
                                   "Library", "Caches", "com.apple.Safari", "WebKitCache");
        var blobCount = 0;
        try
        {
            if (Directory.Exists(blobDir))
                blobCount = Directory.EnumerateFiles(blobDir, "*", SearchOption.AllDirectories).Take(RowCap).Count();
        }
        catch (IOException) { /* best-effort count for the disclosure only */ }
        catch (UnauthorizedAccessException) { }

        facts.Add(new Fact(moduleId, SubCache, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser"] = "Safari",
                ["domain"] = "[cache summary]",
                ["cached_entries"] = total.ToString(),
                ["disclosure"] =
                    $"{total} entries across {domains.Count} domains recovered from Safari's CFURL cache index " +
                    "for Safari. NOTE: this index typically holds Safari's OWN configuration downloads rather than " +
                    "the user's page traffic, so a short domain list here is normal and is NOT evidence of little " +
                    $"browsing. Safari's main page cache holds a further {blobCount} stored items whose web addresses " +
                    "Safari does not record alongside them, so no site can be attributed to those. This limitation is " +
                    "recorded rather than omitted from the report. Document, image and media counts are based on the " +
                    "web address only.",
            }));
        return facts;
    }

    // ---- Cookies.binarycookies (metadata only, §5 #4) ------------------------------------------
    private static IReadOnlyList<Fact> ReadCookies(string moduleId, string home, CollectionContext context)
    {
        // Sandboxed Safari (macOS 10.14+) keeps its cookie jar inside its container; the legacy
        // ~/Library/Cookies survives as an EMPTY directory, so reading only that returned zero
        // cookies on every modern Mac — indistinguishable from a Mac with no cookies.
        var path = new[]
        {
            Path.Combine(home, "Library", "Containers", "com.apple.Safari", "Data", "Library", "Cookies", "Cookies.binarycookies"),
            Path.Combine(home, "Library", "Cookies", "Cookies.binarycookies"),
        }.FirstOrDefault(File.Exists);
        if (path is null)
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
                    ["site_category"] = BrowserSemantics.SiteCategory(record.Url),
                    ["account_hint"] = BrowserSemantics.AccountHint(record.Name, record.Path),
                    ["secure"] = record.Secure.ToString(),
                    ["http_only"] = record.HttpOnly.ToString(),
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
    private static IReadOnlyList<Fact> ReadDeletedHistory(SqliteConnection conn, string moduleId, string historyDbPath, FootprintLog footprint, CancellationToken ct)
    {
        try
        {
            return ReadDeletedHistoryCore(conn, moduleId, historyDbPath, footprint, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{SubDeletedHistory}: the recovery pass over 'History.db' failed — {ex.GetType().Name}: {ex.Message}. " +
                "Disclosed in the report as an unexamined store.");
            return new List<Fact>
            {
                new(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
                    SqliteDeletedRecords.BuildUnexaminedDisclosureFields("Safari", "History.db",
                        $"the recovery pass failed with {ex.GetType().Name}: {ex.Message}")),
            };
        }
    }

    private static IReadOnlyList<Fact> ReadDeletedHistoryCore(SqliteConnection conn, string moduleId, string historyDbPath, FootprintLog footprint, CancellationToken ct)
    {
        var scanTimer = System.Diagnostics.Stopwatch.StartNew();
        var outcome = SqliteDeletedRecords.Scan(historyDbPath, ct);
        SqliteDeletedRecords.RecordScanTiming(footprint, moduleId, SubDeletedHistory, "Safari", "History.db", outcome, scanTimer.Elapsed);
        SqliteDeletedRecords.RecordFailureFootprint(footprint, moduleId, SubDeletedHistory, "Safari", "History.db", outcome);
        var matchedCounts = new Dictionary<SqliteRecoverySource, int>();
        var facts = new List<Fact>();

        var candidates = new List<(SqliteRecoveredCell Cell, long HistoryItem, double VisitTime, string? Title)>();
        foreach (var cell in outcome.Cells)
        {
            if (!LooksLikeSafariHistoryVisitRow(cell, out var candidateItem, out var candidateVisitTime, out var candidateTitle))
                continue;
            matchedCounts[cell.Source] = matchedCounts.GetValueOrDefault(cell.Source) + 1;
            candidates.Add((cell, candidateItem, candidateVisitTime, candidateTitle));
        }

        var liveVisitById = new Dictionary<long, (long HistoryItem, double VisitTime)>();
        var liveVisitContent = new HashSet<(long HistoryItem, double VisitTime)>();
        var liveItemUrlById = new Dictionary<long, string>();
        if (candidates.Count > 0)
        {
            var visitIdKeys = candidates.Where(c => c.Cell.RowIdKnown).Select(c => (object)c.Cell.RowId).Distinct().ToList();
            SqliteDeletedRecords.QueryByKeys(conn, "SELECT id, history_item, visit_time FROM history_visits WHERE id", visitIdKeys,
                reader => liveVisitById[reader.GetInt64(0)] =
                    (reader.IsDBNull(1) ? 0L : reader.GetInt64(1), reader.IsDBNull(2) ? 0d : Math.Round(reader.GetDouble(2), 3)));

            var itemKeys = candidates.Select(c => (object)c.HistoryItem).Distinct().ToList();
            SqliteDeletedRecords.QueryByKeys(conn, "SELECT history_item, visit_time FROM history_visits WHERE history_item", itemKeys,
                reader => liveVisitContent.Add(
                    (reader.IsDBNull(0) ? 0L : reader.GetInt64(0), reader.IsDBNull(1) ? 0d : Math.Round(reader.GetDouble(1), 3))));

            SqliteDeletedRecords.QueryByKeys(conn, "SELECT id, url FROM history_items WHERE id", itemKeys,
                reader => { if (!reader.IsDBNull(1)) liveItemUrlById[reader.GetInt64(0)] = reader.GetString(1); });
        }

        int suppressedAsLive = 0;
        foreach (var (cell, historyItem, visitTime, title) in candidates)
        {
            var candidateTime = Math.Round(visitTime, 3);
            if (cell.RowIdKnown)
            {
                if (liveVisitById.TryGetValue(cell.RowId, out var live) &&
                    live.HistoryItem == historyItem && live.VisitTime == candidateTime)
                {
                    suppressedAsLive++;
                    continue;
                }
            }
            else if (liveVisitContent.Contains((historyItem, candidateTime)))
            {
                suppressedAsLive++;
                continue;
            }

            liveItemUrlById.TryGetValue(historyItem, out var url);

            facts.Add(new Fact(moduleId, SubDeletedHistory, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["browser"] = "Safari",
                    ["url"] = url,
                    ["title"] = title,
                    ["visit_time_utc"] = SafeMacDate(visitTime)?.ToString("O"),
                    ["recovered_from"] = cell.RowIdKnown
                        ? cell.Source.ToString().ToLowerInvariant()
                        : cell.Source.ToString().ToLowerInvariant() + "-resync",
                    ["source_page_number"] = cell.PageNumber.ToString(),
                    ["rowid"] = cell.RowIdKnown
                        ? cell.RowId.ToString()
                        : cell.RowId > 0
                            ? $"{cell.RowId} (INFERRED — recovered by scanning free space, where no cell pointer vouches for the record boundary; deduped on content, not on this id)"
                            : "unknown — the freeblock header overwrote this record's rowid varint; deduped on content, not on rowid",
                    ["history_item_id"] = historyItem.ToString(),
                    ["url_resolution"] = url is null
                        ? "The web address for this visit was also deleted and could not be recovered."
                        : cell.RowIdKnown
                            ? null
                            : "This web address was NOT recovered with the record itself — it was matched to the " +
                              "browser's current data using a recovered reference. If that reference was misread, " +
                              "this address may belong to an unrelated visit. Treat it as uncertain.",
                }));
        }

        facts.Add(new Fact(moduleId, SubDisclosure, FactClassification.SystemContextMetric,
            SqliteDeletedRecords.BuildMeasuredDisclosureFields("Safari", "History.db", outcome, matchedCounts, suppressedAsLive)));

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

        if (!double.IsFinite(visitTime) || visitTime <= 0 || historyItem <= 0)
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
                ["statement"] = "Deleted browsing history and private-browsing sessions cannot be recovered from this " +
                                 "store. This limitation is recorded here rather than omitted from the report.",
            });
}
