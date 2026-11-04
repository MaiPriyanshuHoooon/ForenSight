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
    private const string SubCache = "Cache (Metadata)";

    /// <summary>W-FINDING-5. Distinct sites listed individually before the rest are rolled into the
    /// summary row — the same bound the Chromium reader uses, for the same reason.</summary>
    private const int CacheDomainCap = 500;

    /// <summary>How many cache2 entries the walk reads in LIVE TRIAGE. Reading one entry costs two
    /// seeks and two short reads, so the cost is per FILE and a real profile holds tens of thousands:
    /// MEASURED on the real Windows 11 host, walking 10,000 entries added <b>~1.2 minutes</b> to a
    /// browser pass that otherwise took 18 seconds. Live Triage is the on-scene mode and Planning.md
    /// asks it to stay in minutes, so it takes a bounded sample; Lab Mode, which runs later at HQ,
    /// takes the full <see cref="RowCap"/> walk.
    ///
    /// A SAMPLE IS STILL WORTH TAKING ON-SCENE, which is why this is not simply Lab-gated: a cache
    /// entry proves content was FETCHED and survives a history wipe, so on a machine whose history
    /// has been cleared this artifact may be the only browsing evidence there is. Entry files are
    /// named by hash, so directory order is effectively random with respect to site — the sample is
    /// unbiased, and every site it finds is a site that was really visited. What a sample cannot do
    /// is prove a site is ABSENT, and the summary row says so in those words.</summary>
    private const int CacheEntryCapLiveTriage = 2_000;

    // publishLive:false on every sub-artifact below: BrowserArtifactsModule.StampDefaultBrowser rewrites every
    // returned fact afterward, so a live-published pre-stamp copy would double every row (D-DOUBLE-BROWSER).
    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct,
        IReadOnlyList<string>? resolvedHomes = null)
    {
        var facts = new List<Fact>();
        var homes = resolvedHomes ?? BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var anyProfile = false;
        var denials = new BrowserDenials();

        foreach (var home in homes)
        {
            var homeUser = BrowserHomes.NameOf(home);
            foreach (var root in FirefoxRoots(context.HostOs, home))
            foreach (var profileDir in DiscoverProfileDirsReporting(root, moduleId, context.Footprint,
                         (path, ex) => denials.Add(context, moduleId, "Firefox", homeUser, path, ex)))
            {
                anyProfile = true;
                var profileTimer = System.Diagnostics.Stopwatch.StartNew();
                var factsBefore = facts.Count;
                try { await CollectProfileAsync(moduleId, profileDir, scratchDir, facts, context, ct); }
                catch (Exception ex) when (ex is not OperationCanceledException) // one profile must not cost every other profile's facts
                {
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"Firefox profile '{Path.GetFileName(profileDir)}': skipped the remainder — {ex.GetType().Name}: {ex.Message}");
                }
                BrowserHomes.StampUser(facts, factsBefore, BrowserHomes.NameOf(home));
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Browser timing: Firefox profile '{Path.GetFileName(profileDir)}' (every store{(context.LabMode ? ", including residue and deleted-record recovery" : "")}) took {profileTimer.Elapsed.TotalSeconds:0.0}s for {facts.Count - factsBefore:N0} fact(s).");
            }
        }

        facts.AddRange(denials.ToFacts(moduleId, context));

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

    private static IEnumerable<string> DiscoverProfileDirs(string firefoxRoot, string moduleId, FootprintLog footprint) =>
        DiscoverProfileDirsReporting(firefoxRoot, moduleId, footprint, null);

    private static IEnumerable<string> DiscoverProfileDirsReporting(string firefoxRoot, string moduleId, FootprintLog footprint,
        Action<string, Exception>? onDenied)
    {
        var iniPath = Path.Combine(firefoxRoot, "profiles.ini");
        if (!File.Exists(iniPath))
        {
            // Exists() is false for BOTH absent and TCC-denied; only the latter is a finding.
            var denied = BrowserHomes.ProbeDenied(iniPath) ?? BrowserHomes.ProbeDenied(firefoxRoot);
            if (denied is null && Directory.Exists(firefoxRoot))
            {
                try { _ = Directory.GetFileSystemEntries(firefoxRoot); }
                catch (UnauthorizedAccessException ex) { denied = ex; }
                catch (IOException) { }
            }
            if (denied is not null)
                onDenied?.Invoke(firefoxRoot, denied);
            yield break;
        }

        string[] lines;
        try { lines = File.ReadAllLines(iniPath); }
        catch (IOException) { yield break; }
        catch (UnauthorizedAccessException ex) { onDenied?.Invoke(iniPath, ex); yield break; }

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
                   placesPath, scratchDir, moduleId, SubHistory, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (placesConn is not null)
            {
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubHistory,
                    () => Task.FromResult(ReadHistory(placesConn, moduleId, profileDir)), ct, publishLive: false);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubDownloads,
                    () => Task.FromResult(ReadDownloads(placesConn, moduleId, profileDir, ct)), ct, publishLive: false);
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubBookmarks,
                    () => Task.FromResult(ReadBookmarks(placesConn, moduleId, profileDir, ct)), ct, publishLive: false);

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
                   Path.Combine(profileDir, "cookies.sqlite"), scratchDir, moduleId, SubCookies, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (cookiesConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCookies,
                    () => Task.FromResult(ReadCookies(cookiesConn, moduleId, profileDir, context.Footprint)), ct, publishLive: false);
        }

        using (var formConn = await BrowserSqliteAcquisition.OpenAsync(
                   Path.Combine(profileDir, "formhistory.sqlite"), scratchDir, moduleId, SubFormHistory, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode)))
        {
            if (formConn is not null)
                await SubArtifactRunner.RunAsync(moduleId, context, facts, SubFormHistory,
                    () => Task.FromResult(ReadFormHistory(formConn, moduleId, profileDir, ct)), ct, publishLive: false);
        }

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubExtensions,
            () => Task.FromResult(ReadExtensions(moduleId, profileDir)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubSessions,
            () => Task.FromResult(ReadSessionTabs(moduleId, profileDir, context)), ct, publishLive: false);

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubCache,
            () => Task.FromResult(ReadCache2Metadata(moduleId, profileDir, context)), ct, publishLive: false);
    }

    // ---- HTTP cache v2 (cache2/entries) -------------------------------------------------------

    /// <summary>W-FINDING-5: Firefox's cache2 store, which this tool had never parsed. On the real
    /// Windows 11 host `Cache (Metadata)` returned TWO rows, both Edge, while that machine's Firefox
    /// profile held <b>19,499 entries totalling 1.06 GB</b>.
    ///
    /// Worth more than its volume: a cache entry proves content was actually FETCHED, and it survives
    /// a history wipe — places.sqlite can be cleared while cache2 sits untouched beside it.
    ///
    /// AGGREGATED PER SITE (CLAUDE.md §2c), not one row per entry. One page view writes dozens of
    /// cache entries; emitting a row each would inflate one act into many and bury the sites among
    /// their own sprites. Mirrors the Chromium reader's shape so the two report identically.
    ///
    /// WHERE IT LIVES: on Windows the cache is NOT under the roaming profile that holds
    /// places.sqlite — Firefox puts it under AppData\Local\Mozilla\Firefox\Profiles\&lt;same
    /// profile name&gt;. Looking only beside places.sqlite is exactly how the Chromium reader used to
    /// return zero here, so both roots are tried and the profile is matched by NAME.</summary>
    private static IReadOnlyList<Fact> ReadCache2Metadata(string moduleId, string profileDir, CollectionContext context)
    {
        var entriesDir = Cache2EntriesDir(profileDir, context);
        if (entriesDir is null)
            return Array.Empty<Fact>();

        var entryCap = context.LabMode ? RowCap : CacheEntryCapLiveTriage;
        var domains = new Dictionary<string, Cache2DomainStat>(StringComparer.OrdinalIgnoreCase);
        long entryCount = 0, unreadable = 0;
        var sampled = false;
        try
        {
            foreach (var file in Directory.EnumerateFiles(entriesDir))
            {
                if (entryCount >= entryCap) { sampled = true; break; }
                entryCount++;

                if (FirefoxCache2Key.Read(file) is not { } entry) { unreadable++; continue; }
                var host = Uri.TryCreate(entry.Url, UriKind.Absolute, out var u) ? u.Host : null;
                if (string.IsNullOrEmpty(host)) { unreadable++; continue; }

                if (!domains.TryGetValue(host, out var stat))
                {
                    if (domains.Count >= CacheDomainCap) continue;
                    domains[host] = stat = new Cache2DomainStat();
                }
                stat.Entries++;
                stat.Fetches += entry.FetchCount;
                if (entry.LastFetchedUtc is { } lf)
                {
                    if (stat.FirstFetched is null || lf < stat.FirstFetched) stat.FirstFetched = lf;
                    if (stat.LastFetched is null || lf > stat.LastFetched) stat.LastFetched = lf;
                }
                if (entry.PartitionKey is { Length: > 0 } pk) stat.LoadedUnder.Add(pk);
                switch (BrowserSemantics.UrlContentKind(entry.Url))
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
                    ["browser"] = "Firefox",
                    ["profile"] = Path.GetFileName(profileDir),
                    ["domain"] = host,
                    ["site_category"] = BrowserSemantics.SiteCategory(host),
                    ["cached_entries"] = stat.Entries.ToString(),
                    ["total_fetches"] = stat.Fetches.ToString(),
                    ["documents"] = stat.Documents.ToString(),
                    ["images"] = stat.Images.ToString(),
                    ["media"] = stat.Media.ToString(),
                    ["archives"] = stat.Archives.ToString(),
                    ["first_fetched_utc"] = stat.FirstFetched?.ToString("O"),
                    ["last_fetched_utc"] = stat.LastFetched?.ToString("O"),
                    // The TOP-LEVEL site this content was loaded under, which is the forensically
                    // interesting half: it says which page the person was on, not merely which CDN
                    // served a sprite. Firefox records it as the cache key's partitionKey.
                    ["loaded_under_sites"] = stat.LoadedUnder.Count == 0
                        ? null
                        : string.Join(", ", stat.LoadedUnder.OrderBy(x => x, StringComparer.Ordinal).Take(8)),
                }));
        }

        facts.Add(new Fact(moduleId, SubCache, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["browser"] = "Firefox",
                ["profile"] = Path.GetFileName(profileDir),
                ["domain"] = "[cache summary]",
                ["cached_entries"] = sampled ? $"{entryCount}+ (sampled)" : entryCount.ToString(),
                ["disclosure"] =
                    $"{domains.Count} distinct site(s) identified from {entryCount - unreadable} stored item(s) in " +
                    $"'{entriesDir}'; {unreadable} further item(s) carried no readable web address. " +
                    (sampled
                        ? $"Examination STOPPED at {entryCap:N0} item(s) — this profile holds more, so every count " +
                          "here is a SAMPLE, not a total. Entry files are named by hash, so the order they are read " +
                          "in is effectively random with respect to site: every site listed was really visited, but " +
                          "a site's ABSENCE from this list proves nothing. " +
                          (context.LabMode
                              ? "This is the Lab Mode limit."
                              : $"This is the LIVE TRIAGE limit, set so an on-scene pass stays in minutes — walking " +
                                $"{RowCap:N0} entries measured ~1.2 minutes per profile on a real host. Re-run with " +
                                "--lab for the deeper walk.") + " "
                        : "") +
                    (domains.Count >= CacheDomainCap
                        ? $"The site list also reached its {CacheDomainCap}-site limit; items for sites beyond " +
                          "that were counted in the summary but not listed individually. "
                        : "") +
                    "WHY THIS ARTIFACT MATTERS SEPARATELY FROM HISTORY: a cache entry is proof the content was " +
                    "actually FETCHED, and it survives a history wipe — places.sqlite can be cleared while this " +
                    "store sits untouched. Rows are aggregated per site rather than per entry, because one page " +
                    "view writes dozens of entries and reporting each would inflate one act into many. Document, " +
                    "image and media counts come from the web address alone, so an item served from an address " +
                    "with no file extension is not counted in them.",
            }));
        return facts;
    }

    /// <summary>The cache2/entries directory for a profile. Windows keeps it under AppData\Local
    /// while places.sqlite lives under AppData\Roaming; macOS and Linux keep both together.</summary>
    private static string? Cache2EntriesDir(string profileDir, CollectionContext context)
    {
        var candidates = new List<string> { Path.Combine(profileDir, "cache2", "entries") };
        var profileName = Path.GetFileName(profileDir.TrimEnd('\\', '/'));
        if (context.HostOs == HostOs.Windows)
        {
            // Walk up to the ancestor literally named "Roaming" and take ITS parent, rather than
            // counting "..". The counted version shipped wrong — the comment said five hops
            // (Profiles -> Firefox -> Mozilla -> Roaming -> AppData) and the code had four, so it
            // looked under AppData\Roaming\Local and found nothing. It returned zero rows on the
            // real host, which is indistinguishable from "this profile has no cache". Naming the
            // directory we are looking for cannot be miscounted.
            if (AncestorNamed(profileDir, "Roaming") is { } roaming && Directory.GetParent(roaming) is { } appData)
                candidates.Add(Path.Combine(appData.FullName, "Local", "Mozilla", "Firefox", "Profiles",
                                            profileName, "cache2", "entries"));
        }
        else if (context.HostOs == HostOs.MacOS)
        {
            var home = Path.GetFullPath(Path.Combine(profileDir, "..", "..", "..", "..", ".."));
            candidates.Add(Path.Combine(home, "Library", "Caches", "Firefox", "Profiles", profileName, "cache2", "entries"));
        }
        return candidates.FirstOrDefault(Directory.Exists);
    }

    /// <summary>The nearest ancestor directory with this exact name, or null. Used instead of a
    /// counted "../../.." chain, which is the kind of thing that is wrong by one and still compiles.</summary>
    private static string? AncestorNamed(string start, string name)
    {
        for (var dir = new DirectoryInfo(Path.GetFullPath(start)); dir is not null; dir = dir.Parent)
            if (string.Equals(dir.Name, name, StringComparison.OrdinalIgnoreCase))
                return dir.FullName;
        return null;
    }

    private sealed class Cache2DomainStat
    {
        public long Entries, Fetches, Documents, Images, Media, Archives;
        public DateTime? FirstFetched, LastFetched;
        public HashSet<string> LoadedUnder { get; } = new(StringComparer.OrdinalIgnoreCase);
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

    private static IReadOnlyList<Fact> ReadDownloads(SqliteConnection conn, string moduleId, string profileDir, CancellationToken ct)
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
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadBookmarks(SqliteConnection conn, string moduleId, string profileDir, CancellationToken ct)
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
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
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
    private static IReadOnlyList<Fact> ReadFormHistory(SqliteConnection conn, string moduleId, string profileDir, CancellationToken ct)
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
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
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
        var scanTimer = System.Diagnostics.Stopwatch.StartNew();
        var outcome = SqliteDeletedRecords.Scan(placesPath, ct);
        SqliteDeletedRecords.RecordScanTiming(footprint, moduleId, SubDeletedHistory, "Firefox", Path.GetFileName(profileDir), outcome, scanTimer.Elapsed);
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
