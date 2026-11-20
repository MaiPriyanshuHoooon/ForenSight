using System.Reflection;
using System.Runtime.InteropServices;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.MacOS;
using Microsoft.Data.Sqlite;
using Xunit;
using static ForenSight.Tests.Functional.SqlitePageFixtures;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Collector-level coverage for A7 (browser deleted-history recovery): each browser's own
/// "does this decoded cell look like my schema" matcher, run against BYTES A REAL SQLITE WRITER
/// PRODUCED (never hand-built cells) — the exact discipline that would have caught the original
/// rowid-alias bug (Microsoft.Data.Sqlite writes an explicit serial-type-0 NULL placeholder for
/// an INTEGER PRIMARY KEY rowid-alias column, so a hand-built cell that "helpfully" omits it
/// would have let a broken off-by-one matcher pass). <c>ReadDeletedHistory</c> is private on
/// each internal collector type; invoked here via reflection, the same established technique as
/// <see cref="BrowserProfileDiscoveryTests"/> — no production code changes needed.
/// </summary>
public sealed class BrowserDeletedHistoryRecoveryTests
{
    // ---- Chromium: rowid-alias trap + "only real deletions" ---------------------------------
    //
    // A plain rollback-mode DELETE turned out NOT to exercise real recovery here: SQLite's
    // dropCell() overwrites the FIRST 4 bytes of a freed region with the freeblock's own
    // [next-pointer, size] header (SQLite file-format spec, freeblock structure) — which on a
    // small single-row delete usually destroys exactly the payload-length/rowid varints a fresh
    // decode needs, so <c>ScanAllocatedPageFreeSpace</c>'s freeblock heuristic legitimately finds
    // nothing to decode there (confirmed empirically against a real Microsoft.Data.Sqlite-written
    // file before writing this suite — see the report for a canonical repro). Real recovery in
    // this suite instead uses WAL mode: every browser's actual on-disk history store runs in WAL
    // by default, and a deleted row usually survives in an EARLIER, not-yet-checkpointed WAL
    // frame (the whole reason the WAL source exists at all) — the SAME realistic mechanism a real
    // "browser was open, user cleared one history entry, evidence still in the WAL" scene has.
    [Fact]
    public async Task Chromium_recovers_a_genuinely_deleted_row_from_a_real_sqlite_writer_and_never_reports_a_still_live_row()
    {
        using var dir = new TempDirectory();
        var historyPath = Path.Combine(dir.Path, "History");

        await using var conn = new SqliteConnection($"Data Source={historyPath}");
        await conn.OpenAsync();
        await Exec(conn, "PRAGMA journal_mode=WAL;");
        await Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)");
        await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/kept-one', 'Kept One', 4, 1, 13360000000000000, 0)");
        await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/will-be-deleted', 'Deleted Page', 2, 0, 13360000000000001, 0)");
        // Deleted BEFORE the next insert, each as its own autocommit WAL frame, so the deleted
        // row is live in exactly ONE historical frame (not several) — a raw multi-frame WAL scan
        // legitimately surfaces the SAME still-live row once per frame it appears in, so a row
        // that stayed live across several commits before this point would fairly recover more
        // than once; keeping this fixture to one frame keeps the assertion below unambiguous.
        await Exec(conn, "DELETE FROM urls WHERE url = 'https://example.invalid/will-be-deleted'");
        await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/kept-two', 'Kept Two', 1, 0, 13360000000000002, 0)");
        // Deliberately NOT disposed before Scan runs: closing the last connection to a WAL-mode
        // DB auto-checkpoints, which would collapse the WAL to the post-delete state and erase
        // the pre-delete frame this test depends on (same discipline as
        // BrowserSqliteAcquisitionTests' WAL-pending-row fixture).

        var facts = await InvokeChromiumReadDeletedHistory(conn, "test.browser", "Chrome", dir.Path, historyPath, new FootprintLog());

        var recovered = facts.Where(f => f.SubArtifact == "Deleted History (Recovered)").ToList();
        var recoveredRow = Assert.Single(recovered);
        Assert.Equal("https://example.invalid/will-be-deleted", recoveredRow.Fields["url"]);
        Assert.Equal("Deleted Page", recoveredRow.Fields["title"]);

        // Never the two rows that are still live and unchanged.
        Assert.DoesNotContain(recovered, f => f.Fields["url"] == "https://example.invalid/kept-one");
        Assert.DoesNotContain(recovered, f => f.Fields["url"] == "https://example.invalid/kept-two");

        var disclosure = Assert.Single(facts, f => f.SubArtifact == "Recoverability Disclosure");
        Assert.True(disclosure.Fields.ContainsKey("freelist_leaf_pages")); // the measured fact, never the blanket placeholder
        // Every WAL frame that touched page 2 carries a FULL page image, so a still-live row
        // legitimately gets re-matched once per such frame — only the count being positive is
        // asserted here, not an exact figure that would be pinned to WAL frame-accumulation
        // details this test doesn't otherwise care about.
        Assert.True(int.Parse(disclosure.Fields["rows_matched_wal"]!) >= 1);

        var totalMatched = disclosure.Fields.Where(f => f.Key.StartsWith("rows_matched_", StringComparison.Ordinal) && f.Key != "rows_matched_but_still_live" && f.Key != "rows_matched_note")
            .Sum(f => int.Parse(f.Value!));
        var suppressed = int.Parse(disclosure.Fields["rows_matched_but_still_live"]!);
        Assert.Equal(recovered.Count, totalMatched - suppressed);
    }

    [Fact]
    public async Task Chromium_rowid_reuse_with_a_different_url_is_reported_as_a_deletion_of_the_old_value()
    {
        using var dir = new TempDirectory();
        var historyPath = Path.Combine(dir.Path, "History");

        await using (var conn = new SqliteConnection($"Data Source={historyPath}"))
        {
            await conn.OpenAsync();
            await Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)");
            // The ONLY live row: rowid 100 currently points at "new-owner-of-100".
            await Exec(conn, "INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES (100, 'https://example.invalid/new-owner-of-100', 'New', 1, 0, 13360000000000002, 0)");
        }
        SqliteConnection.ClearAllPools();

        // Deterministically append a hand-built freelist leaf holding the OLD content that used
        // to live at the SAME rowid 100 — reproduces "the rowid was freed and reused" without
        // depending on SQLite's own allocator to reuse (or not reuse) a specific freeblock,
        // which would make an organic delete+reinsert test flaky.
        var oldCell = BuildCell(100,
            NullColumn(),
            Text("https://example.invalid/old-owner-of-100"),
            Text("Old"),
            Int8(9),
            Int8(2),
            Int64(13360000000000000),
            IntZero());
        AppendFreelistLeaf(historyPath, oldCell);

        await using var liveConn = new SqliteConnection($"Data Source={historyPath};Mode=ReadOnly");
        await liveConn.OpenAsync();

        var facts = await InvokeChromiumReadDeletedHistory(liveConn, "test.browser", "Chrome", dir.Path, historyPath, new FootprintLog());

        var recovered = facts.Where(f => f.SubArtifact == "Deleted History (Recovered)").ToList();
        var recoveredRow = Assert.Single(recovered);
        Assert.Equal("https://example.invalid/old-owner-of-100", recoveredRow.Fields["url"]);
        Assert.Equal("100", recoveredRow.Fields["rowid"]);
    }

    // ---- Firefox: NULL rowid-alias placeholder + variable moz_places column count ------------
    [Fact]
    public async Task Firefox_recovers_a_genuinely_deleted_moz_places_row_from_a_real_sqlite_writer()
    {
        using var dir = new TempDirectory();
        var placesPath = Path.Combine(dir.Path, "places.sqlite");

        await using var conn = new SqliteConnection($"Data Source={placesPath}");
        await conn.OpenAsync();
        await Exec(conn, "PRAGMA journal_mode=WAL;");
        await Exec(conn,
            """
            CREATE TABLE moz_places (
              id INTEGER PRIMARY KEY, url TEXT, title TEXT, rev_host TEXT, visit_count INTEGER DEFAULT 0,
              hidden INTEGER DEFAULT 0, typed INTEGER DEFAULT 0, frecency INTEGER DEFAULT 0,
              last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0, url_hash INTEGER DEFAULT 0,
              description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER)
            """);
        await Exec(conn,
            "INSERT INTO moz_places (url, title, rev_host, visit_count, hidden, typed, frecency, last_visit_date, guid) " +
            "VALUES ('https://example.invalid/ff-kept', 'FF Kept', 'moc.invalid.elpmaxe.', 3, 0, 0, 100, 1700000000000000, 'kept00000001')");
        await Exec(conn,
            "INSERT INTO moz_places (url, title, rev_host, visit_count, hidden, typed, frecency, last_visit_date, guid) " +
            "VALUES ('https://example.invalid/ff-deleted', 'FF Deleted', 'moc.invalid.elpmaxe.', 1, 0, 0, 50, 1700000005000000, 'delt00000001')");
        // Deleted before any further insert touches the same page — see the Chromium test above
        // for why (a plain rollback-mode delete does not survive as a decodable freeblock cell;
        // WAL mode's earlier full-page frame is the realistic recovery mechanism here).
        await Exec(conn, "DELETE FROM moz_places WHERE url = 'https://example.invalid/ff-deleted'");

        var facts = await InvokeFirefoxReadDeletedHistory(conn, "test.browser", dir.Path, placesPath, new FootprintLog());

        var recovered = facts.Where(f => f.SubArtifact == "Deleted History (Recovered)").ToList();
        var recoveredRow = Assert.Single(recovered);
        Assert.Equal("https://example.invalid/ff-deleted", recoveredRow.Fields["url"]);
        Assert.DoesNotContain(recovered, f => f.Fields["url"] == "https://example.invalid/ff-kept");
    }

    // ---- Safari: REAL float64 visit_time + dedup-by-live-id-presence (not by content) --------
    [Fact]
    public async Task Safari_recovers_a_genuinely_deleted_history_visits_row_and_never_reports_a_still_live_visit_id()
    {
        using var dir = new TempDirectory();
        var historyDbPath = Path.Combine(dir.Path, "History.db");

        await using var conn = new SqliteConnection($"Data Source={historyDbPath}");
        await conn.OpenAsync();
        await Exec(conn, "PRAGMA journal_mode=WAL;");
        await Exec(conn, "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)");
        await Exec(conn,
            """
            CREATE TABLE history_visits (
              id INTEGER PRIMARY KEY, history_item INTEGER NOT NULL, visit_time REAL NOT NULL, title TEXT,
              load_successful INTEGER, http_non_get INTEGER, synthesized INTEGER, redirect_source INTEGER,
              redirect_destination INTEGER, origin INTEGER, generation INTEGER, attributes INTEGER, score INTEGER)
            """);
        await Exec(conn, "INSERT INTO history_items (id, url) VALUES (1, 'https://example.invalid/safari-kept')");
        await Exec(conn, "INSERT INTO history_items (id, url) VALUES (2, 'https://example.invalid/safari-deleted')");
        await Exec(conn, "INSERT INTO history_visits (history_item, visit_time, title, load_successful, http_non_get, synthesized, redirect_source, redirect_destination, origin, generation, attributes, score) " +
                          "VALUES (1, 700000000.5, 'Safari Kept', 1, 0, 0, 0, 0, 0, 0, 0, 0)");
        await Exec(conn, "INSERT INTO history_visits (history_item, visit_time, title, load_successful, http_non_get, synthesized, redirect_source, redirect_destination, origin, generation, attributes, score) " +
                          "VALUES (2, 700000005.5, 'Safari Deleted', 1, 0, 0, 0, 0, 0, 0, 0, 0)");
        // Deleted before any further insert touches the same page — see the Chromium test above
        // for why a plain rollback-mode delete does not reliably survive as a decodable freeblock
        // cell; the earlier, still-intact WAL frame is the realistic recovery path exercised here.
        await Exec(conn, "DELETE FROM history_visits WHERE history_item = 2");

        var facts = await InvokeSafariReadDeletedHistory(conn, "test.browser", historyDbPath, new FootprintLog());

        var recovered = facts.Where(f => f.SubArtifact == "Deleted History (Recovered)").ToList();
        var recoveredRow = Assert.Single(recovered);
        Assert.Equal("https://example.invalid/safari-deleted", recoveredRow.Fields["url"]);
        Assert.DoesNotContain(recovered, f => f.Fields["url"] == "https://example.invalid/safari-kept");
        Assert.Null(recoveredRow.Fields["url_resolution"]);
    }

    // ---- Lab-Mode gate, per profile (§5 #8) ---------------------------------------------------
    [Fact]
    public async Task Chromium_emits_no_deleted_history_or_measured_disclosure_in_live_triage_but_both_under_lab_mode()
    {
        using var profileDir = new TempDirectory();
        using var scratchDir = new TempDirectory();
        var historyPath = Path.Combine(profileDir.Path, "History");

        // Kept open (WAL mode) across BOTH CollectProfileAsync calls below: BrowserSqliteAcquisition
        // reads this file via its own read-only scratch copy every time it's invoked, so the
        // fixture's WAL frames must still be on disk (not auto-checkpointed away) for the SECOND,
        // Lab-Mode call to see the same pre-delete frame the first call was gated away from.
        await using var conn = new SqliteConnection($"Data Source={historyPath}");
        await conn.OpenAsync();
        await Exec(conn, "PRAGMA journal_mode=WAL;");
        await Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)");
        await Exec(conn, "INSERT INTO urls (url, title, last_visit_time) VALUES ('https://example.invalid/gate-deleted', 'Gate Deleted', 13360000000000000)");
        await Exec(conn, "DELETE FROM urls WHERE url = 'https://example.invalid/gate-deleted'");

        var liveTriageFacts = await InvokeChromiumCollectProfileAsync(
            "test.browser", "Chrome", profileDir.Path, scratchDir.Path, labMode: false);
        Assert.DoesNotContain(liveTriageFacts, f => f.SubArtifact == "Deleted History (Recovered)");
        Assert.DoesNotContain(liveTriageFacts, f => f.SubArtifact == "Recoverability Disclosure");

        var labModeFacts = await InvokeChromiumCollectProfileAsync(
            "test.browser", "Chrome", profileDir.Path, scratchDir.Path, labMode: true);
        Assert.Contains(labModeFacts, f => f.SubArtifact == "Deleted History (Recovered)" && f.Fields["url"] == "https://example.invalid/gate-deleted");
        var measuredDisclosure = Assert.Single(labModeFacts, f => f.SubArtifact == "Recoverability Disclosure");
        Assert.True(measuredDisclosure.Fields.ContainsKey("freelist_leaf_pages"),
            "the Lab-Mode disclosure must be the MEASURED per-profile fact, not the blanket Live-Triage placeholder");
    }

    [Fact]
    public async Task Firefox_emits_no_deleted_history_in_live_triage_but_does_under_lab_mode()
    {
        using var profileDir = new TempDirectory();
        using var scratchDir = new TempDirectory();
        var placesPath = Path.Combine(profileDir.Path, "places.sqlite");

        await using var conn = new SqliteConnection($"Data Source={placesPath}");
        await conn.OpenAsync();
        await Exec(conn, "PRAGMA journal_mode=WAL;");
        await Exec(conn, "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, rev_host TEXT, visit_count INTEGER, hidden INTEGER, typed INTEGER, frecency INTEGER, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER, url_hash INTEGER, description TEXT, preview_image_url TEXT, site_name TEXT, origin_id INTEGER)");
        await Exec(conn, "INSERT INTO moz_places (url, title, rev_host, visit_count, hidden, typed, frecency, last_visit_date, guid) VALUES ('https://example.invalid/ff-gate-deleted', 'Gate', 'x', 1, 0, 0, 0, 1700000000000000, 'g')");
        await Exec(conn, "DELETE FROM moz_places WHERE url = 'https://example.invalid/ff-gate-deleted'");

        var liveTriageFacts = await InvokeFirefoxCollectProfileAsync("test.browser", profileDir.Path, scratchDir.Path, labMode: false);
        Assert.DoesNotContain(liveTriageFacts, f => f.SubArtifact == "Deleted History (Recovered)");

        var labModeFacts = await InvokeFirefoxCollectProfileAsync("test.browser", profileDir.Path, scratchDir.Path, labMode: true);
        Assert.Contains(labModeFacts, f => f.SubArtifact == "Deleted History (Recovered)" && f.Fields["url"] == "https://example.invalid/ff-gate-deleted");
    }

    [Fact]
    public async Task Chromium_emits_an_unexamined_disclosure_under_lab_mode_when_the_store_cannot_even_be_opened()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || Environment.UserName == "root")
            return;

        using var profileDir = new TempDirectory();
        using var scratchDir = new TempDirectory();
        var historyPath = Path.Combine(profileDir.Path, "History");
        File.WriteAllBytes(historyPath, "SQLite format 3\0"u8.ToArray());
        File.SetUnixFileMode(historyPath, UnixFileMode.None);

        var labModeFacts = await InvokeChromiumCollectProfileAsync("test.browser", "Chrome", profileDir.Path, scratchDir.Path, labMode: true);

        var disclosure = Assert.Single(labModeFacts, f => f.SubArtifact == "Recoverability Disclosure");
        Assert.Equal("true", disclosure.Fields["read_failed"]);
        Assert.DoesNotContain(labModeFacts, f => f.SubArtifact == "Deleted History (Recovered)");
    }

    [Fact]
    public async Task Chromium_recovery_pass_that_throws_mid_query_still_emits_an_unexamined_disclosure_never_a_crash()
    {
        using var dir = new TempDirectory();
        var historyPath = Path.Combine(dir.Path, "History");

        await using (var setup = new SqliteConnection($"Data Source={historyPath}"))
        {
            await setup.OpenAsync();
            await Exec(setup, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0)");
            await Exec(setup, "INSERT INTO urls (id, url, title, visit_count, typed_count, last_visit_time, hidden) VALUES (200, 'https://example.invalid/still-here', 'Still Here', 1, 0, 13360000000000002, 0)");
        }
        SqliteConnection.ClearAllPools();

        var oldCell = BuildCell(200,
            NullColumn(), Text("https://example.invalid/old-owner-of-200"), Text("Old"),
            Int8(9), Int8(2), Int64(13360000000000000), IntZero());
        AppendFreelistLeaf(historyPath, oldCell);

        var neverOpenedConn = new SqliteConnection($"Data Source={historyPath};Mode=ReadOnly");

        var footprint = new FootprintLog();
        var facts = await InvokeChromiumReadDeletedHistory(neverOpenedConn, "test.browser", "Chrome", dir.Path, historyPath, footprint);

        var disclosure = Assert.Single(facts, f => f.SubArtifact == "Recoverability Disclosure");
        Assert.Equal("true", disclosure.Fields["read_failed"]);
        Assert.DoesNotContain(facts, f => f.SubArtifact == "Deleted History (Recovered)");
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("recovery pass"));

        neverOpenedConn.Dispose();
    }

    [Fact]
    public async Task Safari_resync_recovered_visit_states_the_url_was_joined_from_the_live_table_not_recovered_with_the_record()
    {
        using var dir = new TempDirectory();
        var historyDbPath = Path.Combine(dir.Path, "History.db");

        await using (var conn = new SqliteConnection($"Data Source={historyDbPath}"))
        {
            await conn.OpenAsync();
            await Exec(conn, "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT)");
            await Exec(conn,
                """
                CREATE TABLE history_visits (
                  id INTEGER PRIMARY KEY, history_item INTEGER NOT NULL, visit_time REAL NOT NULL, title TEXT,
                  load_successful INTEGER, http_non_get INTEGER, synthesized INTEGER, redirect_source INTEGER,
                  redirect_destination INTEGER, origin INTEGER, generation INTEGER, attributes INTEGER, score INTEGER)
                """);
            await Exec(conn, "INSERT INTO history_items (id, url) VALUES (7, 'https://example.invalid/resync-target')");
        }
        SqliteConnection.ClearAllPools();

        var pageSize = ReadDbPageSize(historyDbPath);
        var gapRecord = BuildRecordPayload(
            NullColumn(), Int8(7), Float64(700000005.5), Text("Resync Visit"),
            IntZero(), IntZero(), IntZero(), IntZero(), IntZero(), IntZero());
        AppendAllocatedPageWithGapRecord(historyDbPath, pageSize, gapRecord);

        await using var liveConn = new SqliteConnection($"Data Source={historyDbPath};Mode=ReadOnly");
        await liveConn.OpenAsync();

        var facts = await InvokeSafariReadDeletedHistory(liveConn, "test.browser", historyDbPath, new FootprintLog());

        var recovered = facts.Where(f => f.SubArtifact == "Deleted History (Recovered)").ToList();
        var row = Assert.Single(recovered);
        Assert.Equal("https://example.invalid/resync-target", row.Fields["url"]);
        Assert.NotNull(row.Fields["url_resolution"]);
        // The substance under test is that the row says the address was matched in, not recovered —
        // the internal join key is no longer echoed into the report.
        Assert.Contains("not recovered with the record itself", row.Fields["url_resolution"]!);
        Assert.Contains("Treat it as uncertain", row.Fields["url_resolution"]!);
    }

    [Fact]
    public void LooksLikeFirefoxPlacesRow_rejects_a_shape_matching_row_with_no_plausible_date_in_any_integer_column()
    {
        var cell = new SqliteRecoveredCell(1, new List<SqliteValue>
        {
            SqliteValue.Null,
            SqliteValue.Text("https://example.invalid/no-date-anywhere"),
            SqliteValue.Text("No Date Title"),
            SqliteValue.Text("moc.invalid.elpmaxe."),
            SqliteValue.Integer(0),
            SqliteValue.Integer(0),
            SqliteValue.Integer(0),
            SqliteValue.Integer(long.MaxValue / 10 + 1),
            SqliteValue.Integer(-1),
        }, SqliteRecoverySource.Freeblock, 5, null);

        var method = typeof(FirefoxBrowserCollector).GetMethod("LooksLikeFirefoxPlacesRow", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(FirefoxBrowserCollector), "LooksLikeFirefoxPlacesRow");
        var args = new object?[] { cell, null, null, null, null };
        var result = (bool)method.Invoke(null, args)!;

        Assert.False(result);
    }

    // ---- reflection plumbing -------------------------------------------------------------------
    private static async Task<IReadOnlyList<Fact>> InvokeChromiumReadDeletedHistory(
        SqliteConnection conn, string moduleId, string browser, string profileDir, string historyPath, FootprintLog footprint)
    {
        var method = typeof(ChromiumBrowserCollector).GetMethod("ReadDeletedHistory", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(ChromiumBrowserCollector), "ReadDeletedHistory");
        return await Task.FromResult((IReadOnlyList<Fact>)method.Invoke(null, new object?[] { conn, moduleId, browser, profileDir, historyPath, footprint, CancellationToken.None })!);
    }

    private static async Task<IReadOnlyList<Fact>> InvokeFirefoxReadDeletedHistory(
        SqliteConnection conn, string moduleId, string profileDir, string placesPath, FootprintLog footprint)
    {
        var method = typeof(FirefoxBrowserCollector).GetMethod("ReadDeletedHistory", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(FirefoxBrowserCollector), "ReadDeletedHistory");
        return await Task.FromResult((IReadOnlyList<Fact>)method.Invoke(null, new object?[] { conn, moduleId, profileDir, placesPath, footprint, CancellationToken.None })!);
    }

    private static async Task<IReadOnlyList<Fact>> InvokeSafariReadDeletedHistory(
        SqliteConnection conn, string moduleId, string historyDbPath, FootprintLog footprint)
    {
        var method = typeof(SafariBrowserCollector).GetMethod("ReadDeletedHistory", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(SafariBrowserCollector), "ReadDeletedHistory");
        return await Task.FromResult((IReadOnlyList<Fact>)method.Invoke(null, new object?[] { conn, moduleId, historyDbPath, footprint, CancellationToken.None })!);
    }

    private static async Task<IReadOnlyList<Fact>> InvokeChromiumCollectProfileAsync(
        string moduleId, string browser, string profileDir, string scratchDir, bool labMode)
    {
        var method = typeof(ChromiumBrowserCollector).GetMethod("CollectProfileAsync", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(ChromiumBrowserCollector), "CollectProfileAsync");
        var facts = new List<Fact>();
        var context = NewContext(labMode);
        var task = (Task)method.Invoke(null, new object?[] { moduleId, browser, profileDir, null, scratchDir, facts, context, CancellationToken.None })!;
        await task;
        return facts;
    }

    private static async Task<IReadOnlyList<Fact>> InvokeFirefoxCollectProfileAsync(
        string moduleId, string profileDir, string scratchDir, bool labMode)
    {
        var method = typeof(FirefoxBrowserCollector).GetMethod("CollectProfileAsync", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(FirefoxBrowserCollector), "CollectProfileAsync");
        var facts = new List<Fact>();
        var context = NewContext(labMode);
        var task = (Task)method.Invoke(null, new object?[] { moduleId, profileDir, scratchDir, facts, context, CancellationToken.None })!;
        await task;
        return facts;
    }

    private static CollectionContext NewContext(bool labMode)
    {
        var placeholder = Path.GetTempPath();
        return new CollectionContext
        {
            TargetPath = placeholder,
            OutputDirectory = placeholder,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            LabMode = labMode,
        };
    }

    /// <summary>Appends a hand-built freelist trunk+leaf pair to the END of a REAL, already
    /// SQLite-written database file, and patches the header's declared page count / freelist
    /// trunk pointer to include them — deterministically reproduces "this rowid's old bytes
    /// still sit in freed space" without depending on SQLite's own allocator to reuse (or not
    /// reuse) a specific freeblock on delete+reinsert, which would make that scenario flaky.</summary>
    private static void AppendFreelistLeaf(string dbPath, byte[] cell)
    {
        var bytes = File.ReadAllBytes(dbPath);
        int pageSize = (bytes[16] << 8) | bytes[17];
        if (pageSize == 1) pageSize = 65536;
        long pageCount = ReadU32(bytes, 28);

        var trunkPageNumber = pageCount + 1;
        var leafPageNumber = pageCount + 2;
        var trunk = BuildFreelistTrunkPage(pageSize, nextTrunk: 0, leafPageNumbers: new[] { leafPageNumber });
        var leaf = BuildTableLeafPage(pageSize, isPage1: false, cells: new[] { cell });

        var newBytes = new byte[bytes.Length + pageSize * 2];
        bytes.CopyTo(newBytes, 0);
        trunk.CopyTo(newBytes, bytes.Length);
        leaf.CopyTo(newBytes, bytes.Length + pageSize);

        WriteU32(newBytes, 28, leafPageNumber);
        WriteU32(newBytes, 32, trunkPageNumber);
        File.WriteAllBytes(dbPath, newBytes);
    }

    private static void AppendAllocatedPageWithGapRecord(string dbPath, int pageSize, byte[] gapRecordPayload)
    {
        var bytes = File.ReadAllBytes(dbPath);
        long pageCount = ReadU32(bytes, 28);
        var newPageNumber = pageCount + 1;

        var page = new byte[pageSize];
        page[0] = 0x0d;
        gapRecordPayload.CopyTo(page, 8);

        var newBytes = new byte[bytes.Length + pageSize];
        bytes.CopyTo(newBytes, 0);
        page.CopyTo(newBytes, bytes.Length);

        WriteU32(newBytes, 28, newPageNumber);
        File.WriteAllBytes(dbPath, newBytes);
    }

    private static int ReadDbPageSize(string dbPath)
    {
        var header = new byte[18];
        using var fs = File.OpenRead(dbPath);
        var total = 0;
        while (total < header.Length)
            total += fs.Read(header, total, header.Length - total);
        int pageSize = (header[16] << 8) | header[17];
        return pageSize == 1 ? 65536 : pageSize;
    }

    private static long ReadU32(byte[] buf, int offset) =>
        ((long)buf[offset] << 24) | ((long)buf[offset + 1] << 16) | ((long)buf[offset + 2] << 8) | buf[offset + 3];

    private static void WriteU32(byte[] buf, int offset, long value)
    {
        buf[offset] = (byte)(value >> 24);
        buf[offset + 1] = (byte)(value >> 16);
        buf[offset + 2] = (byte)(value >> 8);
        buf[offset + 3] = (byte)value;
    }

    private static async Task Exec(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }
}
