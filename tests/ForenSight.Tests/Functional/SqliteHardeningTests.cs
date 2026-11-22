using ForenSight.Core;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Hostile-schema guard, journals never applied, WAL copy refusals, and the page-budget disclosure.</summary>
public sealed class SqliteHardeningTests
{
    private static readonly byte[] Magic = { 0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7 };

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private static object? Scalar(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteScalar();
    }

    private static string MakeDb(string dir, string name = "History")
    {
        var db = Path.Combine(dir, name);
        using var c = new SqliteConnection($"Data Source={db};Pooling=False");
        c.Open();
        Exec(c, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)");
        Exec(c, "INSERT INTO urls (url) VALUES ('https://a.test/')");
        return db;
    }

    [Fact]
    public async Task Hostile_view_is_unreadable_the_table_parses_and_a_runaway_statement_is_stopped_per_statement()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE VIEW spin AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT count(*) AS n FROM r");
            Exec(c, "CREATE TRIGGER t AFTER INSERT ON urls BEGIN SELECT load_extension('/nonexistent'); END");
        }

        var fp = new FootprintLog();
        await using var conn = await BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", fp, CancellationToken.None, TimeSpan.FromMilliseconds(500));
        Assert.NotNull(conn);
        Assert.Equal(0L, Scalar(conn!, "PRAGMA trusted_schema"));
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
        Assert.ThrowsAny<SqliteException>(() => Scalar(conn!, "SELECT n FROM spin")); // a view is never executed

        await Task.Delay(700); // connection age past the budget must not hurt the next, quick statement
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));

        var sw = System.Diagnostics.Stopwatch.StartNew(); // a runaway STATEMENT is interrupted
        Assert.ThrowsAny<SqliteException>(() => Scalar(conn!, "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT count(*) FROM r"));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SQLite_never_reads_or_applies_a_journal_beside_the_target_and_a_super_journal_victim_survives(bool activeHeader)
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        var victim = Path.Combine(target.Path, "EVIDENCE.docx");
        File.WriteAllText(victim, "evidence");
        var name = System.Text.Encoding.UTF8.GetBytes(victim);
        var journal = new List<byte>();
        journal.AddRange(activeHeader ? Magic : new byte[8]);
        journal.AddRange(new byte[512]);
        journal.AddRange(name);
        journal.AddRange(BitConverter.GetBytes(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(name.Length))); // name length, big-endian
        journal.AddRange(new byte[4]);
        journal.AddRange(Magic); // super-journal trailer magic
        File.WriteAllBytes(db + "-journal", journal.ToArray());
        var journalBefore = File.ReadAllBytes(db + "-journal");
        var mainBefore = File.ReadAllBytes(db);

        var fp = new FootprintLog();
        await using (var conn = await BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", fp, CancellationToken.None))
        {
            Assert.NotNull(conn);
            Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
        }
        Assert.True(File.Exists(victim));
        Assert.Equal("evidence", File.ReadAllText(victim));
        Assert.Equal(journalBefore, File.ReadAllBytes(db + "-journal"));
        Assert.Equal(mainBefore, File.ReadAllBytes(db));
        Assert.Empty(Directory.GetFiles(scratch.Path)); // the copy is gone once closed, and no rollback ran anywhere
        var notes = string.Join("\n", fp.Snapshot().Select(e => e.Detail));
        Assert.Contains(activeHeader ? "interrupted transaction" : "no active transaction", notes);
        Assert.Contains("not applied", notes);
    }

    [Fact]
    public async Task A_symlinked_wal_is_refused_not_followed()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        var outside = Path.Combine(target.Path, "other.bin");
        File.WriteAllBytes(outside, new byte[64]);
        File.CreateSymbolicLink(db + "-wal", outside);

        var fp = new FootprintLog();
        await using var conn = await BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", fp, CancellationToken.None);
        Assert.NotNull(conn);
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
        Assert.DoesNotContain(Directory.GetFiles(scratch.Path), f => f.EndsWith("-wal", StringComparison.Ordinal)); // the linked wal was never copied
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("symbolic link"));
    }

    [Fact]
    public async Task A_fifo_posing_as_wal_or_journal_does_not_hang_the_open()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        foreach (var suffix in new[] { "-wal", "-shm", "-journal" })
            using (var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo") { ArgumentList = { db + suffix } })!)
                p.WaitForExit();
        var fp = new FootprintLog();
        var open = BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", fp, CancellationToken.None);
        Assert.Same(open, await Task.WhenAny(open, Task.Delay(TimeSpan.FromSeconds(20))));
        await using var conn = await open;
        Assert.NotNull(conn);
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
    }

    private static async Task<SqliteConnection?> Open(string db, string scratch, FootprintLog fp, TimeSpan? budget = null)
    {
        var open = BrowserSqliteAcquisition.OpenAsync(db, scratch, "t", "Browsing History", fp, CancellationToken.None, budget);
        Assert.Same(open, await Task.WhenAny(open, Task.Delay(TimeSpan.FromSeconds(20))));
        return await open;
    }

    private static void Mkfifo(string path)
    {
        using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("mkfifo") { ArgumentList = { path } })!;
        p.WaitForExit();
    }

    [Fact]
    public async Task A_fifo_as_the_main_db_is_skipped_within_a_bound_and_disclosed()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = Path.Combine(target.Path, "History");
        Mkfifo(db);
        var fp = new FootprintLog();
        Assert.Null(await Open(db, scratch.Path, fp));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("skipped") && e.Detail.Contains("not a regular"));
    }

    [Fact]
    public async Task A_symlinked_main_db_and_a_huge_sparse_main_db_never_fill_scratch_and_are_disclosed()
    {
        if (OperatingSystem.IsWindows())
            return;
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var fp = new FootprintLog();
        var linked = Path.Combine(target.Path, "Linked");
        File.CreateSymbolicLink(linked, "/dev/zero");
        File.WriteAllBytes(linked + "-wal", new byte[1]);
        Assert.Null(await Open(linked, scratch.Path, fp));

        var sparse = MakeDb(target.Path, "Sparse");
        using (var f = new FileStream(sparse, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
            f.SetLength(5L << 30); // sparse 5 GB: over the 4 GB main-copy cap
        File.WriteAllBytes(sparse + "-wal", new byte[40]);
        using (var c = await Open(sparse, scratch.Path, fp))
            Assert.Equal(OperatingSystem.IsMacOS(), c is not null); // over the cap: macOS reads the vetted descriptor, Linux refuses rather than reopen by name
        Assert.Empty(Directory.GetFiles(scratch.Path));
        var notes = string.Join("\n", fp.Snapshot().Select(e => e.Detail));
        Assert.Contains("copy cap", notes);
        Assert.Contains("symbolic link", notes);
    }

    [Fact]
    public async Task A_zeroblob_generated_column_fails_fast_instead_of_allocating()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE g(a, x AS (zeroblob(900000000)))");
            for (var i = 0; i < 6; i++)
                Exec(c, "INSERT INTO g(a) VALUES (1)");
        }
        await using var conn = await Open(db, scratch.Path, new FootprintLog());
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var ex = Assert.ThrowsAny<SqliteException>(() => Scalar(conn!, "SELECT x FROM g"));
        Assert.Contains("too big", ex.Message);
        // printf past the limit either errors or returns a truncated string; it must never hold 900 MB.
        try { Assert.True(Scalar(conn!, "SELECT printf('%*d', 900000000, 1)") is not string r || r.Length <= 64 * 1024 * 1024); }
        catch (SqliteException) { }
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Count_over_a_recursive_view_is_denied_fast_and_a_view_standing_in_for_a_table_is_disclosed()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE VIEW downloads AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT n FROM r");
        }
        var fp = new FootprintLog();
        await using var conn = await Open(db, scratch.Path, fp, TimeSpan.FromSeconds(60));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Assert.ThrowsAny<SqliteException>(() => Scalar(conn!, "SELECT count(*) FROM downloads"));
        Assert.ThrowsAny<SqliteException>(() => Scalar(conn!, "SELECT EXISTS(SELECT 1 FROM downloads)"));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(10));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("'downloads'") && e.Detail.Contains("view"));
    }

    [Fact]
    public void A_stored_manifest_db_is_opened_immutable_and_no_shm_appears_beside_it()
    {
        using var dir = new TempDirectory();
        var db = Path.Combine(dir.Path, "Manifest.db");
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "PRAGMA journal_mode=WAL");
            Exec(c, "CREATE TABLE Files (fileID TEXT)");
            Exec(c, "INSERT INTO Files VALUES ('ab')");
        }
        foreach (var f in Directory.GetFiles(dir.Path).Where(f => f != db))
            File.Delete(f);
        using (var conn = ForenSight.Modules.Mobile.Ios.IosBackup.OpenReadOnly(db, immutable: true))
            Assert.Equal("ab", Scalar(conn, "SELECT fileID FROM Files"));
        Assert.Equal(new[] { db }, Directory.GetFiles(dir.Path));
    }

    [Fact]
    public void Page_budget_shortfall_is_disclosed()
    {
        using var dir = new TempDirectory();
        var db = Path.Combine(dir.Path, "big.db");
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
            Exec(c, "BEGIN");
            for (var i = 0; i < 500; i++)
                Exec(c, $"INSERT INTO t (v) VALUES ('{new string('b', 300)}')");
            Exec(c, "COMMIT");
        }
        var outcome = SqliteDeletedRecords.Scan(db, CancellationToken.None, maxPages: 3);
        Assert.NotNull(outcome.PageBudgetNote);
        Assert.Contains("scanned 3 of", outcome.PageBudgetNote);
        Assert.Contains("(budget reached)", outcome.PageBudgetNote);
        var fp = new FootprintLog();
        SqliteDeletedRecords.RecordFailureFootprint(fp, "t", "x", "B", "P", outcome);
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("budget reached"));
        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("B", "P", outcome, new Dictionary<SqliteRecoverySource, int>());
        Assert.Contains("budget reached", fields["page_budget_note"]);
        Assert.Null(SqliteDeletedRecords.Scan(db, CancellationToken.None).PageBudgetNote);
    }

    // ---- 58f... review/audit round: regular-file opens, copy-through-handle, SQLite-only time, sibling survival ----

    [Fact]
    public void Strict_open_refuses_a_device_a_fifo_a_symlink_and_a_missing_file_without_blocking()
    {
        Assert.Throws<FileNotFoundException>(() => UnlockedFileReader.OpenRegular(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"))));
        if (OperatingSystem.IsWindows())
            return;
        using var dir = new TempDirectory();
        Assert.Throws<IOException>(() => UnlockedFileReader.OpenRegular("/dev/null")); // seekable, so only the fstat check can refuse it
        var fifo = Path.Combine(dir.Path, "pipe");
        Mkfifo(fifo);
        var open = Task.Run(() => Assert.Throws<IOException>(() => UnlockedFileReader.OpenRegular(fifo)));
        Assert.True(open.Wait(TimeSpan.FromSeconds(20)), "a FIFO must not block the open");
        var real = Path.Combine(dir.Path, "real.txt");
        File.WriteAllText(real, "x");
        var link = Path.Combine(dir.Path, "link.txt");
        File.CreateSymbolicLink(link, real);
        Assert.Throws<IOException>(() => UnlockedFileReader.OpenRegular(link));
        using var ok = UnlockedFileReader.OpenRegular(real);
        Assert.Equal(1, ok.Length);
    }

    [Fact]
    public async Task An_empty_wal_counts_as_absent_with_no_footprint_line()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        File.WriteAllBytes(db + "-wal", Array.Empty<byte>());
        var fp = new FootprintLog();
        await using (var conn = await Open(db, scratch.Path, fp))
            Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
        Assert.DoesNotContain(fp.Snapshot(), e => e.Detail.Contains("wal", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task SQLite_reads_the_scratch_copy_of_the_vetted_handle_never_the_target_path()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        await using var conn = await Open(db, scratch.Path, new FootprintLog());
        var opened = (string)Scalar(conn!, "SELECT file FROM pragma_database_list WHERE name = 'main'")!;
        Assert.Equal(Path.GetFileName(scratch.Path), Path.GetFileName(Path.GetDirectoryName(opened))); // SQLite reports the resolved path (/private/var on macOS)
        Assert.EndsWith("_History", opened);
        // Swapping the target path after the open cannot reach SQLite: it holds the copy.
        File.Delete(db);
        if (!OperatingSystem.IsWindows())
            Mkfifo(db);
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
    }

    [Fact]
    public async Task Time_spent_in_csharp_between_rows_never_counts_against_the_budget()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = Path.Combine(target.Path, "big.db");
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
            Exec(c, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 200000) INSERT INTO t (v) SELECT 'row' || i FROM n");
        }
        // 200 ms per statement, 800 ms per store; the reader below spends ~1.5 s in C# inside one statement.
        await using var conn = await Open(db, scratch.Path, new FootprintLog(), TimeSpan.FromMilliseconds(200));
        using var cmd = conn!.CreateCommand();
        cmd.CommandText = "SELECT v FROM t";
        using var r = cmd.ExecuteReader();
        var rows = 0;
        while (r.Read())
            if (++rows % 4000 == 0)
                Thread.Sleep(30);
        Assert.Equal(200000, rows);
    }

    [Fact]
    public async Task Two_hostile_views_on_one_history_are_each_disclosed_per_sub_artifact_and_history_survives()
    {
        using var home = new TempDirectory();
        var profile = Path.Combine(home.Path, "AppData", "Local", "Google", "Chrome", "User Data", "Default");
        Directory.CreateDirectory(profile);
        File.WriteAllText(Path.Combine(profile, "Preferences"), "{}");
        using (var c = new SqliteConnection($"Data Source={Path.Combine(profile, "History")};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER)");
            Exec(c, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time) VALUES ('https://kept.test/', 'Kept', 3, 1, 13300000000000000)");
            Exec(c, "CREATE VIEW downloads AS SELECT url AS target_path, url AS tab_url, 1 AS start_time, 1 AS end_time, 1 AS received_bytes, 1 AS total_bytes FROM urls");
            Exec(c, "CREATE VIEW keyword_search_terms AS SELECT 1 AS keyword_id, id AS url_id, url AS term, url AS normalized_term FROM urls");
        }

        var context = Context(home.Path, out var output);
        using (output)
        {
            var facts = await new ForenSight.Modules.Crossplatform.BrowserArtifactsModule().CollectAsync(context, CancellationToken.None);
            Assert.Contains(facts, f => f.SubArtifact == "Browsing History" && f.Fields.Values.Contains("https://kept.test/"));
            Assert.DoesNotContain(facts, f => f.SubArtifact is "Downloads" or "Search Terms");
        }
        var notes = context.Footprint.Snapshot().Select(e => e.Detail).ToList();
        Assert.Contains(notes, n => n.StartsWith("Downloads: skipped") && n.Contains("view"));
        Assert.Contains(notes, n => n.StartsWith("Search Terms: skipped") && n.Contains("view")); // refused, so the schema-variant fallback never ran
        Assert.Contains(notes, n => n.Contains("'downloads'") && n.Contains("'keyword_search_terms'")); // up-front view list
    }

    [Fact]
    public async Task Crossing_the_per_store_ceiling_discloses_every_sub_artifact_it_stops()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = Path.Combine(target.Path, "big.db");
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE t (id INTEGER PRIMARY KEY)");
            Exec(c, "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1200) INSERT INTO t SELECT i FROM n");
        }
        const string heavy = "SELECT count(*) FROM t a, t b";
        var fastest = TimeSpan.MaxValue;
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False;Mode=ReadOnly"))
        {
            c.Open();
            for (var i = 0; i < 3; i++) { var sw = System.Diagnostics.Stopwatch.StartNew(); Scalar(c, heavy); if (sw.Elapsed < fastest) fastest = sw.Elapsed; }   // fastest of 3: a cold first run overstated the budget and the ceiling was never crossed (osx-arm64 CI, v0.9.11)
        }
        // Each statement fits its budget (3x its measured time); the store ceiling (4 budgets) is crossed after ~12 of the 24.
        var budget = TimeSpan.FromTicks(Math.Max(fastest.Ticks * 3, TimeSpan.FromMilliseconds(30).Ticks));

        var context = Context(target.Path, out var output);
        using (output)
        {
            await using var conn = await BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Store", context.Footprint, CancellationToken.None, budget);
            var facts = new List<Fact>();
            var subs = Enumerable.Range(0, 24).Select(i => $"Part {i:00}").ToList();
            foreach (var sub in subs)
                await SubArtifactRunner.RunAsync("t", context, facts, sub, () =>
                {
                    Scalar(conn!, heavy);
                    return Task.FromResult<IReadOnlyList<Fact>>(new[] { new Fact("t", sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>()) });
                }, CancellationToken.None);
            var notes = context.Footprint.Snapshot().Select(e => e.Detail).ToList();
            var stopped = subs.Where(sub => notes.Any(n => n.StartsWith($"{sub}: skipped") && n.Contains("time budget"))).ToList();
            Assert.NotEmpty(stopped);
            Assert.All(subs, sub => Assert.True(facts.Any(f => f.SubArtifact == sub) ^ stopped.Contains(sub), sub)); // every sub-artifact is either read or disclosed, never silently lost
            Assert.Equal(subs.TakeLast(3), stopped.TakeLast(3)); // once crossed, every later one is stopped and disclosed
        }
    }

    [Fact]
    public void Strict_open_reads_a_known_regular_file_on_every_host()
    {
        // Tripwire for a wrong stat layout (e.g. the 32-bit-inode fstat on Intel macOS), which refuses ordinary files as FIFO/device.
        var self = typeof(SqliteHardeningTests).Assembly.Location;
        using var s = UnlockedFileReader.OpenRegular(self);
        Assert.Equal(new FileInfo(self).Length, s.Length);
    }

    [Fact]
    public async Task Without_a_scratch_copy_the_target_is_never_reopened_by_name()
    {
        using var target = new TempDirectory();
        var db = MakeDb(target.Path);
        var fp = new FootprintLog();
        await using var conn = await Open(db, string.Empty, fp);
        if (!OperatingSystem.IsMacOS())
        {
            Assert.Null(conn); // Linux /proc/self/fd is resolved back to the path by SQLite, so the store is refused
            Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("not read", StringComparison.OrdinalIgnoreCase) && e.Detail.Contains("by name is refused"));
            return;
        }
        Assert.StartsWith("/dev/fd/", (string)Scalar(conn!, "SELECT file FROM pragma_database_list WHERE name = 'main'")!);
        File.Delete(db);
        Mkfifo(db); // a swap after the open never reaches SQLite: it holds the vetted descriptor
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("/dev/fd"));
    }

    [Fact]
    public async Task A_cancelled_copy_leaves_no_partial_file_in_scratch()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = MakeDb(target.Path);
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", new FootprintLog(), cts.Token));
        Assert.Empty(Directory.GetFiles(scratch.Path));
    }

    private static CollectionContext Context(string home, out TempDirectory output)
    {
        output = new TempDirectory();
        return new CollectionContext
        {
            TargetPath = output.Path,
            OutputDirectory = output.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.Windows,
            HomeDirectoryOverride = home,
            PublishFacts = _ => { },
        };
    }
}
