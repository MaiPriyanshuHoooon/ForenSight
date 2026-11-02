using ForenSight.Core;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

[CollectionDefinition("SqliteGlobals", DisableParallelization = true)]
public sealed class SqliteGlobalsCollection;

/// <summary>Hostile-schema guard, hot-journal rollback on scratch, and the page-budget disclosure.</summary>
[Collection("SqliteGlobals")]
public sealed class SqliteHardeningTests
{
    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private static void Dup(string from, string to)
    {
        using var i = UnlockedFileReader.OpenRead(from);
        using var o = File.Create(to);
        i.CopyTo(o);
    }

    private static object? Scalar(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        return cmd.ExecuteScalar();
    }

    [Fact]
    public async Task Hostile_view_and_trigger_still_parse_and_a_runaway_query_is_interrupted()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var db = Path.Combine(target.Path, "History");
        using (var c = new SqliteConnection($"Data Source={db};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)");
            Exec(c, "INSERT INTO urls (url) VALUES ('https://a.test/')");
            Exec(c, "CREATE VIEW evil AS SELECT load_extension('/nonexistent') AS x");
            Exec(c, "CREATE VIEW spin AS WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT count(*) AS n FROM r");
            Exec(c, "CREATE TRIGGER t AFTER INSERT ON urls BEGIN SELECT load_extension('/nonexistent'); END");
        }

        var fp = new FootprintLog();
        await using var conn = await BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", fp, CancellationToken.None, TimeSpan.FromMilliseconds(300));
        Assert.NotNull(conn);
        Assert.Equal(0L, Scalar(conn!, "PRAGMA trusted_schema"));
        Assert.Equal("https://a.test/", Scalar(conn!, "SELECT url FROM urls"));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        await Task.Delay(350); // let the budget lapse
        Assert.ThrowsAny<SqliteException>(() => Scalar(conn!, "SELECT n FROM spin"));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30));
    }

    [Fact]
    public async Task Hot_rollback_journal_is_rolled_back_on_scratch_only_and_disclosed()
    {
        using var work = new TempDirectory();
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var src = Path.Combine(work.Path, "store.db");
        var db = Path.Combine(target.Path, "store.db");
        using (var c = new SqliteConnection($"Data Source={src};Pooling=False"))
        {
            c.Open();
            Exec(c, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
            Exec(c, "BEGIN");
            for (var i = 0; i < 3000; i++)
                Exec(c, $"INSERT INTO t (v) VALUES ('{new string('a', 200)}')");
            Exec(c, "COMMIT");
            Exec(c, "PRAGMA cache_size=5");
            Exec(c, "BEGIN");
            Exec(c, "UPDATE t SET v = 'TORN' || id"); // spills dirty pages into the main file while the journal is live
            Dup(src, db);
            Dup(src + "-journal", db + "-journal");
            Exec(c, "ROLLBACK");
        }
        Assert.True(new FileInfo(db + "-journal").Length > 0);

        using (var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = new Uri(db).AbsoluteUri + "?mode=ro&immutable=1", Pooling = false }.ToString()))
        {
            raw.Open();
            Assert.True((long)Scalar(raw, "SELECT count(*) FROM t WHERE v LIKE 'TORN%'")! > 0, "fixture must really be torn");
        }

        var before = (File.ReadAllBytes(db), File.ReadAllBytes(db + "-journal"));
        var fp = new FootprintLog();
        await using (var conn = await BrowserSqliteAcquisition.OpenAsync(db, scratch.Path, "t", "Browsing History", fp, CancellationToken.None))
        {
            Assert.NotNull(conn);
            Assert.Equal(0L, Scalar(conn!, "SELECT count(*) FROM t WHERE v LIKE 'TORN%'"));
            Assert.Equal(3000L, Scalar(conn!, "SELECT count(*) FROM t"));
        }
        Assert.Equal(before.Item1, File.ReadAllBytes(db));
        Assert.Equal(before.Item2, File.ReadAllBytes(db + "-journal"));
        Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("hot rollback journal"));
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
        var old = SqliteDeletedRecords.MaxAllocatedPagesScanned;
        try
        {
            SqliteDeletedRecords.MaxAllocatedPagesScanned = 3;
            var outcome = SqliteDeletedRecords.Scan(db, CancellationToken.None);
            Assert.NotNull(outcome.PageBudgetNote);
            Assert.Contains("scanned 3 of", outcome.PageBudgetNote);
            Assert.Contains("(budget reached)", outcome.PageBudgetNote);
            var fp = new FootprintLog();
            SqliteDeletedRecords.RecordFailureFootprint(fp, "t", "x", "B", "P", outcome);
            Assert.Contains(fp.Snapshot(), e => e.Detail.Contains("budget reached"));
            Assert.Equal("scanned", BuildNote(outcome));
        }
        finally { SqliteDeletedRecords.MaxAllocatedPagesScanned = old; }
        Assert.Null(SqliteDeletedRecords.Scan(db, CancellationToken.None).PageBudgetNote);
    }

    private static string BuildNote(SqliteDeletedRecords.ScanOutcome o) =>
        SqliteDeletedRecords.BuildMeasuredDisclosureFields("B", "P", o, new Dictionary<SqliteRecoverySource, int>())["page_budget_note"]![..7];
}
