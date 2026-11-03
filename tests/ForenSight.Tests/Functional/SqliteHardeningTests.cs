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
    public async Task A_journal_beside_the_target_is_never_applied_or_read_and_a_super_journal_victim_survives(bool activeHeader)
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
        Assert.Empty(Directory.GetFiles(scratch.Path)); // nothing was copied: no rollback anywhere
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
        Assert.Empty(Directory.GetFiles(scratch.Path));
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
}
