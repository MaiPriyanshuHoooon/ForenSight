using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Tests.ForensicIntegrity;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The single most important test suite in this module (docs/gateways/browser-artifacts.md
/// §5 #1-#3): the on-target browser DB path must NEVER be opened read-write, under any
/// branch, and a live WAL-mode DB must still yield its un-checkpointed rows via an in-memory
/// (scratch-scoped) copy rather than silently missing them. Both are asserted against REAL
/// SQLite files (not mocks) so a regression in the connection-string/copy logic actually
/// fails a test instead of being reasoned about from the source.
/// </summary>
public sealed class BrowserSqliteAcquisitionTests
{
    private const string ModuleId = "test.browser";
    private const string SubArtifact = "Browsing History";

    [Fact]
    public async Task Closed_db_with_no_wal_creates_zero_new_files_and_leaves_target_bytes_and_timestamps_unchanged()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var dbPath = Path.Combine(target.Path, "History");

        await using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            await conn.OpenAsync();
            await Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)");
            await Exec(conn, "INSERT INTO urls (url) VALUES ('https://example.com/checkpointed')");
        } // default rollback-journal mode: connection close never leaves a -wal/-shm behind.

        Assert.False(File.Exists(dbPath + "-wal"));

        // Let filesystem timestamp granularity settle before the "before" snapshot so fixture
        // creation itself isn't what the "after" snapshot gets compared against.
        await Task.Delay(1100);

        var beforeEntries = Directory.GetFileSystemEntries(target.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var beforeStat = FileStat.Capture(dbPath);
        var beforeBytes = TestFile.ReadAllBytesShared(dbPath);

        var footprint = new FootprintLog();
        var acquired = await BrowserSqliteAcquisition.OpenAsync(
            dbPath, scratch.Path, ModuleId, SubArtifact, footprint, CancellationToken.None);

        Assert.NotNull(acquired);
        // Sanity: the acquired connection genuinely reads the row (proves the right file was opened).
        Assert.Equal("https://example.com/checkpointed", await Scalar(acquired!, "SELECT url FROM urls LIMIT 1"));
        await acquired!.DisposeAsync();

        var afterEntries = Directory.GetFileSystemEntries(target.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var afterStat = FileStat.Capture(dbPath);
        var afterBytes = TestFile.ReadAllBytesShared(dbPath);

        Assert.Equal(beforeEntries, afterEntries); // zero new files created in the target dir (no -wal/-shm)
        Assert.Equal(beforeBytes, afterBytes); // byte-for-byte unchanged — never opened read-write
        Assert.Equal(beforeStat.SizeBytes, afterStat.SizeBytes);
        Assert.Equal(beforeStat.MtimeEpoch, afterStat.MtimeEpoch); // content never touched
        Assert.Equal(beforeStat.CtimeEpoch, afterStat.CtimeEpoch); // no write, no metadata change
        // atime is NOT asserted strictly equal here: gateway §5 #2 explicitly discloses that
        // macOS/Linux acquisition (no raw-volume reader in v1, unlike Windows) reads the file
        // through the standard file API, and this APFS volume's relatime policy bumps atime on
        // a read shortly after mtime (the documented relatime exception) — a known, disclosed
        // limitation, not a target write. mtime/ctime unchanged is the load-bearing guarantee.

        // The closed-browser fast path (immutable=1, in-place) never needs a scratch copy.
        Assert.Empty(Directory.GetFileSystemEntries(scratch.Path));
    }

    [Fact]
    public async Task Live_wal_db_acquisition_includes_wal_pending_rows_and_leaves_target_files_and_timestamps_untouched()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var dbPath = Path.Combine(target.Path, "History");

        // Simulate a live browser holding the DB open in WAL mode: keep this connection open
        // for the whole test. Closing the LAST connection to a WAL-mode database triggers
        // SQLite's own automatic checkpoint-on-close, which would erase the exact scenario
        // (un-checkpointed rows sitting only in the -wal) this test needs to hold still.
        await using var liveBrowserConn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
        await liveBrowserConn.OpenAsync();
        await Exec(liveBrowserConn, "PRAGMA journal_mode=WAL;");
        await Exec(liveBrowserConn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT)");
        await Exec(liveBrowserConn, "INSERT INTO urls (url) VALUES ('https://example.com/checkpointed')");
        await Exec(liveBrowserConn, "PRAGMA wal_checkpoint(FULL);"); // baseline row flushed into the main file
        await Exec(liveBrowserConn, "INSERT INTO urls (url) VALUES ('https://example.com/wal-pending')");
        // No checkpoint after this insert — the second row exists ONLY in the -wal file, exactly
        // like the freshest history/cookie/download row on a machine with the browser still open.

        Assert.True(File.Exists(dbPath + "-wal"));

        // Prove the fixture actually represents the WAL blind spot Option A would have missed:
        // the pending row's bytes are not present anywhere in the main DB file itself.
        var mainFileBytesAtFixtureTime = TestFile.ReadAllBytesShared(dbPath);
        Assert.DoesNotContain("wal-pending", Encoding.UTF8.GetString(mainFileBytesAtFixtureTime));

        await Task.Delay(1100);

        var beforeEntries = Directory.GetFileSystemEntries(target.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var beforeStats = beforeEntries.ToDictionary(f => f, FileStat.Capture);
        var beforeBytes = beforeEntries.ToDictionary(f => f, TestFile.ReadAllBytesShared);

        var footprint = new FootprintLog();
        var acquired = await BrowserSqliteAcquisition.OpenAsync(
            dbPath, scratch.Path, ModuleId, SubArtifact, footprint, CancellationToken.None);

        Assert.NotNull(acquired);
        var urls = await ScalarList(acquired!, "SELECT url FROM urls ORDER BY id");
        Assert.Equal(new[] { "https://example.com/checkpointed", "https://example.com/wal-pending" }, urls);
        await acquired!.DisposeAsync();

        var afterEntries = Directory.GetFileSystemEntries(target.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.Equal(beforeEntries, afterEntries); // no extra file (e.g. a fresh -shm) left behind on the target

        foreach (var f in beforeEntries)
        {
            Assert.Equal(beforeBytes[f], TestFile.ReadAllBytesShared(f)); // target triad bytes unchanged — copy was read-only
            var afterStat = FileStat.Capture(f);
            Assert.Equal(beforeStats[f].SizeBytes, afterStat.SizeBytes);
            Assert.Equal(beforeStats[f].MtimeEpoch, afterStat.MtimeEpoch); // content never touched
            Assert.Equal(beforeStats[f].CtimeEpoch, afterStat.CtimeEpoch); // no write, no metadata change
            // atime not asserted strictly equal — same disclosed macOS/Linux relatime caveat as above.
        }

        // The triad copy legitimately lands in scratch — that's where the WAL checkpoint happens.
        Assert.NotEmpty(Directory.GetFileSystemEntries(scratch.Path));

        var entry = Assert.Single(footprint.Snapshot());
        Assert.Contains("byte-copied", entry.Detail);
        Assert.Contains("never opened read-write", entry.Detail);
    }

    [Fact]
    public async Task Missing_source_file_returns_null_without_touching_scratch_or_footprint()
    {
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var footprint = new FootprintLog();

        var acquired = await BrowserSqliteAcquisition.OpenAsync(
            Path.Combine(target.Path, "does-not-exist"), scratch.Path, ModuleId, SubArtifact, footprint, CancellationToken.None);

        Assert.Null(acquired);
        Assert.Empty(Directory.GetFileSystemEntries(scratch.Path));
        Assert.Empty(footprint.Snapshot());
    }

    [Fact]
    public async Task Corrupt_db_without_wal_opens_but_fails_on_first_query_which_SubArtifactRunner_catches_without_throwing()
    {
        // SQLite's immutable=1 open (the no-wal "closed browser" fast path) does not validate
        // the file header at OPEN time — it defers that to the first actual page read, so
        // OpenAsync legitimately returns a non-null connection here. The graceful-degradation
        // guarantee (never crash the module on a corrupt store) lives one layer up, at the
        // point every real Read* method queries the connection — exercised here via the exact
        // SubArtifactRunner seam every collector routes through (docs/gateways/browser-artifacts.md
        // §4 graceful degradation).
        using var target = new TempDirectory();
        using var scratch = new TempDirectory();
        var dbPath = Path.Combine(target.Path, "History");
        var garbage = Encoding.ASCII.GetBytes("this is not a sqlite database file at all, just garbage bytes");
        await File.WriteAllBytesAsync(dbPath, garbage);

        await Task.Delay(1100);
        var beforeStat = FileStat.Capture(dbPath);

        var acquisitionFootprint = new FootprintLog();
        var acquired = await BrowserSqliteAcquisition.OpenAsync(
            dbPath, scratch.Path, ModuleId, SubArtifact, acquisitionFootprint, CancellationToken.None);
        Assert.NotNull(acquired);
        Assert.Empty(acquisitionFootprint.Snapshot()); // acquisition itself saw nothing wrong yet

        var context = new CollectionContext
        {
            TargetPath = target.Path,
            OutputDirectory = scratch.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
        };
        var facts = new List<Fact>();

        await SubArtifactRunner.RunAsync(ModuleId, context, facts, SubArtifact,
            async () =>
            {
                await using var cmd = acquired!.CreateCommand();
                cmd.CommandText = "SELECT url FROM urls;"; // triggers SQLite's header validation
                await using var reader = await cmd.ExecuteReaderAsync();
                return (IReadOnlyList<Fact>)Array.Empty<Fact>();
            },
            CancellationToken.None);
        await acquired!.DisposeAsync();

        Assert.Empty(facts); // module completes with nothing from this sub-artifact, not a crash
        var entry = Assert.Single(context.Footprint.Snapshot());
        Assert.Contains(SubArtifact, entry.Detail);
        Assert.Contains("skipped", entry.Detail);

        // The target file itself was never touched by the failed query attempt.
        Assert.Equal(garbage, TestFile.ReadAllBytesShared(dbPath));
        Assert.Equal(beforeStat.SizeBytes, FileStat.Capture(dbPath).SizeBytes);
        Assert.Equal(beforeStat.MtimeEpoch, FileStat.Capture(dbPath).MtimeEpoch);
        Assert.Equal(beforeStat.CtimeEpoch, FileStat.Capture(dbPath).CtimeEpoch);
    }

    private static async Task Exec(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }

    private static async Task<string?> Scalar(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        return (string?)await cmd.ExecuteScalarAsync();
    }

    private static async Task<List<string?>> ScalarList(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await using var reader = await cmd.ExecuteReaderAsync();
        var results = new List<string?>();
        while (await reader.ReadAsync())
            results.Add(reader.IsDBNull(0) ? null : reader.GetString(0));
        return results;
    }
}
