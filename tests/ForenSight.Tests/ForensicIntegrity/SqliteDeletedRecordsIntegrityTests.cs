using System.Runtime.InteropServices;
using System.Reflection;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Forensic-integrity coverage for A7 (browser deleted-history recovery, Planning.md §19): the
/// new page-image scanner reads a fixture DB/-journal/-wal and must never write to them, never
/// leave a sibling file behind, and never mutate their atime/mtime/ctime — same discipline as
/// <see cref="BrowserSqliteAcquisitionTests"/> for the acquisition layer this builds on. Also
/// carries the regression coverage for the two real-host bugs found in this feature: an advisory
/// Unix flock turning a locked-file read failure into an indistinguishable "0 recoverable"
/// result, and a read failure elsewhere being rendered as a measured zero instead of a disclosed
/// failure. This test project deliberately does NOT set
/// <c>System.IO.DisableFileLocking</c> (see <see cref="DisableFileLockingCsprojPinTests"/>) —
/// that absence is what lets <see cref="Locked_main_db_produces_a_disclosed_failure_never_an_indistinguishable_zero"/>
/// reproduce the real bug's failure mode directly, in-process, without a child-process fixture.
/// </summary>
public sealed class SqliteDeletedRecordsIntegrityTests
{
    [Fact]
    public async Task Scan_of_a_closed_db_with_journal_and_wal_creates_no_new_files_and_leaves_bytes_and_timestamps_unchanged()
    {
        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");

        await using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            await conn.OpenAsync();
            await Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER NOT NULL, hidden INTEGER)");
            await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/a', 'A', 1, 0, 13360000000000000, 0)");
            await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/b', 'B', 1, 0, 13360000000000001, 0)");
            await Exec(conn, "DELETE FROM urls WHERE url = 'https://example.invalid/b'");
        }
        SqliteConnection.ClearAllPools();

        // A rollback journal and a WAL, both present at scan time — the two companion-file
        // sources the decoder also reads, both must stay untouched too.
        await File.WriteAllBytesAsync(dbPath + "-journal", new byte[512 + 4 + 200 + 4]);
        await File.WriteAllBytesAsync(dbPath + "-wal", new byte[32]);

        await Task.Delay(1100); // let filesystem timestamp granularity settle before the "before" snapshot

        var tracked = new[] { dbPath, dbPath + "-journal", dbPath + "-wal" };
        var beforeEntries = Directory.GetFileSystemEntries(dir.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var beforeStats = tracked.ToDictionary(f => f, FileStat.Capture);
        var beforeBytes = tracked.ToDictionary(f => f, TestFile.ReadAllBytesShared);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);
        Assert.True(outcome.MainDbPresent);

        var afterEntries = Directory.GetFileSystemEntries(dir.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.Equal(beforeEntries, afterEntries); // no new sibling file created

        foreach (var f in tracked)
        {
            Assert.Equal(beforeBytes[f], TestFile.ReadAllBytesShared(f)); // byte-for-byte unchanged
            var afterStat = FileStat.Capture(f);
            Assert.Equal(beforeStats[f].SizeBytes, afterStat.SizeBytes);
            Assert.Equal(beforeStats[f].MtimeEpoch, afterStat.MtimeEpoch);
            Assert.Equal(beforeStats[f].CtimeEpoch, afterStat.CtimeEpoch);
            // atime not asserted strictly equal — same disclosed relatime caveat as
            // BrowserSqliteAcquisitionTests (no raw-volume reader on macOS/Linux in v1).
        }
    }

    [Fact]
    public void Unreadable_main_db_produces_a_disclosed_failure_never_an_indistinguishable_zero()
    {
        // A store that cannot be read must never render as a measured zero. An advisory lock no
        // longer produces that state — UnlockedFileReader deliberately reads through it, which is
        // the whole point of the scoped fix and is pinned by TargetReadLockingTests. What remains
        // genuinely unreadable is a permission denial: the macOS TCC/Full Disk Access shape, and
        // the only remaining way this failure path is reachable in the field.
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || Environment.UserName == "root")
            return;

        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        File.WriteAllBytes(dbPath, BuildMinimalValidHeaderOnly());
        File.SetUnixFileMode(dbPath, UnixFileMode.None);

        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        Assert.True(outcome.MainDbPresent);
        Assert.NotNull(outcome.FailureReason);
        Assert.Empty(outcome.Cells);

        var fields = SqliteDeletedRecords.BuildMeasuredDisclosureFields("Chrome", "Default", outcome, new Dictionary<SqliteRecoverySource, int>());
        Assert.Equal("true", fields["read_failed"]);
        // The whole point of the fix: none of these must appear looking like a measured zero.
        Assert.DoesNotContain("freelist_leaf_pages", fields.Keys);
        Assert.DoesNotContain("journal_present", fields.Keys);
        Assert.DoesNotContain("wal_present", fields.Keys);
        Assert.DoesNotContain("deleted_data_erased_by_browser", fields.Keys);
        Assert.Contains("not be read as a zero-recovery result", fields["statement"]);
    }

    [Fact]
    public async Task RecordFailureFootprint_discloses_an_unreadable_main_db_but_never_pretends_it_was_read()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) || Environment.UserName == "root")
            return;

        using var dir = new TempDirectory();
        var dbPath = Path.Combine(dir.Path, "History");
        await File.WriteAllBytesAsync(dbPath, BuildMinimalValidHeaderOnly());

        File.SetUnixFileMode(dbPath, UnixFileMode.None);
        var outcome = SqliteDeletedRecords.Scan(dbPath, CancellationToken.None);

        var footprint = new FootprintLog();
        SqliteDeletedRecords.RecordFailureFootprint(footprint, "test.browser", "Deleted History (Recovered)", "Chrome", "Default", outcome);

        var entry = Assert.Single(footprint.Snapshot());
        Assert.Contains("could not read this store", entry.Detail);
    }

    [Fact]
    public async Task Full_lab_mode_collector_run_leaves_the_fixture_profile_untouched()
    {
        using var profileDir = new TempDirectory();
        using var scratchDir = new TempDirectory();
        var historyPath = Path.Combine(profileDir.Path, "History");

        // WAL mode, kept open through the whole test: a plain rollback-mode delete does not
        // reliably survive as a decodable cell (see SqliteDeletedRecordsDecoderTests' tripwire
        // doc comment for the real-file repro), and closing a WAL-mode connection auto-checkpoints
        // — either would leave nothing for CollectProfileAsync to actually recover, defeating the
        // "proves the run did real work" assertion below.
        await using var conn = new SqliteConnection($"Data Source={historyPath};Pooling=False");
        await conn.OpenAsync();
        await Exec(conn, "PRAGMA journal_mode=WAL;");
        await Exec(conn, "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER NOT NULL, hidden INTEGER)");
        await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/kept', 'Kept', 1, 0, 13360000000000000, 0)");
        await Exec(conn, "INSERT INTO urls (url, title, visit_count, typed_count, last_visit_time, hidden) VALUES ('https://example.invalid/deleted', 'Deleted', 1, 0, 13360000000000001, 0)");
        await Exec(conn, "DELETE FROM urls WHERE url = 'https://example.invalid/deleted'");

        await Task.Delay(1100);
        var tracked = Directory.GetFileSystemEntries(profileDir.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        var beforeStats = tracked.ToDictionary(f => f, FileStat.Capture);
        var beforeBytes = tracked.ToDictionary(f => f, TestFile.ReadAllBytesShared);

        var method = typeof(ChromiumBrowserCollector).GetMethod("CollectProfileAsync", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new MissingMethodException(nameof(ChromiumBrowserCollector), "CollectProfileAsync");
        var facts = new List<Fact>();
        var context = new CollectionContext
        {
            TargetPath = Path.GetTempPath(),
            OutputDirectory = Path.GetTempPath(),
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            LabMode = true,
        };
        var task = (Task)method.Invoke(null, new object?[]
        {
            "test.browser", "Chrome", profileDir.Path, null, scratchDir.Path, facts, context, CancellationToken.None,
        })!;
        await task;

        Assert.Contains(facts, f => f.SubArtifact == "Deleted History (Recovered)"); // proves the run actually did real work

        var afterEntries = Directory.GetFileSystemEntries(profileDir.Path).OrderBy(x => x, StringComparer.Ordinal).ToArray();
        Assert.Equal(tracked, afterEntries); // no extra file left beside the fixture (e.g. a fresh -shm)

        foreach (var f in tracked)
        {
            Assert.Equal(beforeBytes[f], TestFile.ReadAllBytesShared(f)); // byte-for-byte unchanged — read-only copy, never opened read-write
            var afterStat = FileStat.Capture(f);
            Assert.Equal(beforeStats[f].SizeBytes, afterStat.SizeBytes);
            Assert.Equal(beforeStats[f].MtimeEpoch, afterStat.MtimeEpoch);
            Assert.Equal(beforeStats[f].CtimeEpoch, afterStat.CtimeEpoch);
        }
    }

    private static byte[] BuildMinimalValidHeaderOnly()
    {
        // A syntactically valid 512-byte, 1-page SQLite file — enough for Scan() to get past the
        // header parse and reach the actual page-read attempts that the exclusive lock blocks.
        var page = new byte[512];
        "SQLite format 3\0"u8.ToArray().CopyTo(page, 0);
        page[16] = 0x02; page[17] = 0x00; // page size 512
        page[28] = 0; page[29] = 0; page[30] = 0; page[31] = 1; // 1 page declared
        page[100] = 0x0d; // empty table-leaf page 1
        return page;
    }

    private static async Task Exec(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }
}
