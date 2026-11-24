using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;
using ForenSight.Tests.ForensicIntegrity;
using Microsoft.Data.Sqlite;
using SixLabors.ImageSharp;
using SixLabors.ImageSharp.PixelFormats;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #11 QuickLook feature spec (docs/decisions/deleted-file-recovery-quicklook-thumbnails.md),
/// §15 authoritative. This collector is a CONSUMER of an already-mounted APFS snapshot — every test
/// here hands it two plain synthetic directories standing in for "the mounted snapshot root" and
/// "the live volume root", exactly the same seam <c>MacDeletedRecoveryMountIntegrityTests</c>'s
/// <c>WalkAndDiffSnapshot</c> tests already use to avoid needing a real <c>mount_apfs</c>/root/
/// snapshot. No real case data anywhere — every DB and bitmap byte here is hand-built.
/// </summary>
public sealed class QuickLookThumbnailCollectorTests
{
    private const string ModuleId = "crossplatform.deletedfiles";

    // ---- §15.1: the corrected, nested cache path — a regression guard for the classic wrong path ----

    [Fact]
    public void FindCacheDirs_finds_the_nested_ThumbnailsAgent_path_not_the_classic_flat_one()
    {
        using var mount = new TempDirectory();
        var goodDir = Path.Combine(mount.Path, "private", "var", "folders", "bv", "abcd1234", "C",
            "com.apple.quicklook.ThumbnailsAgent", "com.apple.QuickLook.thumbnailcache");
        Directory.CreateDirectory(goodDir);
        // The classic, WRONG path every published DFIR writeup cites (§15.1) — must NOT be picked up.
        var wrongDir = Path.Combine(mount.Path, "private", "var", "folders", "zz", "wrongwrong", "C",
            "com.apple.QuickLook.thumbnailcache");
        Directory.CreateDirectory(wrongDir);

        var hits = QuickLookThumbnailCollector.FindCacheDirs(mount.Path, out _);

        Assert.Equal(new[] { goodDir }, hits);
    }

    [Fact]
    public void FindCacheDirs_returns_empty_when_no_var_folders_tree_exists()
    {
        using var mount = new TempDirectory();
        Assert.Empty(QuickLookThumbnailCollector.FindCacheDirs(mount.Path, out _));
    }

    // ---- ResolveLiveness: the gateway §5/§9 three(+one)-state check ---------------------------------

    [Fact]
    public void ResolveLiveness_true_when_the_live_file_still_exists()
    {
        using var mountPoint = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(mountPoint.Path, "Users", "tester"));
        File.WriteAllText(Path.Combine(mountPoint.Path, "Users", "tester", "present.txt"), "x");

        var (still, note) = QuickLookThumbnailCollector.ResolveLiveness("/Users/tester/present.txt", mountPoint.Path);

        Assert.Equal("true", still);
        Assert.Null(note);
    }

    [Fact]
    public void ResolveLiveness_false_only_when_provably_absent_on_the_same_volume()
    {
        using var mountPoint = new TempDirectory();

        var (still, note) = QuickLookThumbnailCollector.ResolveLiveness("/Users/tester/deleted.jpg", mountPoint.Path);

        Assert.Equal("false", still);
        Assert.Null(note);
    }

    [Fact]
    public void ResolveLiveness_flags_a_Volumes_path_as_volume_not_mounted_never_a_deletion()
    {
        using var mountPoint = new TempDirectory();

        var (still, note) = QuickLookThumbnailCollector.ResolveLiveness("/Volumes/OldUsbDrive/photo.jpg", mountPoint.Path);

        Assert.Equal("volume-not-mounted", still);
        Assert.Contains("Volumes", note);
    }

    [Fact]
    public void ResolveLiveness_undeterminable_when_no_source_path_was_recovered()
    {
        using var mountPoint = new TempDirectory();

        var (still, note) = QuickLookThumbnailCollector.ResolveLiveness(null, mountPoint.Path);

        Assert.Equal("undeterminable", still);
        Assert.NotNull(note);
    }

    // ---- QueryRowsAsync: schema-defensive join, folder+file_name fallback, per-row liveness ---------

    [Fact]
    public async Task QueryRowsAsync_joins_via_folder_plus_file_name_fallback_and_resolves_all_three_states()
    {
        using var cacheDir = new TempDirectory();
        using var mountPoint = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(mountPoint.Path, "Users", "tester"));
        File.WriteAllText(Path.Combine(mountPoint.Path, "Users", "tester", "present.txt"), "still here");

        var dbPath = Path.Combine(cacheDir.Path, "index.sqlite");
        await using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            await conn.OpenAsync();
            // Deliberately NOT the "path"/"file_id" names — proves defensive column matching, not a
            // hardcoded schema, per the gateway §3 instruction that the real column names are unverified.
            await Exec(conn, "CREATE TABLE files (fs_id INTEGER PRIMARY KEY, folder TEXT, file_name TEXT)");
            await Exec(conn, "CREATE TABLE thumbnails (file_id INTEGER, bitmapdata_location INTEGER, bitmapdata_length INTEGER, width INTEGER, height INTEGER)");
            await Exec(conn, "INSERT INTO files (fs_id, folder, file_name) VALUES (1, '/Users/tester', 'present.txt')");
            await Exec(conn, "INSERT INTO files (fs_id, folder, file_name) VALUES (2, '/Users/tester', 'deleted.jpg')");
            await Exec(conn, "INSERT INTO files (fs_id, folder, file_name) VALUES (3, '/Volumes/OldUsb', 'photo.jpg')");
            await Exec(conn, "INSERT INTO thumbnails (file_id, bitmapdata_location, bitmapdata_length, width, height) VALUES (1, 0, 16, 2, 2)");
            await Exec(conn, "INSERT INTO thumbnails (file_id, bitmapdata_location, bitmapdata_length, width, height) VALUES (2, 16, 16, 2, 2)");
            await Exec(conn, "INSERT INTO thumbnails (file_id, bitmapdata_location, bitmapdata_length, width, height) VALUES (3, 32, 16, 2, 2)");
        }

        await using var readConn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly;Pooling=False");
        await readConn.OpenAsync();
        var footprint = new FootprintLog();

        var rows = (await QuickLookThumbnailCollector.QueryRowsAsync(readConn, cacheDir.Path, mountPoint.Path, footprint, ModuleId, CancellationToken.None))
            .OrderBy(r => r.SourcePath, StringComparer.Ordinal).ToList();

        Assert.Equal(3, rows.Count);
        var present = rows.Single(r => r.SourcePath == "/Users/tester/present.txt");
        Assert.Equal("true", present.StillExists);
        Assert.Equal(0, present.Offset);
        Assert.Equal(16, present.Length);
        Assert.Equal(2, present.Width);
        Assert.Equal(2, present.Height);

        var deleted = rows.Single(r => r.SourcePath == "/Users/tester/deleted.jpg");
        Assert.Equal("false", deleted.StillExists);

        var external = rows.Single(r => r.SourcePath == "/Volumes/OldUsb/photo.jpg");
        Assert.Equal("volume-not-mounted", external.StillExists);

        Assert.Empty(footprint.Snapshot()); // clean schema — no schema-mismatch disclosure expected
    }

    [Fact]
    public async Task QueryRowsAsync_degrades_to_a_disclosed_schema_mismatch_never_throws_when_the_join_key_is_missing()
    {
        using var cacheDir = new TempDirectory();
        var dbPath = Path.Combine(cacheDir.Path, "index.sqlite");
        await using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            await conn.OpenAsync();
            // No column even remotely matching an identifier/fs_id/file_id candidate — simulates an
            // unrecognized future schema (gateway §3 [TK]/§12 degradation matrix row).
            await Exec(conn, "CREATE TABLE files (rowid_only_no_id_column TEXT, some_other_text TEXT)");
            await Exec(conn, "CREATE TABLE thumbnails (x INTEGER)");
        }

        await using var readConn = new SqliteConnection($"Data Source={dbPath};Mode=ReadOnly;Pooling=False");
        await readConn.OpenAsync();
        var footprint = new FootprintLog();

        var rows = await QuickLookThumbnailCollector.QueryRowsAsync(readConn, cacheDir.Path, "/irrelevant", footprint, ModuleId, CancellationToken.None);

        Assert.Empty(rows);
        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("chema mismatch"));
    }

    // ---- TryDecode: raw headerless BGRA32 buffer -> bounded PNG, never throws -----------------------

    [Fact]
    public void TryDecode_valid_bgra32_buffer_produces_a_real_png()
    {
        var pixels = new byte[2 * 2 * 4]; // 2x2 opaque red BGRA32
        for (var i = 0; i < pixels.Length; i += 4) { pixels[i] = 0; pixels[i + 1] = 0; pixels[i + 2] = 255; pixels[i + 3] = 255; }

        var (base64, note) = QuickLookThumbnailCollector.TryDecode(pixels, 2, 2);

        Assert.NotNull(base64);
        Assert.Contains("assumed BGRA32", note);
        var pngBytes = Convert.FromBase64String(base64!);
        Assert.Equal(0x89, pngBytes[0]); // PNG magic
        Assert.Equal((byte)'P', pngBytes[1]);
        using var decoded = Image.Load<Bgra32>(pngBytes);
        Assert.Equal(2, decoded.Width);
        Assert.Equal(2, decoded.Height);
    }

    [Fact]
    public void TryDecode_never_throws_on_a_dimension_mismatch_leaves_base64_null_with_a_note()
    {
        var (base64, note) = QuickLookThumbnailCollector.TryDecode(new byte[10], 2, 2); // 2x2x4=16 != 10

        Assert.Null(base64);
        Assert.Contains("doesn't match", note);
    }

    [Fact]
    public void TryDecode_never_throws_on_hostile_oversized_declared_dimensions()
    {
        var (base64, note) = QuickLookThumbnailCollector.TryDecode(new byte[16], 999_999, 999_999);

        Assert.Null(base64);
        Assert.Contains("out of bounds", note);
    }

    // ---- CollectFromMountAsync: full pipeline — WAL reuse, Live vs Lab, source-gone-only extraction --

    [Fact]
    public async Task CollectFromMountAsync_recovers_a_wal_pending_row_never_opens_thumbnails_data_in_live_triage()
    {
        using var mount = new TempDirectory();
        using var mountPoint = new TempDirectory();
        using var scratch = new TempDirectory();

        var cacheDir = Path.Combine(mount.Path, "private", "var", "folders", "bv", "abcd1234", "C",
            "com.apple.quicklook.ThumbnailsAgent", "com.apple.QuickLook.thumbnailcache");
        Directory.CreateDirectory(cacheDir);
        var dbPath = Path.Combine(cacheDir, "index.sqlite");

        // §15.5: the WAL is non-empty on a real host and holds the NEWEST rows — this fixture's live
        // connection is kept open through the read so the "wal-pending" row is never checkpointed into
        // the main file, exactly mirroring BrowserSqliteAcquisitionTests' proven WAL fixture shape.
        await using var liveConn = new SqliteConnection($"Data Source={dbPath};Pooling=False");
        await liveConn.OpenAsync();
        await Exec(liveConn, "PRAGMA journal_mode=WAL;");
        await Exec(liveConn, "CREATE TABLE files (fs_id INTEGER PRIMARY KEY, path TEXT)");
        await Exec(liveConn, "CREATE TABLE thumbnails (fs_id INTEGER, offset INTEGER, length INTEGER, width INTEGER, height INTEGER)");
        await Exec(liveConn, "INSERT INTO files VALUES (1, '/Users/tester/checkpointed.txt')");
        await Exec(liveConn, "INSERT INTO thumbnails VALUES (1, 0, 16, 2, 2)");
        await Exec(liveConn, "PRAGMA wal_checkpoint(FULL);");
        await Exec(liveConn, "INSERT INTO files VALUES (2, '/Users/tester/wal-pending-row.jpg')");
        await Exec(liveConn, "INSERT INTO thumbnails VALUES (2, 16, 16, 2, 2)");
        // No checkpoint after this — row 2 exists only in the -wal, exactly like the freshest real thumbnail.

        Assert.True(File.Exists(dbPath + "-wal"));

        // thumbnails.data: two 2x2 BGRA32 buffers back to back (16 bytes each).
        File.WriteAllBytes(Path.Combine(cacheDir, "thumbnails.data"), new byte[32]);

        var beforeStat = FileStat.Capture(Path.Combine(cacheDir, "thumbnails.data"));

        var footprint = new FootprintLog();
        var liveContext = new CollectionContext
        {
            TargetPath = mountPoint.Path,
            OutputDirectory = scratch.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.MacOS,
            LabMode = false,
        };

        var facts = await QuickLookThumbnailCollector.CollectFromMountAsync(ModuleId, liveContext, mount.Path, mountPoint.Path, scratch.Path, CancellationToken.None);

        Assert.Equal(2, facts.Count); // both the checkpointed AND the WAL-pending row recovered
        Assert.Contains(facts, f => f.Fields["source_path"] == "/Users/tester/wal-pending-row.jpg");
        Assert.All(facts, f => Assert.Null(f.Fields["thumbnail_base64"])); // Live Triage: never decoded

        // thumbnails.data was never opened at all in Live Triage — byte-identical, timestamps unchanged.
        var afterStat = FileStat.Capture(Path.Combine(cacheDir, "thumbnails.data"));
        Assert.Equal(beforeStat.MtimeEpoch, afterStat.MtimeEpoch);
        Assert.Equal(beforeStat.AtimeEpoch, afterStat.AtimeEpoch);
    }

    [Fact]
    public async Task CollectFromMountAsync_lab_mode_decodes_only_source_gone_rows_and_discloses_cloudthumbnails_db()
    {
        using var mount = new TempDirectory();
        using var mountPoint = new TempDirectory();
        using var scratch = new TempDirectory();
        Directory.CreateDirectory(Path.Combine(mountPoint.Path, "Users", "tester"));
        File.WriteAllText(Path.Combine(mountPoint.Path, "Users", "tester", "present.txt"), "still here");

        var cacheDir = Path.Combine(mount.Path, "private", "var", "folders", "bv", "abcd1234", "C",
            "com.apple.quicklook.ThumbnailsAgent", "com.apple.QuickLook.thumbnailcache");
        Directory.CreateDirectory(cacheDir);
        var dbPath = Path.Combine(cacheDir, "index.sqlite");
        await using (var conn = new SqliteConnection($"Data Source={dbPath};Pooling=False"))
        {
            await conn.OpenAsync();
            await Exec(conn, "CREATE TABLE files (fs_id INTEGER PRIMARY KEY, path TEXT)");
            await Exec(conn, "CREATE TABLE thumbnails (fs_id INTEGER, offset INTEGER, length INTEGER, width INTEGER, height INTEGER)");
            await Exec(conn, "INSERT INTO files VALUES (1, '/Users/tester/present.txt')");   // still exists live
            await Exec(conn, "INSERT INTO files VALUES (2, '/Users/tester/deleted.jpg')");  // provably gone
            await Exec(conn, "INSERT INTO thumbnails VALUES (1, 0, 16, 2, 2)");
            await Exec(conn, "INSERT INTO thumbnails VALUES (2, 16, 16, 2, 2)");
        }
        File.WriteAllBytes(Path.Combine(cacheDir, "thumbnails.data"), new byte[32]); // two valid 2x2 BGRA32 buffers
        File.WriteAllBytes(Path.Combine(cacheDir, "cloudthumbnails.db"), new byte[] { 1, 2, 3 }); // §15.4 pt 5: unspecced bonus source

        var footprint = new FootprintLog();
        var labContext = new CollectionContext
        {
            TargetPath = mountPoint.Path,
            OutputDirectory = scratch.Path,
            Progress = new ProgressBroadcaster(),
            Footprint = footprint,
            HostOs = HostOs.MacOS,
            LabMode = true,
        };

        var facts = await QuickLookThumbnailCollector.CollectFromMountAsync(ModuleId, labContext, mount.Path, mountPoint.Path, scratch.Path, CancellationToken.None);

        Assert.Equal(2, facts.Count);
        var present = facts.Single(f => f.Fields["source_path"] == "/Users/tester/present.txt");
        Assert.Equal("true", present.Fields["source_still_exists"]);
        Assert.Null(present.Fields["thumbnail_base64"]); // Lab Mode still never decodes a still-present row

        var deleted = facts.Single(f => f.Fields["source_path"] == "/Users/tester/deleted.jpg");
        Assert.Equal("false", deleted.Fields["source_still_exists"]);
        Assert.NotNull(deleted.Fields["thumbnail_base64"]); // source-gone row: Lab Mode decodes it

        Assert.Contains(footprint.Snapshot(), e => e.Detail.Contains("cloudthumbnails.db") && e.Detail.Contains("was not read"));
    }

    private static async Task Exec(SqliteConnection conn, string sql)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync();
    }
}
