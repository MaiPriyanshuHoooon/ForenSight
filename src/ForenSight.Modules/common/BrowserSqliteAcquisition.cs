using Microsoft.Data.Sqlite;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared browser-DB acquisition, locked by docs/gateways/browser-artifacts.md §5 decisions
/// #1–#3: the on-target path is NEVER opened read-write, under any branch.
///
/// - No "-wal" companion (browser closed / cleanly checkpointed) → immutable, read-only URI
///   open directly against the target path. SQLite takes no locks, performs no checkpoint,
///   creates nothing on the target (Option A "closed-browser fast path").
/// - "-wal" present (browser live) → byte-copy the main+wal pair into a scratch-scoped
///   temp location (never the target volume; deleted before this collector returns) and open
///   THAT copy read-write, so SQLite legitimately replays/checkpoints the WAL against the
///   copy — never the target. Captures WAL-pending rows a pure immutable-open would miss.
///
/// Copies use a read-only, share-permissive FileStream (FileShare.ReadWrite|Delete) so a live
/// browser holding the file open does not block the read. If even that is denied (a hard
/// exclusive lock — chiefly a Windows possibility), the caller's sub-artifact is skipped and
/// logged rather than thrown: the raw-volume NTFS reader that could recover a hard-locked file
/// is Gateway #1 machinery that does not exist in code yet (§5 note; not built this round).
/// </summary>
internal static class BrowserSqliteAcquisition
{
    /// <summary>
    /// Opens <paramref name="dbPath"/> per the rules above. Returns null (and logs why) if the
    /// file doesn't exist or acquisition fails for any reason — callers treat that as "skip
    /// this one artifact", never a module-aborting exception.
    /// </summary>
    public static async Task<SqliteConnection?> OpenAsync(
        string dbPath,
        string scratchDir,
        string moduleId,
        string subArtifact,
        FootprintLog footprint,
        CancellationToken ct,
        TimeSpan? queryBudget = null)
    {
        if (!File.Exists(dbPath))
            return null;

        var walPath = dbPath + "-wal";
        var journalPath = dbPath + "-journal";
        // The tier is passed by the caller (Lab callers pass SqliteGuard.LabBudget); the default is the Live budget.
        queryBudget ??= SqliteGuard.LiveBudget;

        try
        {
            // The main DB is vetted on an opened handle BEFORE SQLite sees it: a FIFO/device would hang the open, a symlink could point anywhere.
            long mainLength;
            using (var main = UnlockedFileReader.OpenRegular(dbPath, 1, requireContent: true))
                mainLength = main.Length;

            var hasWal = false;
            if (File.Exists(walPath))
            {
                try
                {
                    using var w = UnlockedFileReader.OpenRegular(walPath, 1, requireContent: true);
                    hasWal = true;
                }
                catch (FileNotFoundException) { }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    footprint.Record(FootprintKind.Other, moduleId,
                        $"{subArtifact}: '{Path.GetFileName(dbPath)}' has a -wal that is present but empty, a symbolic link or not a regular file; it was not replayed.");
                }
            }

            string? walRefusal = hasWal && string.IsNullOrEmpty(scratchDir) ? "no scratch area is available" : null;
            if (hasWal && walRefusal is null)
            {
                var scratchMain = Path.Combine(scratchDir, Guid.NewGuid().ToString("N") + "_" + SafeFileName(dbPath));
                try
                {
                    // Main-then-WAL is not atomic on a live store: compare the header change counter and WAL salts before and after, retry once, then disclose.
                    var stable = false;
                    for (var attempt = 0; attempt < 2 && !stable; attempt++)
                    {
                        var before = Fingerprint(dbPath, walPath);
                        await UnlockedFileReader.CopyRegularAsync(dbPath, scratchMain, MaxMainCopyBytes, ct);
                        await UnlockedFileReader.CopyRegularAsync(walPath, scratchMain + "-wal", SqliteDeletedRecords.MaxJournalOrWalBytes, ct);
                        stable = Fingerprint(dbPath, walPath) == before;
                    }

                    footprint.Record(FootprintKind.Other, moduleId,
                        $"{subArtifact}: live WAL-mode DB '{Path.GetFileName(dbPath)}' — byte-copied the main+wal pair " +
                        "into ephemeral scratch and opened the COPY read-write so SQLite checkpoints the WAL " +
                        "there (it rebuilds the -shm itself); the on-target path was only ever read, never opened read-write.");
                    if (!stable)
                        footprint.Record(FootprintKind.Other, moduleId,
                            $"{subArtifact}: '{Path.GetFileName(dbPath)}' (database change counter or WAL salts) changed while it was being copied (live store), " +
                            "even after one retry — the scratch copy may mix two moments in time; treat rows near the scan time as unsettled.");

                    // Pooling=False: a pooled handle would keep the scratch copy undeletable on Windows (§3).
                    var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = scratchMain, Pooling = false }.ToString());
                    await conn.OpenAsync(ct);
                    try { Harden(conn, ct, queryBudget, footprint, moduleId, subArtifact); } catch { conn.Dispose(); throw; }
                    return conn;
                }
                catch (FileNotFoundException)
                {
                    DeleteScratch(scratchMain);
                    footprint.Record(FootprintKind.Other, moduleId,
                        $"{subArtifact}: the -wal of '{Path.GetFileName(dbPath)}' was gone while copying (the browser closed and likely checkpointed it into the main file); opened the main file immutable read-only.");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SqliteException)
                {
                    DeleteScratch(scratchMain);
                    footprint.Record(FootprintKind.Other, moduleId,
                        $"{subArtifact}: scratch copy of '{Path.GetFileName(dbPath)}' failed ({ex.GetType().Name}: {ex.Message}) — " +
                        "falling back to the immutable read-only open; rows (or whole tables, which then read as 'no such table') still pending in the WAL are NOT included.");
                }
            }
            else if (hasWal)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"{subArtifact}: live WAL-mode DB '{Path.GetFileName(dbPath)}' opened immutable read-only because {walRefusal}; " +
                    "rows (or whole tables, which then read as 'no such table') still pending in the WAL are NOT included.");
            }
            else if (JournalDisclosure(journalPath) is { } journalNote)
                footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: '{Path.GetFileName(dbPath)}' {journalNote}");

            // Closed-browser fast path: immutable=1 — no locks, no checkpoint, no -wal/-shm creation on the target, and SQLite never reads or applies the rollback journal; Pooling=False so no handle outlives this scope.
            // Uri escapes '?' and '#'; ';' is escaped by hand and the builder quotes the value, so a hostile path cannot inject connection-string keywords.
            var uri = new Uri(dbPath).AbsoluteUri.Replace(";", "%3B", StringComparison.Ordinal);
            var roConn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = uri + "?mode=ro&immutable=1", Pooling = false }.ToString());
            await roConn.OpenAsync(ct);
            try { Harden(roConn, ct, queryBudget, footprint, moduleId, subArtifact); } catch { roConn.Dispose(); throw; }
            return roConn;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: skipped '{Path.GetFileName(dbPath)}' — {ex.GetType().Name}: {ex.Message}. " +
                "A hard exclusive lock (Windows) would require a raw-volume NTFS reader (" +
                "machinery, not yet built) to recover; not attempted this round.");
            return null;
        }
    }

    // Largest main DB copied into scratch for a WAL replay; bigger opens immutable and the shortfall is disclosed.
    private const long MaxMainCopyBytes = 4L << 30;

    private static void DeleteScratch(string scratchMain)
    {
        foreach (var f in new[] { scratchMain, scratchMain + "-wal", scratchMain + "-shm" })
            try { File.Delete(f); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    // SQLite header change counter (bytes 24-27) plus the WAL header salts (bytes 16-23): what moves when a live store changes under the copy.
    private static string Fingerprint(string dbPath, string walPath)
    {
        static byte[] Head(string path, int skip, int take)
        {
            var buf = new byte[skip + take];
            try
            {
                using var s = UnlockedFileReader.OpenRegular(path, 4096);
                var n = 0;
                while (n < buf.Length && s.Read(buf, n, buf.Length - n) is var r and > 0)
                    n += r;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            return buf[skip..];
        }
        return Convert.ToHexString(Head(dbPath, 24, 4)) + Convert.ToHexString(Head(walPath, 16, 8));
    }

    // Journal beside a store opened immutable: SQLite never reads or applies it; say what its presence means (first 8 bytes read through the strict open).
    private static string? JournalDisclosure(string journalPath)
    {
        try
        {
            if (!File.Exists(journalPath) || new FileInfo(journalPath).Length == 0)
                return null;
            var magic = new byte[8];
            using (var s = UnlockedFileReader.OpenRegular(journalPath, 512, requireContent: true))
                if (s.Read(magic, 0, 8) < 8)
                    magic = new byte[8];
            return magic.AsSpan().SequenceEqual(JournalMagic)
                ? "has a rollback journal from an interrupted transaction beside it; this read may include that transaction's uncommitted rows and may lack pages it overwrote; the journal itself was not applied."
                : "has a journal file beside it with no active transaction (zeroed header); it was not applied.";
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return "has a journal beside it that is empty, a symbolic link, not a regular file or unreadable; it was not read or applied.";
        }
    }

    private static readonly byte[] JournalMagic = { 0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7 };

    // temp_store in RAM plus the hostile-schema guard (trusted_schema off, time budget, value limit) on every connection handed out; views found are disclosed.
    private static void Harden(SqliteConnection conn, CancellationToken ct, TimeSpan? budget, FootprintLog footprint, string moduleId, string subArtifact)
    {
        TempStoreInMemory(conn);
        var views = SqliteGuard.Apply(conn, ct, budget);
        if (views.Count > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: the store defines view(s) {string.Join(", ", views.Select(v => $"'{v}'"))}; a collector reads tables only, so any read through a view is refused and that table is not read.");
    }

    // Sort/temp-index spill stays in RAM — SQLite would otherwise write it to the OS temp dir, i.e. the target.
    private static void TempStoreInMemory(SqliteConnection conn)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "PRAGMA temp_store=MEMORY;";
        cmd.ExecuteNonQuery();
    }

    private static string SafeFileName(string path) =>
        string.Concat(Path.GetFileName(path).Where(c => !Path.GetInvalidFileNameChars().Contains(c)));

    /// <summary>Chrome/Chromium epoch (microseconds since 1601-01-01 UTC — the WebKit/FILETIME
    /// epoch) → UTC. Returns null for the sentinel 0/negative "never" value.</summary>
    public static DateTimeOffset? FromChromeTime(long? microsecondsSince1601)
    {
        if (microsecondsSince1601 is null or <= 0 || microsecondsSince1601.Value > long.MaxValue / 10)
            return null;
        var epoch1601 = new DateTimeOffset(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);
        try { return epoch1601.AddTicks(microsecondsSince1601.Value * 10); }
        catch (ArgumentOutOfRangeException) { return null; } // malformed/adversarial value
    }

    /// <summary>
    /// Chromium's `autofill` table does NOT use the 1601-microsecond epoch the rest of the browser
    /// stores use — `date_created`/`date_last_used` are written with base::Time::ToTimeT(), i.e.
    /// UNIX SECONDS. Feeding one of those to <see cref="FromChromeTime"/> yields 1601-01-01 plus a
    /// few thousand ticks, which is how every autofill row in this report used to be dated.
    /// Which epoch a given build wrote is decided from the VALUE, not from a Chromium version
    /// guess: the two ranges are ~7 orders of magnitude apart (a plausible Unix-seconds timestamp
    /// is ~1.7e9; the same instant in 1601-microseconds is ~1.3e16), so 1e12 separates them with
    /// enormous margin in both directions — as Unix seconds it is the year 33658, and as
    /// 1601-microseconds it is 11 days after 1601-01-01.
    /// </summary>
    public static DateTimeOffset? FromChromeAutofillTime(long? value)
    {
        if (value is null or <= 0)
            return null;
        if (value.Value >= 1_000_000_000_000L)
            return FromChromeTime(value);
        try { return DateTimeOffset.UnixEpoch.AddSeconds(value.Value); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    /// <summary>Firefox epoch (microseconds since 1970-01-01 UTC) → UTC.</summary>
    public static DateTimeOffset? FromFirefoxTime(long? microsecondsSince1970)
    {
        if (microsecondsSince1970 is null or <= 0 || microsecondsSince1970.Value > long.MaxValue / 10)
            return null;
        try { return DateTimeOffset.UnixEpoch.AddTicks(microsecondsSince1970.Value * 10); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    /// <summary>D3: guards a raw UNIX-seconds field (Firefox's <c>moz_cookies.expiry</c> and any
    /// similarly-stored field) against a single malformed/adversarial row whose value sits outside
    /// <see cref="DateTimeOffset"/>'s representable range. Previously an unguarded
    /// <c>DateTimeOffset.FromUnixTimeSeconds</c> call on one such cookie threw
    /// <see cref="ArgumentOutOfRangeException"/> mid-row-loop, which <c>SubArtifactRunner</c> caught
    /// at the SUB-ARTIFACT level — discarding every OTHER cookie in the profile along with it.
    /// Degrades this one field to null instead; the row's other fields are unaffected.</summary>
    public static DateTimeOffset? FromUnixSecondsSafe(long? seconds)
    {
        if (seconds is null)
            return null;
        try { return DateTimeOffset.FromUnixTimeSeconds(seconds.Value); }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static readonly DateTimeOffset MacAbsoluteEpoch = new(2001, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Apple "Core Data" / Cocoa epoch (seconds since 2001-01-01 UTC — used by
    /// knowledgeC.db's ZSTARTDATE/ZENDDATE, QuarantineEventsV2's LSQuarantineTimeStamp, and every
    /// bplist <c>date</c> object) → UTC. Shared here rather than re-derived per Gateway #15
    /// macOS sub-collector (Safari's browser collector has its own private copy of this same
    /// conversion predating this shared helper — not touched, out of scope for this round).</summary>
    public static DateTimeOffset? FromMacAbsoluteTime(double? secondsSince2001)
    {
        if (secondsSince2001 is null || double.IsNaN(secondsSince2001.Value) || double.IsInfinity(secondsSince2001.Value))
            return null;
        try { return MacAbsoluteEpoch.AddSeconds(secondsSince2001.Value); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}
