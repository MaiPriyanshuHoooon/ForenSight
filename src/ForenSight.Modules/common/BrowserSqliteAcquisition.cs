using Microsoft.Data.Sqlite;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared browser-DB acquisition, locked by docs/decisions/browser-artifacts.md §5 decisions
/// #1–#3: the on-target path is NEVER opened read-write, under any branch.
///
/// - Every store is byte-copied THROUGH the handle that was vetted as a regular file into a
///   scratch-scoped location (never the target volume; the copy is deleted when its connection
///   closes), so SQLite only ever opens the copy by name and a FIFO or symlink swapped onto the
///   target path after the vetting never reaches it.
/// - No "-wal" companion (browser closed / cleanly checkpointed) → the copy is opened immutable,
///   read-only: no locks, no checkpoint, the rollback journal never read or applied.
/// - "-wal" present (browser live) → the main+wal pair is copied and THAT copy opened read-write,
///   so SQLite legitimately replays/checkpoints the WAL against the copy — never the target.
/// - No copy possible (no scratch, over the copy cap, scratch full) → the target is never reopened
///   by name: macOS reads the vetted descriptor itself via /dev/fd immutable; Linux and Windows
///   refuse the store. Both disclosed (WAL-pending rows are not included on the macOS path).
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
            // The main DB is vetted on an opened handle BEFORE SQLite sees it (a FIFO/device would hang the open, a symlink could point anywhere), and that same handle is what gets copied.
            using var main = UnlockedFileReader.OpenRegular(dbPath, 1, requireContent: true);
            using var wal = OpenWal(walPath, dbPath, moduleId, subArtifact, footprint);

            string? copyRefusal = string.IsNullOrEmpty(scratchDir) ? "no scratch area is available" : null;
            if (copyRefusal is null)
            {
                // SQLite only ever opens this scratch copy by name, so a file swapped in on the target after the vetting cannot reach it.
                var scratchMain = Path.Combine(scratchDir, Guid.NewGuid().ToString("N") + "_" + SafeFileName(dbPath));
                var stable = false;
                void Note(string n) => footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: {n}");
                try
                {
                    // Main-then-WAL is not atomic on a live store: compare the header change counter and WAL salts before and after, retry once, then disclose.
                    for (var attempt = 0; attempt < 2 && !stable; attempt++)
                    {
                        var before = Fingerprint(main, wal);
                        await UnlockedFileReader.CopyRegularAsync(main, scratchMain, MaxMainCopyBytes, ct, Note);
                        if (wal is not null)
                            await UnlockedFileReader.CopyRegularAsync(wal, scratchMain + "-wal", SqliteDeletedRecords.MaxJournalOrWalBytes, ct, Note);
                        stable = Fingerprint(main, wal) == before;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    DeleteScratch(scratchMain);
                    copyRefusal = $"its scratch copy failed ({ex.GetType().Name}: {ex.Message})";
                }
                catch
                {
                    DeleteScratch(scratchMain); // cancellation or anything unexpected: no partial copy (up to 4 GB) is left behind
                    throw;
                }

                if (copyRefusal is null)
                {
                    // Pooling=False: a pooled handle would keep the scratch copy undeletable on Windows (§3); the copy is deleted as soon as the connection closes.
                    // A copy SQLite cannot open holds the same bytes as the target, so there is no fallback: the store is skipped and disclosed below.
                    var conn = new SqliteConnection(wal is not null
                        ? new SqliteConnectionStringBuilder { DataSource = scratchMain, Pooling = false }.ToString()
                        : SqliteGuard.ImmutableConnectionString(scratchMain));
                    conn.StateChange += (_, e) => { if (e.CurrentState == System.Data.ConnectionState.Closed) DeleteScratch(scratchMain); };
                    try
                    {
                        await conn.OpenAsync(ct);
                        Harden(conn, ct, queryBudget, footprint, moduleId, subArtifact, dbPath);
                    }
                    catch
                    {
                        conn.Dispose();
                        DeleteScratch(scratchMain);
                        throw;
                    }
                    // Disclosed only once the copy actually opened, so a store SQLite rejects gets one "skipped" line, not a copy line too.
                    footprint.Record(FootprintKind.Other, moduleId, wal is not null
                        ? $"{subArtifact}: copied the live database '{Path.GetFileName(dbPath)}' and its write-ahead log to read it ({main.Length + wal.Length:N0} bytes). The main+wal pair was byte-copied " +
                          "through the vetted handles into ephemeral scratch and opened the copy read-write so SQLite checkpoints the WAL " +
                          "there (it rebuilds the -shm itself); the on-target path was only ever read, never opened read-write."
                        : $"{subArtifact}: '{Path.GetFileName(dbPath)}' ({main.Length:N0} bytes) byte-copied through the vetted handle into ephemeral scratch; " +
                          "the copy was read immutable and deleted when its connection closed — SQLite never opened the target path.");
                    if (!stable)
                        footprint.Record(FootprintKind.Other, moduleId,
                            $"{subArtifact}: '{Path.GetFileName(dbPath)}' changed while it was being copied. Its database change counter or WAL salts changed (live store), " +
                            "even after one retry — the scratch copy may mix two moments in time; treat rows near the scan time as unsettled.");
                    if (wal is null)
                        DiscloseJournal(journalPath, dbPath, moduleId, subArtifact, footprint);

                    return conn;
                }
            }

            // No copy (no scratch, over the cap, scratch full — all attacker-forceable): the target path is never reopened BY NAME, since a file swapped in after the vetting would reach SQLite.
            var missing = wal is not null ? " Rows (or whole tables, which then read as 'no such table') still pending in its WAL are not included." : "";
            if (!OperatingSystem.IsMacOS())
            {
                // Linux /proc/self/fd/N is a symlink SQLite resolves back to the path name, and Windows has no equivalent, so the store is refused rather than reopened.
                footprint.Record(FootprintKind.Other, moduleId,
                    $"{subArtifact}: '{Path.GetFileName(dbPath)}' was not read. {copyRefusal}, and opening it in place by name is refused since a file swapped onto that " +
                    "path after it was vetted (FIFO, symlink) could reach SQLite. A sparse store over the copy cap or a full scratch volume can force this; free scratch space and re-run to read it.");
                return null;
            }

            // macOS: /dev/fd/N reopens the vetted descriptor itself (verified: a FIFO swapped onto the path afterwards is never seen); immutable=1 takes no locks and creates nothing.
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{Path.GetFileName(dbPath)}' was read in place, without a copy, because {copyRefusal}. It was read immutable through its already-vetted descriptor (/dev/fd).{missing}");
            if (wal is null)
                DiscloseJournal(journalPath, dbPath, moduleId, subArtifact, footprint);
            var roConn = new SqliteConnection(SqliteGuard.ImmutableConnectionString($"/dev/fd/{main.SafeFileHandle.DangerousGetHandle()}"));
            await roConn.OpenAsync(ct);
            try { Harden(roConn, ct, queryBudget, footprint, moduleId, subArtifact, dbPath); } catch { roConn.Dispose(); throw; }
            return roConn;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: skipped '{Path.GetFileName(dbPath)}' ({ex.GetType().Name}: {ex.Message}). " +
                "A hard exclusive lock (Windows) would require a raw-volume NTFS reader (" +
                "machinery, not yet built) to recover; not attempted this round.");
            return null;
        }
    }

    // A -wal is replayed only when it is a regular, non-empty file; an empty one counts as absent (nothing to replay, nothing to say), anything else is refused and disclosed.
    private static FileStream? OpenWal(string walPath, string dbPath, string moduleId, string subArtifact, FootprintLog footprint)
    {
        if (!File.Exists(walPath))
            return null;
        try
        {
            var w = UnlockedFileReader.OpenRegular(walPath, 81920);
            if (w.Length > 0)
                return w;
            w.Dispose();
        }
        catch (FileNotFoundException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: the write-ahead log of '{Path.GetFileName(dbPath)}' was not replayed. The -wal is a symbolic link, not a regular file, or unreadable.");
        }
        return null;
    }

    private static void DiscloseJournal(string journalPath, string dbPath, string moduleId, string subArtifact, FootprintLog footprint)
    {
        if (JournalDisclosure(journalPath) is { } note)
            footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: '{Path.GetFileName(dbPath)}' {note}");
    }

    // Largest main DB copied into scratch for a WAL replay; bigger opens immutable and the shortfall is disclosed.
    private const long MaxMainCopyBytes = 4L << 30;

    private static void DeleteScratch(string scratchMain)
    {
        UnlockedFileReader.DeleteCopy(scratchMain);
        UnlockedFileReader.DeleteCopy(scratchMain + "-wal");
        UnlockedFileReader.DeleteCopy(scratchMain + "-shm");
    }

    // SQLite header change counter (bytes 24-27) plus the WAL header salts (bytes 16-23), read through the vetted handles: what moves when a live store changes under the copy.
    private static string Fingerprint(FileStream main, FileStream? wal)
    {
        static string Head(FileStream? s, int offset, int take)
        {
            var buf = new byte[take];
            if (s is not null)
                try { RandomAccess.Read(s.SafeFileHandle, buf, offset); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            return Convert.ToHexString(buf);
        }
        return Head(main, 24, 4) + Head(wal, 16, 8);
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

    // temp_store in RAM plus the hostile-schema guard (trusted_schema off, time budget, value limit) on every connection handed out; views are disclosed up front, and a refused read or budget stop is disclosed per sub-artifact by SubArtifactRunner.
    private static void Harden(SqliteConnection conn, CancellationToken ct, TimeSpan? budget, FootprintLog footprint, string moduleId, string subArtifact, string dbPath)
    {
        TempStoreInMemory(conn);
        var views = SqliteGuard.Apply(conn, ct, budget);
        if (views.Count > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: '{Path.GetFileName(dbPath)}' defines view(s) {string.Join(", ", views.Select(v => $"'{v}'"))}; a collector reads tables only, so any read through a view is refused and that artifact type is skipped (disclosed per artifact type).");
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
