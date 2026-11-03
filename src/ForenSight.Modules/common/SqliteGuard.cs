using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Common;

/// <summary>Hostile-schema defence for every SQLite store that comes from a suspect-writable source (phone backups, browser/OS stores).</summary>
internal static class SqliteGuard
{
    /// <summary>Per-statement budget for Live scans.</summary>
    internal static readonly TimeSpan LiveBudget = TimeSpan.FromSeconds(90);

    /// <summary>Per-statement budget for Lab scans and phone databases (years of messages read in seconds, so this is generous).</summary>
    internal static readonly TimeSpan LabBudget = TimeSpan.FromMinutes(10);

    // Process-wide (SQLite offers no per-connection heap cap); generous so the ephemeral fact store never meets it.
    private const long HeapCeilingBytes = 6L * 1024 * 1024 * 1024;
    private static readonly object HeapOnce = new();
    private static bool _heapSet;

    /// <summary>Per-statement time budget (the clock restarts at each statement start), <c>trusted_schema</c> off, a heap ceiling, and every
    /// view in the store made unreadable: a collector reads real tables, so a view standing in for one is hostile and fails that read
    /// (SqliteException "not authorized") instead of running attacker SQL. Past the budget, or once <paramref name="ct"/> fires, SQLite
    /// interrupts the statement; the read fails (disclosed per sub-artifact), never the scan.</summary>
    public static void Apply(SqliteConnection conn, CancellationToken ct, TimeSpan? budget = null)
    {
        lock (HeapOnce)
            if (!_heapSet)
            {
                SQLitePCL.raw.sqlite3_hard_heap_limit64(HeapCeilingBytes);
                _heapSet = true;
            }

        var views = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        using (var q = conn.CreateCommand())
        {
            q.CommandText = "SELECT name FROM sqlite_schema WHERE type = 'view'";
            using var r = q.ExecuteReader();
            while (r.Read())
                views.Add(r.GetString(0));
        }

        var clock = System.Diagnostics.Stopwatch.StartNew();
        var limit = budget ?? LabBudget;
        // Statement start (v1 trace) restarts the clock; the progress handler interrupts only inside a running statement.
        SQLitePCL.raw.sqlite3_trace(conn.Handle, (object _, string _) => clock.Restart(), null);
        SQLitePCL.raw.sqlite3_progress_handler(conn.Handle, 10_000,
            _ => clock.Elapsed > limit || ct.IsCancellationRequested ? 1 : 0, null);
        if (views.Count > 0)
            SQLitePCL.raw.sqlite3_set_authorizer(conn.Handle,
                (_, action, p1, _, _, _) => action == SQLitePCL.raw.SQLITE_READ && p1.utf8_to_string() is { } t && views.Contains(t) ? SQLitePCL.raw.SQLITE_DENY : SQLitePCL.raw.SQLITE_OK,
                null);
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA trusted_schema = OFF;";
        pragma.ExecuteNonQuery();
    }
}
