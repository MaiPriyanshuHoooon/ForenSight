using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Common;

/// <summary>Hostile-schema defence for every SQLite store that comes from a suspect-writable source (phone backups, browser/OS stores).</summary>
internal static class SqliteGuard
{
    /// <summary>Per-statement budget for Live scans.</summary>
    internal static readonly TimeSpan LiveBudget = TimeSpan.FromSeconds(90);

    /// <summary>Per-statement budget for Lab scans and phone databases (years of messages read in seconds, so this is generous).</summary>
    internal static readonly TimeSpan LabBudget = TimeSpan.FromMinutes(10);

    /// <summary>The budget tier for a scan: Lab gets the long one.</summary>
    internal static TimeSpan BudgetFor(bool labMode) => labMode ? LabBudget : LiveBudget;

    // One value, blob or SQL string over this fails with "string or blob too big" instead of allocating (zeroblob / printf bombs); per connection, so the shared SQLite heap is never capped.
    private const int MaxValueBytes = 64 * 1024 * 1024;
    private const int SqliteLimitLength = 0;
    private const int SqliteRecursive = 33;

    /// <summary>Per-statement time budget (the clock restarts at each statement start) plus a cumulative in-statement ceiling of four budgets per connection,
    /// <c>trusted_schema</c> off, a value-size limit, and an authorizer that denies every view or trigger body (any call whose innermost view/trigger is set), view
    /// reads and recursive CTEs: a collector reads real tables, so a view standing in for one fails that read (SqliteException "not authorized") instead of
    /// running attacker SQL. Past the budget, or once <paramref name="ct"/> fires, SQLite interrupts the statement; the read fails (disclosed per sub-artifact),
    /// never the scan. Returns the names of any views found, for disclosure.</summary>
    public static IReadOnlyList<string> Apply(SqliteConnection conn, CancellationToken ct, TimeSpan? budget = null)
    {
        SQLitePCL.raw.sqlite3_limit(conn.Handle, SqliteLimitLength, MaxValueBytes);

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
        var ceiling = limit * 4;
        long last = System.Diagnostics.Stopwatch.GetTimestamp();
        var busy = TimeSpan.Zero;
        // Statement start (v1 trace) restarts the clock; the progress handler interrupts only inside a running statement.
        SQLitePCL.raw.sqlite3_trace(conn.Handle, (object _, string _) => { clock.Restart(); last = System.Diagnostics.Stopwatch.GetTimestamp(); }, null);
        SQLitePCL.raw.sqlite3_progress_handler(conn.Handle, 10_000, _ =>
        {
            var now = System.Diagnostics.Stopwatch.GetTimestamp();
            busy += System.Diagnostics.Stopwatch.GetElapsedTime(last, now);
            last = now;
            return clock.Elapsed > limit || busy > ceiling || ct.IsCancellationRequested ? 1 : 0;
        }, null);
        SQLitePCL.raw.sqlite3_set_authorizer(conn.Handle,
            (_, action, p1, _, _, inner) => action == SqliteRecursive || inner.utf8_to_string() is not null
                || (action == SQLitePCL.raw.SQLITE_READ && p1.utf8_to_string() is { } t && views.Contains(t))
                ? SQLitePCL.raw.SQLITE_DENY : SQLitePCL.raw.SQLITE_OK,
            null);
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA trusted_schema = OFF;";
        pragma.ExecuteNonQuery();
        return views.ToList();
    }
}
