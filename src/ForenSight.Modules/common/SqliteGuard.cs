using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Common;

/// <summary>Hostile-schema defence for every SQLite store that comes from a suspect-writable source (phone backups, browser/OS stores).</summary>
internal static class SqliteGuard
{
    /// <summary>The longest any one statement stream on a guarded connection may run. A real store reads in seconds.</summary>
    internal static TimeSpan QueryBudget { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Time budget (SQLite's progress handler) plus <c>trusted_schema</c> off on <paramref name="conn"/>.
    /// Pure SQL (a recursive CTE behind a view) can run forever and trusted_schema does not stop it, so past the budget,
    /// or once <paramref name="ct"/> fires, SQLite interrupts the statement and the read fails (disclosed per sub-artifact), never the scan.</summary>
    public static void Apply(SqliteConnection conn, CancellationToken ct, TimeSpan? budget = null)
    {
        var deadline = System.Diagnostics.Stopwatch.StartNew();
        var limit = budget ?? QueryBudget;
        SQLitePCL.raw.sqlite3_progress_handler(conn.Handle, 10_000,
            _ => deadline.Elapsed > limit || ct.IsCancellationRequested ? 1 : 0, null);
        // No view or trigger in a suspect store may call an application-defined or side-effecting function.
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA trusted_schema = OFF;";
        pragma.ExecuteNonQuery();
    }
}
