using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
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

    /// <summary>Connection string for a read-only IMMUTABLE open (no locks, no journal/WAL/shm read or created beside the file, no pooling); ';' is escaped so a hostile path cannot inject keywords.</summary>
    internal static string ImmutableConnectionString(string path) => new SqliteConnectionStringBuilder
    {
        DataSource = new Uri(Path.GetFullPath(path)).AbsoluteUri.Replace(";", "%3B", StringComparison.Ordinal) + "?mode=ro&immutable=1",
        Mode = SqliteOpenMode.ReadOnly,
        Pooling = false,
    }.ToString();

    // One value, blob or SQL string over this fails with "string or blob too big" instead of allocating (zeroblob / printf bombs); per connection, so the shared SQLite heap is never capped.
    private const int MaxValueBytes = 64 * 1024 * 1024;
    private const int SqliteLimitLength = 0;
    private const int SqliteRecursive = 33;

    private const uint TraceStmt = 1, TraceProfile = 2, TraceRow = 4, TraceClose = 8;

    // SQLite-only time per connection: runs between a statement start / first progress tick and the next row or statement end; C# time between rows never counts.
    private sealed class Meter
    {
        public long Last;
        public bool Paused = true;
        public long Statement;
        public long Connection;

        public void Run(long now)
        {
            if (!Paused)
            {
                Statement += now - Last;
                Connection += now - Last;
            }
            Last = now;
            Paused = false;
        }
    }

    private static readonly ConcurrentDictionary<IntPtr, Meter> Meters = new();

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int TraceCallback(uint type, IntPtr ctx, IntPtr p, IntPtr x);

    [DllImport("e_sqlite3", EntryPoint = "sqlite3_trace_v2", CallingConvention = CallingConvention.Cdecl)]
    private static extern int TraceV2(IntPtr db, uint mask, IntPtr callback, IntPtr ctx);

    // Kept in a static so the native side never calls a collected delegate.
    private static readonly TraceCallback OnTrace = (type, ctx, _, _) =>
    {
        if (type == TraceClose)
            Meters.TryRemove(ctx, out _);
        else if (Meters.TryGetValue(ctx, out var m))
        {
            if (type == TraceStmt)
            {
                m.Statement = 0;
                m.Paused = true;
            }
            m.Run(Stopwatch.GetTimestamp());
            if (type is TraceRow or TraceProfile)
                m.Paused = true;
        }
        return 0;
    };

    private static readonly IntPtr OnTracePtr = Marshal.GetFunctionPointerForDelegate(OnTrace);

    /// <summary>Per-statement time budget plus a ceiling of four budgets per connection, both counting SQLite statement time only, <c>trusted_schema</c> off,
    /// a value-size limit, and an authorizer that denies every view or trigger body (any call whose innermost view/trigger is set), view reads and recursive CTEs:
    /// a collector reads real tables, so a view standing in for one fails that read (SqliteException "not authorized") instead of running attacker SQL. Past the
    /// budget, or once <paramref name="ct"/> fires, SQLite interrupts the statement; the read fails, never the scan. <paramref name="disclose"/> is told once per
    /// connection about the first budget stop and the first refusal — the one place a hostile store is disclosed. Returns the names of any views found.</summary>
    public static IReadOnlyList<string> Apply(SqliteConnection conn, CancellationToken ct, TimeSpan? budget = null, Action<string>? disclose = null)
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

        var limit = budget ?? LabBudget;
        var meter = new Meter();
        var ceiling = TimeSpan.FromTicks(limit.Ticks * 4);
        var db = conn.Handle!.DangerousGetHandle();
        try
        {
            Meters[db] = meter;
            TraceV2(db, TraceStmt | TraceProfile | TraceRow | TraceClose, OnTracePtr, db);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            // No trace_v2 binding: statement starts still reset the clock, rows cannot pause it, so the connection ceiling is dropped rather than misfire on C# time.
            Meters.TryRemove(db, out _);
            ceiling = TimeSpan.MaxValue;
            SQLitePCL.raw.sqlite3_trace(conn.Handle, (object _, string _) => { meter.Statement = 0; meter.Paused = true; }, null);
        }

        var stopped = false;
        var refused = false;
        SQLitePCL.raw.sqlite3_progress_handler(conn.Handle, 10_000, _ =>
        {
            if (ct.IsCancellationRequested)
                return 1;
            meter.Run(Stopwatch.GetTimestamp());
            if (Stopwatch.GetElapsedTime(0, meter.Statement) <= limit && Stopwatch.GetElapsedTime(0, meter.Connection) <= ceiling)
                return 0;
            if (!stopped)
            {
                stopped = true;
                disclose?.Invoke($"a statement was stopped at the time budget ({limit.TotalSeconds:0.#} s per statement, {ceiling.TotalSeconds:0.#} s per store; hostile or runaway SQL), so that read is incomplete or empty.");
            }
            return 1;
        }, null);
        SQLitePCL.raw.sqlite3_set_authorizer(conn.Handle,
            (_, action, p1, _, _, inner) =>
            {
                var via = inner.utf8_to_string();
                var table = p1.utf8_to_string();
                var deny = action == SqliteRecursive || via is not null || (action == SQLitePCL.raw.SQLITE_READ && table is not null && views.Contains(table));
                if (deny && !refused)
                {
                    refused = true;
                    var what = via is not null ? $"view or trigger '{via}'" : action == SqliteRecursive ? "recursive query" : $"view '{table}'";
                    disclose?.Invoke($"a {what} stood in for a table the collector reads; it was refused, not executed, so that read is empty.");
                }
                return deny ? SQLitePCL.raw.SQLITE_DENY : SQLitePCL.raw.SQLITE_OK;
            },
            null);
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA trusted_schema = OFF;";
        pragma.ExecuteNonQuery();
        return views.ToList();
    }
}
