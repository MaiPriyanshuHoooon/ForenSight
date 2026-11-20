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

    [DllImport("e_sqlite3", EntryPoint = "sqlite3_trace_v2", CallingConvention = CallingConvention.Cdecl)]
    private static extern unsafe int TraceV2(IntPtr db, uint mask, delegate* unmanaged[Cdecl]<uint, IntPtr, IntPtr, IntPtr, int> callback, IntPtr ctx);

    // Native trace_v2 callback (NativeAOT-safe, no delegate marshalling): statement start resets the statement clock, a row or statement end pauses it.
    [UnmanagedCallersOnly(CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvCdecl) })]
    private static int OnTrace(uint type, IntPtr ctx, IntPtr p, IntPtr x)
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
    }

    /// <summary>Per-statement time budget plus a ceiling of four budgets per connection, both counting SQLite statement time only, <c>trusted_schema</c> off,
    /// a value-size limit, and an authorizer that denies every view or trigger body (any call whose innermost view/trigger is set), view reads and recursive CTEs:
    /// a collector reads real tables, so a view standing in for one fails that read (SqliteException 23, "not authorized") instead of running attacker SQL. Past the
    /// budget, or once <paramref name="ct"/> fires, SQLite interrupts the statement (SqliteException 9); the read fails and the sub-artifact runner discloses it, never
    /// the scan. Returns the names of any views found, for up-front disclosure.</summary>
    public static unsafe IReadOnlyList<string> Apply(SqliteConnection conn, CancellationToken ct, TimeSpan? budget = null)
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
        Meters[db] = meter;
        // No fallback: a missing trace_v2 binding throws here and fails every SQLite test, rather than silently counting C# time.
        TraceV2(db, TraceStmt | TraceProfile | TraceRow | TraceClose, &OnTrace, db);

        SQLitePCL.raw.sqlite3_progress_handler(conn.Handle, 10_000, _ =>
        {
            if (ct.IsCancellationRequested)
                return 1;
            meter.Run(Stopwatch.GetTimestamp());
            return Stopwatch.GetElapsedTime(0, meter.Statement) <= limit && Stopwatch.GetElapsedTime(0, meter.Connection) <= ceiling ? 0 : 1;
        }, null);
        SQLitePCL.raw.sqlite3_set_authorizer(conn.Handle,
            (_, action, p1, _, _, inner) => action == SqliteRecursive || inner.utf8_to_string() is not null
                || (action == SQLitePCL.raw.SQLITE_READ && p1.utf8_to_string() is { } t && views.Contains(t))
                ? SQLitePCL.raw.SQLITE_DENY : SQLitePCL.raw.SQLITE_OK,
            null);
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA trusted_schema = off;";
        pragma.ExecuteNonQuery();
        return views.ToList();
    }
}
