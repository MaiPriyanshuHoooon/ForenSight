using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS TCC sub-collector for Gateway #15 phase-2a (docs/gateways/filesystem-system-artifacts.md
/// §1.2 row "TCC"): the per-user and system-wide <c>TCC.db</c> privacy-grant databases — which
/// app got camera/microphone/full-disk-access/etc, and when. Real SQLite databases, schema
/// verified on this dev host (table <c>access</c>: service/client/auth_value/last_modified —
/// last_modified is a plain Unix-epoch integer, NOT the Mac-absolute epoch the other macOS SQLite
/// artifacts in this suite use).
///
/// Same safe-open idiom as every other SQLite artifact in this codebase
/// (<see cref="BrowserSqliteAcquisition"/>): immutable read-only open on a closed DB, scratch-copy
/// on a live WAL-mode DB, never a read-write open of the on-target path. The SYSTEM TCC.db
/// (<c>/Library/Application Support/com.apple.TCC/TCC.db</c>) is root-owned/permission-restricted
/// on a live host — <see cref="BrowserSqliteAcquisition.OpenAsync"/> already catches that as an
/// <see cref="UnauthorizedAccessException"/> and returns null with a footprint entry, so this
/// collector's own elevation disclosure is additive context, not a new failure path.
/// </summary>
internal static class MacTccCollector
{
    private const string Sub = "Privacy Grants (TCC)";
    private const int RowCap = 10_000;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(home))
        {
            var userPath = Path.Combine(home, "Library", "Application Support", "com.apple.TCC", "TCC.db");
            facts.AddRange(await ReadTccAsync(moduleId, scratchDir, userPath, "user", context, ct));
        }

        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"{Sub}: system TCC.db read attempted at privilege = " +
            $"{(Environment.IsPrivilegedProcess ? "elevated (root)" : "unprivileged")} — a permission " +
            "denial there is expected and handled cleanly (skip + disclose), not a crash.");
        const string systemPath = "/Library/Application Support/com.apple.TCC/TCC.db";
        facts.AddRange(await ReadTccAsync(moduleId, scratchDir, systemPath, "system", context, ct));

        return facts;
    }

    private static async Task<IReadOnlyList<Fact>> ReadTccAsync(
        string moduleId, string scratchDir, string dbPath, string scope, CollectionContext context, CancellationToken ct)
    {
        using var conn = await BrowserSqliteAcquisition.OpenAsync(dbPath, scratchDir, moduleId, Sub, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return Array.Empty<Fact>();

        try
        {
            return await ReadAccessRowsAsync(conn, moduleId, scope, dbPath, ct);
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
            // Hostile/corrupt DB, or a schema drift on a future macOS version — isolate, never crash.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{Sub}: '{dbPath}' query failed ({ex.GetType().Name}: {ex.Message}) — skipped.");
            return Array.Empty<Fact>();
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex) when (!ct.IsCancellationRequested && SubArtifactRunner.HostileReason(ex) is { } why)
        {
            // Not under a SubArtifactRunner: disclose this store's stop here so the rest of the tier survives.
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{Sub}: '{dbPath}' skipped — {why}");
            return Array.Empty<Fact>();
        }
    }


    /// <summary>
    /// Names the state stored in <c>auth_value</c>. Apple's documented enum is
    /// 0 = Denied, 1 = Unknown, 2 = Allowed, 3 = Limited, and the raw integer is always reported
    /// alongside this so the decode can be independently checked.
    ///
    /// Anything outside that enum is labelled as unrecognised WITH its number rather than guessed
    /// at. This is not hypothetical: the macOS 26.2 verification host stores values 4 and 5 (one
    /// and five rows respectively) that are in no published TCC enum. Inventing a meaning for those
    /// would put a fabricated authorisation state into an evidence report, so they are reported as
    /// exactly what they are — a value this build does not recognise.
    /// </summary>
    internal static string DecodeAuthValue(long value) => value switch
    {
        0 => "Denied",
        1 => "Unknown",
        2 => "Allowed",
        3 => "Limited",
        _ => $"Unrecognised value ({value}) — not in Apple's documented TCC enum; reported raw, not interpreted",
    };

    /// <summary>Pure query+column-mapping logic against an already-open connection — unit-testable
    /// against a synthetic in-memory DB carrying the real <c>access</c> table schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadAccessRowsAsync(
        Microsoft.Data.Sqlite.SqliteConnection conn, string moduleId, string scope, string dbPath, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT service, client, auth_value, last_modified
            FROM access
            ORDER BY last_modified DESC
            LIMIT {RowCap};
            """;
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["scope"] = scope,
                    ["service"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["client"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    // Raw stored value is always kept verbatim; the decode below sits ALONGSIDE it and
                    // never replaces it. Naming a state is not scoring it — whether a given grant is
                    // alarming stays with the analyzer layer.
                    ["auth_value_raw"] = reader.IsDBNull(2) ? null : reader.GetInt64(2).ToString(),
                    ["auth_value"] = reader.IsDBNull(2) ? null : DecodeAuthValue(reader.GetInt64(2)),
                    // D3: TCC.db is suspect-controlled; a row with an out-of-range last_modified degrades
                    // just this field to null instead of throwing out of the row loop.
                    ["last_modified_utc"] = reader.IsDBNull(3) ? null : EpochTime.FromUnixSeconds(reader.GetInt64(3))?.ToString("O"),
                    ["source_db"] = dbPath,
                }));
        }
        return facts;
    }
}
