using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Execution/Usage sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Execution / usage"): the
/// <c>knowledgeC.db</c> app-usage/focus event store and the <c>QuarantineEventsV2</c>
/// download-provenance store — both real SQLite databases (verified on this dev host, not
/// guessed), read via the SAME safe-open idiom Browser Artifacts already established
/// (<see cref="BrowserSqliteAcquisition"/>: immutable read-only open on a closed/checkpointed DB,
/// scratch-copy-then-open on a live WAL-mode DB — never a read-write open of the on-target path,
/// never a stray <c>-wal</c>/<c>-shm</c> left next to the source). This still reads the on-target
/// file via a standard file API (no macOS raw-volume-bypass route exists in this codebase yet),
/// so it MAY touch <c>atime</c> on it — disclosed at the <see cref="MacArtifactsModule"/> level
/// rather than claimed absent here (an earlier "no atime mutation" claim on this line was
/// empirically false: the Gateway #15 integrity test observed the QuarantineEventsV2 DB's atime
/// move on read).
/// </summary>
internal static class MacExecutionUsageCollector
{
    private const string SubUsage = "App Usage / Focus (knowledgeC.db)";
    private const string SubQuarantine = "Download Provenance (Quarantine)";
    private const int RowCap = 10_000;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();

        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubUsage,
            () => CollectKnowledgeCAsync(moduleId, scratchDir, home, context, ct), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubQuarantine,
            () => CollectQuarantineAsync(moduleId, scratchDir, home, context, ct), ct);

        return facts;
    }

    // ---- knowledgeC.db (ZOBJECT: ZSTREAMNAME/ZVALUESTRING/ZSTARTDATE/ZENDDATE, Core Data epoch) -----

    private static async Task<IReadOnlyList<Fact>> CollectKnowledgeCAsync(
        string moduleId, string scratchDir, string home, CollectionContext context, CancellationToken ct)
    {
        var path = Path.Combine(home, "Library", "Application Support", "Knowledge", "knowledgeC.db");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(path, scratchDir, moduleId, SubUsage, context.Footprint, ct);
        return conn is null ? Array.Empty<Fact>() : await ReadKnowledgeCAsync(conn, moduleId, ct);
    }

    /// <summary>Pure query+column-mapping logic against an already-open connection — unit-testable
    /// against a synthetic in-memory DB carrying the real <c>ZOBJECT</c> schema, no file/TCC/FDA
    /// plumbing needed.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadKnowledgeCAsync(SqliteConnection conn, string moduleId, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT ZSTREAMNAME, ZVALUESTRING, ZSTARTDATE, ZENDDATE
            FROM ZOBJECT
            WHERE ZSTREAMNAME IS NOT NULL
            ORDER BY ZSTARTDATE DESC
            LIMIT {RowCap};
            """;
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            facts.Add(new Fact(moduleId, SubUsage, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["stream"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["value"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["start_utc"] = reader.IsDBNull(2) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(2))?.ToString("O"),
                    ["end_utc"] = reader.IsDBNull(3) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(3))?.ToString("O"),
                }));
        }
        return facts;
    }

    // ---- QuarantineEventsV2 (LSQuarantineEvent, Core Data / same Mac-absolute epoch as above) -------

    private static async Task<IReadOnlyList<Fact>> CollectQuarantineAsync(
        string moduleId, string scratchDir, string home, CollectionContext context, CancellationToken ct)
    {
        // Verified real path on a live macOS host: lives under Preferences (a naming holdover — it
        // is a genuine SQLite database despite the ".../Preferences/..." path), NOT under
        // "Application Support/Quarantine" as an unverified guess might assume.
        var path = Path.Combine(home, "Library", "Preferences", "com.apple.LaunchServices.QuarantineEventsV2");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(path, scratchDir, moduleId, SubQuarantine, context.Footprint, ct);
        return conn is null ? Array.Empty<Fact>() : await ReadQuarantineAsync(conn, moduleId, ct);
    }

    /// <summary>Pure query+column-mapping logic against an already-open connection — unit-testable
    /// against a synthetic in-memory DB carrying the real <c>LSQuarantineEvent</c> schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadQuarantineAsync(SqliteConnection conn, string moduleId, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText =
            $"""
            SELECT LSQuarantineTimeStamp, LSQuarantineAgentBundleIdentifier, LSQuarantineAgentName,
                   LSQuarantineDataURLString, LSQuarantineOriginURLString, LSQuarantineSenderName
            FROM LSQuarantineEvent
            ORDER BY LSQuarantineTimeStamp DESC
            LIMIT {RowCap};
            """;
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            facts.Add(new Fact(moduleId, SubQuarantine, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["quarantined_utc"] = reader.IsDBNull(0) ? null : BrowserSqliteAcquisition.FromMacAbsoluteTime(reader.GetDouble(0))?.ToString("O"),
                    ["responsible_app_bundle_id"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["responsible_app_name"] = reader.IsDBNull(2) ? null : reader.GetString(2),
                    ["downloaded_from_url"] = reader.IsDBNull(3) ? null : reader.GetString(3),
                    ["origin_url"] = reader.IsDBNull(4) ? null : reader.GetString(4),
                    ["sender_name"] = reader.IsDBNull(5) ? null : reader.GetString(5),
                }));
        }
        return facts;
    }
}
