using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace ForenSight.Core;

/// <summary>How many facts one collector module has produced for one sub-artifact so far.
/// The aggregate shape behind the live scan's "currently collecting" readout — see
/// <see cref="EphemeralFactStore.GroupCounts"/>.</summary>
/// <param name="ModuleId">Owning collector module id.</param>
/// <param name="SubArtifact">The module's own sub-artifact label for these facts.</param>
/// <param name="Count">Facts collected for that pair so far.</param>
public sealed record FactGroupCount(string ModuleId, string SubArtifact, long Count);

/// <summary>
/// Run-scoped fact store backed by an in-memory SQLite database. Holds every collected
/// fact for one scan and is WIPED on <see cref="Dispose"/> / process exit — nothing persists
/// but the exported report folder (Planning.md §3 ephemeral state). Never written to the target.
///
/// The connection is kept open for the store's lifetime: a "Data Source=:memory:" database
/// exists only while at least one connection is open, so disposing the store destroys it.
///
/// Gateway #17 (docs/gateways/gui-live-scan-facts-grid.md §5.2) makes this store readable WHILE a
/// scan is still writing to it: the GUI polls <see cref="All"/>/<see cref="Filter"/> on a
/// DispatcherTimer thread while ScanRunner's loop is calling <see cref="Add"/>. A single
/// ADO.NET connection is not thread-safe (an open SqliteDataReader interleaved with an INSERT on the
/// same connection is undefined), and a ":memory:" database cannot be reached from a second
/// connection, so every statement is serialized on one gate.
/// </summary>
public sealed class EphemeralFactStore : IDisposable
{
    // ponytail: one store-wide lock. Reads materialize the whole result list inside it, so a poll
    // tick briefly blocks the writing scan thread. Fine at this scale (a scan's Add calls are
    // batch-at-a-time, polls are ~300-500ms apart); revisit only if a poll measurably stalls a scan.
    private readonly object _gate = new();
    private readonly SqliteConnection _connection;

    public EphemeralFactStore()
    {
        _connection = new SqliteConnection("Data Source=:memory:");
        _connection.Open();

        using var create = _connection.CreateCommand();
        create.CommandText =
            """
            PRAGMA temp_store = MEMORY;
            CREATE TABLE facts (
                seq          INTEGER PRIMARY KEY AUTOINCREMENT,
                module_id    TEXT NOT NULL,
                sub_artifact TEXT NOT NULL,
                classification TEXT NOT NULL,
                fields_json  TEXT NOT NULL,
                severity     TEXT NULL
            );
            """;
        create.ExecuteNonQuery();
    }

    /// <summary>Persist one fact for the current run.</summary>
    public void Add(Fact fact)
    {
        ArgumentNullException.ThrowIfNull(fact);

        lock (_gate)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText =
                """
                INSERT INTO facts (module_id, sub_artifact, classification, fields_json, severity)
                VALUES ($module, $sub, $class, $fields, $severity);
                """;
            cmd.Parameters.AddWithValue("$module", fact.ModuleId);
            cmd.Parameters.AddWithValue("$sub", fact.SubArtifact);
            cmd.Parameters.AddWithValue("$class", fact.Classification.ToString());
            // NativeAOT constraint: string? and string are the identical runtime type and STJ's
            // source generator only emits a non-nullable DictionaryStringString typeinfo, so we
            // bridge the nullable-valued dictionary to it via (object). Same reason at All().
            var fields = (Dictionary<string, string>)(object)new Dictionary<string, string?>(fact.Fields);
            cmd.Parameters.AddWithValue(
                "$fields",
                JsonSerializer.Serialize(fields, ForenSightJsonContext.Default.DictionaryStringString));
            cmd.Parameters.AddWithValue("$severity", (object?)fact.Severity?.ToString() ?? DBNull.Value);
            cmd.ExecuteNonQuery();
        }
    }

    /// <summary>
    /// All facts collected so far, in insertion order. Safe to call from another thread while a scan
    /// is still adding to this store (Gateway #17 live poll) — returns a materialized snapshot, never
    /// a live cursor.
    /// </summary>
    public IReadOnlyList<Fact> All()
    {
        var results = new List<Fact>();

        lock (_gate)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT module_id, sub_artifact, classification, fields_json, severity FROM facts ORDER BY seq;";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var raw = JsonSerializer.Deserialize(
                              reader.GetString(3),
                              ForenSightJsonContext.Default.DictionaryStringString)
                          ?? new Dictionary<string, string>();
                // Same NativeAOT source-gen nullability bridge as Add() (see comment there).
                var fields = (IReadOnlyDictionary<string, string?>)(object)raw;
                var severity = reader.IsDBNull(4) ? (Severity?)null : Enum.Parse<Severity>(reader.GetString(4));

                results.Add(new Fact(
                    reader.GetString(0),
                    reader.GetString(1),
                    Enum.Parse<FactClassification>(reader.GetString(2)),
                    fields,
                    severity));
            }
        }

        return results;
    }

    /// <summary>
    /// Gateway #13 store-backed Filter Search: every collected fact whose searchable strings match
    /// <paramref name="query"/> (case-insensitive substring + whitespace token-AND, <see cref="FactFilter"/>).
    /// Reads only this ephemeral store — no target access, no footprint. Source order preserved.
    /// </summary>
    public IReadOnlyList<Fact> Filter(string? query) => FactFilter.Apply(All(), query);

    /// <summary>
    /// Per (module, sub-artifact) fact counts — the live "what is being collected right now" readout.
    /// Aggregated in SQL on purpose: the GUI polls this every ~400ms while a scan runs, and
    /// <see cref="All"/> would materialize every row AND JSON-deserialize every fields blob on each
    /// tick (at ~40k facts that alone pinned the UI thread). This returns tens of rows, not tens of
    /// thousands, and touches no fields_json at all. Ordered by first appearance so the readout reads
    /// as a chronological "now scanning X" list rather than reshuffling as counts change.
    /// </summary>
    public IReadOnlyList<FactGroupCount> GroupCounts()
    {
        var results = new List<FactGroupCount>();

        lock (_gate)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText =
                """
                SELECT module_id, sub_artifact, COUNT(*), MIN(seq) AS first_seq
                FROM facts
                GROUP BY module_id, sub_artifact
                ORDER BY first_seq;
                """;
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
                results.Add(new FactGroupCount(reader.GetString(0), reader.GetString(1), reader.GetInt64(2)));
        }

        return results;
    }

    public void Dispose()
    {
        // Same gate: a caller-owned store (Gateway #17) is disposed by the GUI after its poll timer
        // stops, so tearing the connection down must not race a poll that is mid-read.
        lock (_gate)
            _connection.Dispose();
    }
}
