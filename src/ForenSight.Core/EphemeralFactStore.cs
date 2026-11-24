using System.Collections.Concurrent;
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
/// Gateway #17 (docs/decisions/gui-live-scan-facts-grid.md §5.2) makes this store readable WHILE a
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

    // Live (module, sub-artifact) tallies, maintained on the WRITE path instead of re-derived by a
    // GROUP BY on every read. Measured on this store: the aggregate was a full table scan, 67ms at
    // 100k facts and 1,408ms at 1.5M, and the GUI polls it every 400ms while holding this same gate
    // — so late in a large scan the store was locked essentially continuously and collector inserts
    // queued behind a scan that existed to produce forty numbers. Counting on insert is O(1) and the
    // writer already has every value it needs.
    private readonly Dictionary<(string ModuleId, string SubArtifact), (long Count, long FirstSeq)> _groupCounts = new();
    private long _seq;
    private readonly SqliteConnection _connection;

    public EphemeralFactStore() : this("Data Source=:memory:", "")
    {
    }

    // leadingPragmas run before CREATE TABLE, so a file-backed export never creates a -journal sidecar.
    private EphemeralFactStore(string connectionString, string leadingPragmas)
    {
        _connection = new SqliteConnection(connectionString);
        _connection.Open();

        using var create = _connection.CreateCommand();
        create.CommandText = leadingPragmas +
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

    /// <summary>Rows per explicit transaction in <see cref="AddRange"/>. The gate is released
    /// between chunks so a Gateway #17 live poll (~300-500ms) can interleave instead of waiting on a
    /// 310k-row collector batch; big enough that the per-commit fsync-equivalent cost is amortised away.</summary>
    private const int InsertBatchSize = 2_000;

    // Test-only seam (InternalsVisibleTo ForenSight.Tests): fires on the writer's own thread between
    // AddRange chunks, with the gate already released, so a test can pin "a reader gets a real window
    // between chunks" as a fact instead of racing a poll thread against OS scheduling. No-op in production.
    internal Action? AfterChunkCommitted;

    /// <summary>Persist one fact for the current run.</summary>
    public void Add(Fact fact)
    {
        ArgumentNullException.ThrowIfNull(fact);

        lock (_gate)
        {
            using var cmd = CreateInsertCommand();
            Bind(cmd, fact);
            cmd.ExecuteNonQuery();
            CountLocked(fact);
        }
    }

    /// <summary>
    /// Persist a whole collector/analyzer batch. One prepared INSERT reused inside an explicit
    /// transaction per <see cref="InsertBatchSize"/> rows, instead of a fresh command and an implicit
    /// per-row commit — the same rows, an order of magnitude cheaper at 683k facts. Chunked rather
    /// than one transaction for the whole batch so the live-scan poll is never starved (see the gate
    /// note above and docs/decisions/gui-live-scan-facts-grid.md §5.2).
    /// </summary>
    public void AddRange(IEnumerable<Fact> facts)
    {
        ArgumentNullException.ThrowIfNull(facts);

        using var source = facts.GetEnumerator();
        var more = source.MoveNext();
        while (more)
        {
            lock (_gate)
            {
                using var tx = _connection.BeginTransaction();
                using var cmd = CreateInsertCommand();
                cmd.Transaction = tx;
                cmd.Prepare();
                for (var i = 0; i < InsertBatchSize && more; i++, more = source.MoveNext())
                {
                    Bind(cmd, source.Current);
                    cmd.ExecuteNonQuery();
                    CountLocked(source.Current);
                }
                tx.Commit();
            }
            AfterChunkCommitted?.Invoke();
        }
    }

    /// <summary>The INSERT with its five parameters declared once, so <see cref="Bind"/> only ever
    /// assigns values and the statement is parsed once per batch rather than once per fact.</summary>
    private SqliteCommand CreateInsertCommand()
    {
        var cmd = _connection.CreateCommand();
        cmd.CommandText =
            """
            INSERT INTO facts (module_id, sub_artifact, classification, fields_json, severity)
            VALUES ($module, $sub, $class, $fields, $severity);
            """;
        cmd.Parameters.Add("$module", SqliteType.Text);
        cmd.Parameters.Add("$sub", SqliteType.Text);
        cmd.Parameters.Add("$class", SqliteType.Text);
        cmd.Parameters.Add("$fields", SqliteType.Text);
        cmd.Parameters.Add("$severity", SqliteType.Text);
        return cmd;
    }

    private static void Bind(SqliteCommand cmd, Fact fact)
    {
        ArgumentNullException.ThrowIfNull(fact);

        cmd.Parameters[0].Value = fact.ModuleId;
        cmd.Parameters[1].Value = fact.SubArtifact;
        cmd.Parameters[2].Value = fact.Classification.ToString();
        // NativeAOT constraint: string? and string are the identical runtime type and STJ's
        // source generator only emits a non-nullable DictionaryStringString typeinfo, so we
        // bridge the nullable-valued dictionary to it via (object). Same reason at All().
        var fields = (Dictionary<string, string>)(object)new Dictionary<string, string?>(fact.Fields);
        cmd.Parameters[3].Value =
            JsonSerializer.Serialize(fields, ForenSightJsonContext.Default.DictionaryStringString);
        cmd.Parameters[4].Value = (object?)fact.Severity?.ToString() ?? DBNull.Value;
    }

    /// <summary>
    /// All facts collected so far, in insertion order. Safe to call from another thread while a scan
    /// is still adding to this store (Gateway #17 live poll) — returns a materialized snapshot, never
    /// a live cursor.
    /// </summary>
    public IReadOnlyList<Fact> All(int maxDegree = -1) // -1 = TPL default; ScanRunner passes an operator --workers cap
    {
        var rows = new (string Module, string Sub, FactClassification Class, byte[] Json, Severity? Severity)[AllChunkRows];
        var chunk = new Fact[AllChunkRows];
        // Read-back is allocation-bound at 800k facts, so module ids, sub-artifacts and field keys are shared, not per row.
        var names = new Dictionary<string, string>(StringComparer.Ordinal);
        var keys = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        var sizes = new ConcurrentDictionary<string, int>(StringComparer.Ordinal);
        string Intern(string s) => names.TryGetValue(s, out var shared) ? shared : names[s] = s;

        List<Fact> results;
        lock (_gate)
        {
            results = new List<Fact>((int)Math.Min(_seq, int.MaxValue));
            using var cmd = _connection.CreateCommand();
            cmd.CommandText = "SELECT module_id, sub_artifact, classification, fields_json, severity FROM facts ORDER BY seq;";
            using var reader = cmd.ExecuteReader();
            var more = true;
            while (more)
            {
                // Rows are read serially (one connection), then the chunk's JSON is deserialised in parallel; index order is kept.
                var n = 0;
                while (n < AllChunkRows && (more = reader.Read()))
                {
                    // The TEXT column's raw bytes, which are UTF-8 because this store never sets PRAGMA encoding (SQLite's default).
                    rows[n++] = (Intern(reader.GetString(0)), Intern(reader.GetString(1)), Enum.Parse<FactClassification>(reader.GetString(2)),
                                 reader.GetFieldValue<byte[]>(3), reader.IsDBNull(4) ? null : Enum.Parse<Severity>(reader.GetString(4)));
                }
                if (n == 0) break;
                if (n < ParallelThresholdRows)
                    for (var i = 0; i < n; i++) chunk[i] = ToFact(rows[i], keys, sizes);
                else
                    Parallel.For(0, n, new ParallelOptions { MaxDegreeOfParallelism = maxDegree }, i => chunk[i] = ToFact(rows[i], keys, sizes));
                for (var i = 0; i < n; i++) results.Add(chunk[i]);
                Array.Clear(rows, 0, n);
            }
        }

        return results;
    }

    // Bounded so the raw JSON bytes of a 800k-fact store are never all alive at once beside the facts built from them.
    private const int AllChunkRows = 16_384;
    private const int ParallelThresholdRows = 512;

    /// <summary>Decodes fields_json exactly as STJ's Dictionary&lt;string, string&gt; did: keys, values, order, last-wins duplicates, and the same rejections.</summary>
    internal static Fact ToFact((string Module, string Sub, FactClassification Class, byte[] Json, Severity? Severity) row,
        ConcurrentDictionary<string, string> keys, ConcurrentDictionary<string, int>? sizes = null)
    {
        try { return Decode(row, keys, sizes); }
        // GetString throws InvalidOperationException on an invalid escape (a lone surrogate); STJ surfaces that as JsonException.
        catch (InvalidOperationException e) { throw new JsonException(e.Message, e); }
    }

    private static Fact Decode((string Module, string Sub, FactClassification Class, byte[] Json, Severity? Severity) row,
        ConcurrentDictionary<string, string> keys, ConcurrentDictionary<string, int>? sizes)
    {
        var reader = new Utf8JsonReader(row.Json);
        reader.Read();
        // Presized from the sub-artifact's last field count: a capacity hint only, it never affects keys, values or order.
        var size = sizes is not null && sizes.TryGetValue(row.Sub, out var last) ? last : 0;
        var fields = new Dictionary<string, string?>(size);
        if (reader.TokenType != JsonTokenType.Null)
        {
            if (reader.TokenType != JsonTokenType.StartObject)
                throw new JsonException($"fields_json is a {reader.TokenType}, not an object.");
            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                var read = reader.GetString()!;
                var key = keys.GetOrAdd(read, read);
                reader.Read();
                // Indexer, not Add: a duplicate key keeps last-wins at its first position, exactly as STJ's dictionary converter.
                fields[key] = reader.TokenType switch
                {
                    JsonTokenType.Null => null,
                    JsonTokenType.String => reader.GetString(),
                    var t => throw new JsonException($"fields_json value for '{key}' is a {t}, not a string."),
                };
            }
            if (reader.TokenType != JsonTokenType.EndObject)
                throw new JsonException($"fields_json object is not closed (found {reader.TokenType}).");
        }
        if (sizes is not null && size != fields.Count) sizes[row.Sub] = fields.Count;
        // Trailing content after the value is rejected, as STJ does, never silently dropped.
        if (reader.Read())
            throw new JsonException($"fields_json has trailing content ({reader.TokenType}) after its value.");
        return new Fact(row.Module, row.Sub, row.Class, fields, row.Severity);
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
    /// <summary>Live per-(module, sub-artifact) counts, in the order each group first appeared.
    ///
    /// Reads the tallies kept by the insert path rather than aggregating the table — the GUI polls
    /// this every 400ms during a scan, and as a GROUP BY it cost 1,408ms at 1.5M facts while holding
    /// the insert gate. It is O(groups), and there are forty of them on a full sweep.</summary>
    public IReadOnlyList<FactGroupCount> GroupCounts()
    {
        lock (_gate)
        {
            var results = new List<FactGroupCount>(_groupCounts.Count);
            foreach (var (key, value) in _groupCounts)
                results.Add(new FactGroupCount(key.ModuleId, key.SubArtifact, value.Count));
            // MIN(seq) per group, as the SQL ordering did: groups read in the order they first
            // appeared, so the activity list grows downward instead of reshuffling every tick.
            var order = new Dictionary<(string, string), long>();
            foreach (var (key, value) in _groupCounts)
                order[key] = value.FirstSeq;
            results.Sort((a, b) => order[(a.ModuleId, a.SubArtifact)].CompareTo(order[(b.ModuleId, b.SubArtifact)]));
            return results;
        }
    }

    /// <summary>Tally one fact. Caller must hold <see cref="_gate"/>.</summary>
    private void CountLocked(Fact fact)
    {
        var key = (fact.ModuleId, fact.SubArtifact);
        _seq++;
        if (_groupCounts.TryGetValue(key, out var existing))
            _groupCounts[key] = (existing.Count + 1, existing.FirstSeq);
        else
            _groupCounts[key] = (1, _seq);
    }

    /// <summary>Writes facts to a NEW SQLite file with this schema and returns its size; not a page copy, since the working store still holds dropped noise rows.</summary>
    public static long ExportCaseDatabase(string path, IEnumerable<Fact> facts, EvidenceSource? evidenceSource = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        // Pooling off so the handle closes on Dispose (the file is hashed next); in-memory journal leaves no sidecar file.
        var builder = new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false };
        using (var store = new EphemeralFactStore(builder.ToString(), "PRAGMA journal_mode = MEMORY; PRAGMA synchronous = OFF;\n"))
        {
            store.AddRange(facts);
            if (evidenceSource is not null)
                store.WriteEvidenceSource(evidenceSource);
        }
        return new FileInfo(path).Length;
    }

    /// <summary>case.sqlite's one-row <c>evidence_source</c> table: what this scan read (docs/manual/12-data-formats.md).</summary>
    private void WriteEvidenceSource(EvidenceSource source)
    {
        lock (_gate)
        {
            using var cmd = _connection.CreateCommand();
            cmd.CommandText =
                """
                CREATE TABLE evidence_source (
                    kind TEXT NOT NULL, model TEXT NULL, manufacturer TEXT NULL, os_version TEXT NULL,
                    identifier TEXT NULL, connected_via TEXT NULL, extraction_type TEXT NOT NULL
                );
                INSERT INTO evidence_source VALUES ($kind, $model, $manufacturer, $os, $id, $via, $extraction);
                """;
            cmd.Parameters.AddWithValue("$kind", source.Kind.ToString());
            cmd.Parameters.AddWithValue("$model", (object?)source.Model ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$manufacturer", (object?)source.Manufacturer ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$os", (object?)source.OsVersion ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$id", (object?)source.Identifier ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$via", (object?)source.ConnectedVia ?? DBNull.Value);
            cmd.Parameters.AddWithValue("$extraction", source.ExtractionType);
            cmd.ExecuteNonQuery();
        }
    }

    public void Dispose()
    {
        // Same gate: a caller-owned store (Gateway #17) is disposed by the GUI after its poll timer
        // stops, so tearing the connection down must not race a poll that is mid-read.
        lock (_gate)
            _connection.Dispose();
    }
}
