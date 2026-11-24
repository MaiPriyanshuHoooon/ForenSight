using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Licensing;

namespace ForenSight.Modules.Search;

/// <summary>One ranked hit (Q5): a LOCATION, never a verdict, and NEVER the full document body — only a
/// bounded snippet. Carries the provenance badge (extraction method / OCR confidence / truncation) plus
/// the staleness verdict: <see cref="Staleness"/> is a machine category ("Unchanged"/"Changed"/"Unknown"
/// for UI styling) and <see cref="StalenessMessage"/> is the plain-English line to show the investigator
/// (§6 Q8 — a reason only in the two self-unsolvable cases; otherwise just the result).</summary>
public sealed record SearchHit(
    double Rank, string? ModuleId, string? SubArtifact, string? SourcePath, string? ExtractionMethod,
    string? SourceDocSha256, string? OcrConfidence, string? Truncated, string Snippet,
    string Staleness, string StalenessMessage, string? Severity);

/// <summary>Outcome of one <see cref="ContentIndexSession.Search"/> — either ranked hits, or a friendly
/// <see cref="InvalidQueryMessage"/> for a malformed FTS5 MATCH (Q4 — never an unhandled throw).</summary>
public sealed record SearchResponse(
    IReadOnlyList<SearchHit> Hits, int Limit, int Offset, string? InvalidQueryMessage)
{
    public bool Ok => InvalidQueryMessage is null;
}

/// <summary>
/// Gateway #10 (docs/decisions/content-search-index.md §6 Q11) content-index RE-OPEN + QUERY core — the
/// "open a saved index and search it with NO scan running" application mode. Decrypts the sealed .db to
/// off-target ephemeral scratch, verifies integrity BEFORE trusting it (Q8), opens it READ-ONLY, and
/// answers parameterised BM25/snippet MATCH queries scoped by module facet (Q2). Wipes the scratch on
/// <see cref="Dispose"/>. The CLI <c>search</c> verb and the (later) GUI search screen are both thin
/// shells over this one class — no divergent query logic.
/// </summary>
public sealed class ContentIndexSession : IDisposable
{
    private readonly SqliteConnection _connection;
    private readonly string _scratchPath;

    /// <summary>The currency stamp (Q8) read from the index's own <c>index_manifest</c> — display it so
    /// the operator sees which scan/tool/window produced these hits before trusting them.</summary>
    public IReadOnlyDictionary<string, string> ProvenanceStamp { get; }

    /// <summary>Integrity + footprint disclosure lines gathered while opening (§3, Q8).</summary>
    public IReadOnlyList<string> Disclosures { get; }

    /// <summary>Distinct module ids present in the index, self-populated for the GUI scope facet (Q2 —
    /// no hardcoded module/OS list, consistent with the registry rule).</summary>
    public IReadOnlyList<string> AvailableModules { get; }

    /// <summary>Distinct sub-artifacts across the WHOLE index (Q2 amended — sub-artifact is a selectable
    /// facet). For a hierarchical module→sub-artifact facet, call <see cref="SubArtifactsForModules"/>
    /// with the selected modules instead of using this unscoped list.</summary>
    public IReadOnlyList<string> AvailableSubArtifacts { get; }

    private ContentIndexSession(
        SqliteConnection connection, string scratchPath,
        IReadOnlyDictionary<string, string> stamp, IReadOnlyList<string> disclosures,
        IReadOnlyList<string> modules, IReadOnlyList<string> subArtifacts)
    {
        _connection = connection;
        _scratchPath = scratchPath;
        ProvenanceStamp = stamp;
        Disclosures = disclosures;
        AvailableModules = modules;
        AvailableSubArtifacts = subArtifacts;
    }

    /// <summary>Result of <see cref="OpenAsync"/> — a live session, or a loud refusal (Q8: a tampered/
    /// unverifiable/undecryptable index is refused, never silently trusted).</summary>
    public sealed record OpenResult(ContentIndexSession? Session, string? RefusalReason, IReadOnlyList<string> Disclosures)
    {
        public bool Ok => Session is not null;
    }

    /// <summary>Open a persisted index. Supply <paramref name="passphrase"/> for a passphrase index or
    /// <paramref name="licenceKey"/> (from <c>LicenseService.DeriveIndexKeyAsync</c>) for a licence-bound
    /// one. Verifies the SHA-256 (+ optional Ed25519 signature against the embedded Gateway #8 public key)
    /// before returning a session.</summary>
    public static async Task<OpenResult> OpenAsync(
        string indexPath, string? passphrase, byte[]? licenceKey, FootprintLog footprint, CancellationToken ct)
    {
        var disclosures = new List<string>();
        if (!File.Exists(indexPath))
            return new OpenResult(null, $"Index file not found: '{indexPath}'.", disclosures);

        var envelope = await File.ReadAllBytesAsync(indexPath, ct);
        var sealedSha = Convert.ToHexString(SHA256.HashData(envelope)).ToLowerInvariant();
        disclosures.Add($"Opened index '{indexPath}' ({envelope.Length:N0} bytes, SHA-256 {sealedSha}). It holds " +
            "extracted evidence content at rest (decrypted only to off-target scratch, wiped on exit).");

        // The embedded Gateway #8 Ed25519 public key verifies any signature present on the index.
        var verifyPublicKey = LicenseAnchor.Embedded()?.PublicKey;

        var opened = ContentIndexEnvelope.Open(envelope, passphrase, licenceKey, verifyPublicKey);
        disclosures.AddRange(opened.Disclosures);
        if (!opened.Ok)
        {
            footprint.Record(FootprintKind.Other, "search.contentindex",
                $"The search index could not be opened. Re-open of '{indexPath}' was refused: {opened.RefusalReason}");
            return new OpenResult(null, opened.RefusalReason, disclosures);
        }

        // Decrypt-to-ephemeral-off-target-scratch (Q7). Written 0600-ish via the OS temp dir; wiped on Dispose.
        var scratch = Path.Combine(Path.GetTempPath(), $"forensight-index-open-{Guid.NewGuid():N}.db");
        await File.WriteAllBytesAsync(scratch, opened.Plaintext!, ct);
        CryptographicOperations.ZeroMemory(opened.Plaintext!);
        footprint.Record(FootprintKind.Other, "search.contentindex",
            $"The search index was unlocked in a scratch folder, away from the target. Scratch folder '{scratch}' (read-only query; deleted on exit). The target drive is not touched.");

        SqliteConnection connection;
        Dictionary<string, string> stamp;
        List<string> modules;
        List<string> subArtifacts;
        try
        {
            connection = new SqliteConnection($"Data Source={scratch};Mode=ReadOnly");
            connection.Open();
            stamp = ReadManifest(connection);
            modules = ReadDistinct(connection, "module_id", null);
            subArtifacts = ReadDistinct(connection, "sub_artifact", null);
        }
        catch (SqliteException ex)
        {
            TryDelete(scratch);
            var reason = $"decrypted index is not a readable SQLite/FTS5 database ({ex.SqliteErrorCode}) — refusing.";
            footprint.Record(FootprintKind.Other, "search.contentindex", $"The search index could not be opened. Re-open refused: {reason}");
            return new OpenResult(null, reason, disclosures);
        }

        var session = new ContentIndexSession(connection, scratch, stamp, disclosures, modules, subArtifacts);
        return new OpenResult(session, null, disclosures);
    }

    /// <summary>Run one parameterised BM25 MATCH query (Q4/Q5). <paramref name="moduleScope"/> narrows via
    /// <c>WHERE module_id IN (…)</c> and <paramref name="subArtifactScope"/> via <c>sub_artifact IN (…)</c>
    /// (Q2 facet, amended — both composable, AND when both are set); empty/null = all. Every hit carries the
    /// <c>severity</c> the analyzer FROZE into the index at scan time (a stored value, not a live judgment).
    /// <paramref name="currentHashLookup"/> resolves a source path to its CURRENT evidence SHA-256 for
    /// staleness (Q8), on demand per hit — supply it only when the evidence is actually connected (e.g.
    /// <c>--evidence-root</c>). null ⇒ evidence not connected. A malformed MATCH is caught and returned as a
    /// friendly message, never thrown.</summary>
    public SearchResponse Search(
        string query, IReadOnlyCollection<string>? moduleScope, IReadOnlyCollection<string>? subArtifactScope,
        int limit, int offset, Func<string, string?>? currentHashLookup = null)
    {
        limit = Math.Clamp(limit, 1, 500);
        offset = Math.Max(0, offset);

        using var cmd = _connection.CreateCommand();

        // One parameterised `AND <col> IN (…)` per facet — values are ALWAYS bound, never concatenated
        // (§4). Both facets active ⇒ both clauses ⇒ AND. Distinct param prefixes ($m…, $s…) keep them apart.
        var scope = new System.Text.StringBuilder();
        void AddInClause(string column, string prefix, IReadOnlyCollection<string>? values)
        {
            if (values is not { Count: > 0 }) return;
            var names = new List<string>();
            var i = 0;
            foreach (var v in values)
            {
                var name = $"${prefix}{i++}";
                names.Add(name);
                var p = cmd.CreateParameter(); p.ParameterName = name; p.Value = v; cmd.Parameters.Add(p);
            }
            scope.Append($" AND {column} IN ({string.Join(",", names)})");
        }
        AddInClause("module_id", "m", moduleScope);
        AddInClause("sub_artifact", "s", subArtifactScope);

        // Bound $q — NEVER concatenated into SQL (§4 untrusted query discipline). snippet(content,0,…)
        // anchors on body (column 0); we return only a bounded snippet, never the full body (Q5).
        cmd.CommandText =
            $"""
            SELECT bm25(content) AS rank, module_id, sub_artifact, source_path, extraction_method,
                   source_doc_sha256, ocr_confidence, truncated,
                   snippet(content, 0, '[', ']', '…', 16) AS snip, severity
            FROM content
            WHERE content MATCH $q {scope}
            ORDER BY rank
            LIMIT $limit OFFSET $offset;
            """;
        var pq = cmd.CreateParameter(); pq.ParameterName = "$q"; pq.Value = query; cmd.Parameters.Add(pq);
        var pl = cmd.CreateParameter(); pl.ParameterName = "$limit"; pl.Value = limit; cmd.Parameters.Add(pl);
        var po = cmd.CreateParameter(); po.ParameterName = "$offset"; po.Value = offset; cmd.Parameters.Add(po);

        var hits = new List<SearchHit>();
        try
        {
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                var indexedSha = reader.IsDBNull(5) ? null : reader.GetString(5);
                var srcPath = reader.IsDBNull(3) ? null : reader.GetString(3);
                // Evidence is "connected" for THIS hit only if a lookup was supplied AND we have a path
                // to resolve; a pathless row can't be re-checked, so it falls into the not-connected case.
                var connected = currentHashLookup is not null && srcPath is not null;
                var currentSha = connected ? currentHashLookup!(srcPath!) : null;
                var (staleCat, staleMsg) = StalenessResolver.Resolve(indexedSha, connected, currentSha);

                hits.Add(new SearchHit(
                    Rank: reader.GetDouble(0),
                    ModuleId: reader.IsDBNull(1) ? null : reader.GetString(1),
                    SubArtifact: reader.IsDBNull(2) ? null : reader.GetString(2),
                    SourcePath: srcPath,
                    ExtractionMethod: reader.IsDBNull(4) ? null : reader.GetString(4),
                    SourceDocSha256: indexedSha,
                    OcrConfidence: reader.IsDBNull(6) ? null : reader.GetString(6),
                    Truncated: reader.IsDBNull(7) ? null : reader.GetString(7),
                    Snippet: reader.IsDBNull(8) ? "" : reader.GetString(8),
                    Staleness: staleCat,
                    StalenessMessage: staleMsg,
                    Severity: reader.IsDBNull(9) ? null : reader.GetString(9)));
            }
        }
        catch (SqliteException ex)
        {
            // A malformed MATCH (unbalanced quotes, bad NEAR syntax, unknown column filter) throws here.
            // Contain it: friendly message, no partial results, never an unhandled crash (Q4).
            return new SearchResponse(Array.Empty<SearchHit>(), limit, offset,
                $"Invalid query: {ex.Message.Trim()}. FTS5 accepts phrases (\"wire transfer\"), AND/OR/NOT, " +
                "prefix* and NEAR(a b). Check for unbalanced quotes or stray operators.");
        }

        return new SearchResponse(hits, limit, offset, null);
    }

    private static Dictionary<string, string> ReadManifest(SqliteConnection cn)
    {
        var stamp = new Dictionary<string, string>(StringComparer.Ordinal);
        using var cmd = cn.CreateCommand();
        cmd.CommandText = "SELECT key, value FROM index_manifest;";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            stamp[r.GetString(0)] = r.IsDBNull(1) ? "" : r.GetString(1);
        return stamp;
    }

    /// <summary>Distinct sub-artifacts present under the given module(s) — for the hierarchical
    /// module→sub-artifact GUI facet (Q2 amended). Empty/null scope ⇒ every sub-artifact in the index.</summary>
    public IReadOnlyList<string> SubArtifactsForModules(IReadOnlyCollection<string>? modules)
        => ReadDistinct(_connection, "sub_artifact", modules);

    /// <summary>Build the on-demand current-evidence SHA-256 lookup for the staleness/verify flow (Q8),
    /// shared by the CLI <c>search</c> verb and the GUI so the re-root + re-hash logic lives in ONE place.
    /// Re-roots a stored source path under a now-mounted <paramref name="evidenceRoot"/> and re-hashes it
    /// read-only (standard-API reads touch atime — same posture as the original scan; mtime/ctime never
    /// mutated). Returns null for a hit whose source isn't found under the root, so the core reports the
    /// staleness as honestly undetermined rather than forcing a false answer.</summary>
    // ponytail: relative-path re-rooting is heuristic (exact path, else root+non-root-remainder) —
    // the index doesn't store the original scan root; add a stored root + precise remap if it matters.
    public static Func<string, string?> EvidenceHashLookup(string evidenceRoot)
    {
        return src =>
        {
            var resolved = ResolveUnderRoot(src, evidenceRoot);
            return resolved is null ? null : Sha256File(resolved);
        };

        static string? ResolveUnderRoot(string src, string root)
        {
            if (File.Exists(src)) return src; // evidence still mounted at the same absolute path
            var rel = src.TrimStart('/', '\\');
            if (rel.Length > 1 && rel[1] == ':') rel = rel[2..].TrimStart('/', '\\'); // strip a Windows drive
            var joined = Path.Combine(root, rel);
            return File.Exists(joined) ? joined : null;
        }

        static string? Sha256File(string path)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
        }
    }

    /// <summary>Distinct non-null values of <paramref name="column"/> (one of our own literal column names —
    /// never user input, so safe to interpolate), optionally scoped to <c>module_id IN (…)</c> with the
    /// scope values ALWAYS bound. Self-populates the Q2 scope facets from the index itself.</summary>
    private static List<string> ReadDistinct(SqliteConnection cn, string column, IReadOnlyCollection<string>? moduleScope)
    {
        var values = new List<string>();
        using var cmd = cn.CreateCommand();
        var scope = "";
        if (moduleScope is { Count: > 0 })
        {
            var names = new List<string>();
            var i = 0;
            foreach (var m in moduleScope)
            {
                var name = $"$m{i++}";
                names.Add(name);
                var p = cmd.CreateParameter(); p.ParameterName = name; p.Value = m; cmd.Parameters.Add(p);
            }
            scope = $" AND module_id IN ({string.Join(",", names)})";
        }
        cmd.CommandText =
            $"SELECT DISTINCT {column} FROM content WHERE {column} IS NOT NULL{scope} ORDER BY {column};";
        using var r = cmd.ExecuteReader();
        while (r.Read())
            if (!r.IsDBNull(0))
                values.Add(r.GetString(0));
        return values;
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* best-effort scratch shred */ }
    }

    public void Dispose()
    {
        _connection.Dispose();
        SqliteConnection.ClearAllPools(); // drop the handle so the scratch file can be deleted
        TryDelete(_scratchPath);
    }
}
