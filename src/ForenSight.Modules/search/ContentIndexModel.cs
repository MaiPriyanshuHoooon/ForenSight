using Microsoft.Data.Sqlite;
using ForenSight.Core;

namespace ForenSight.Modules.Search;

/// <summary>
/// The on-disk shape of a Gateway #10 content-search index (docs/decisions/content-search-index.md §6,
/// Option A — SQLite FTS5). Shared verbatim by the builder (<see cref="ContentIndexExporter"/>) and the
/// re-open query core (<see cref="ContentIndexSearch"/>) so the write and read sides can never drift.
///
/// One FTS5 virtual table <c>content</c>: column 0 is the indexed <c>body</c> (all string-bearing field
/// values of a fact, Q2 — "all string-bearing facts"); every other column is <c>UNINDEXED</c> provenance
/// (Q2 scope facet + §4/§5 chain-of-custody: which module/sub-artifact, the source path, how the text was
/// extracted, the source-doc hash for staleness, OCR confidence, truncation). A plain <c>index_manifest</c>
/// key/value table carries the currency stamp (Q8) sourced entirely from existing <see cref="ScanMetadata"/>
/// + Gateway #9 fact fields — nothing invented.
/// </summary>
internal static class ContentIndexModel
{
    public const int SchemaVersion = 1;

    /// <summary>unicode61 + remove_diacritics 2, case-insensitive (Q4). phrase / boolean / prefix /
    /// NEAR / BM25 / snippet all come for free with FTS5. porter stemming + trigram are deliberately
    /// OFF (Q4 — operator-toggleable later, they trade index size/precision).</summary>
    public const string Tokenizer = "unicode61 remove_diacritics 2";

    /// <summary>The FTS5 DDL. Column order is load-bearing: <c>body</c> MUST be column index 0 so
    /// <c>snippet(content, 0, …)</c> and <c>highlight(content, 0, …)</c> anchor on it (Q5).</summary>
    public const string CreateTableSql =
        $"""
        CREATE VIRTUAL TABLE content USING fts5(
            body,
            module_id UNINDEXED,
            sub_artifact UNINDEXED,
            source_path UNINDEXED,
            extraction_method UNINDEXED,
            source_doc_sha256 UNINDEXED,
            ocr_confidence UNINDEXED,
            truncated UNINDEXED,
            classification UNINDEXED,
            severity UNINDEXED,
            tokenize='{Tokenizer}'
        );
        CREATE TABLE index_manifest (key TEXT PRIMARY KEY, value TEXT);
        """;

    /// <summary>Candidate field keys that name a fact's source artifact path, in resolution order. Modules
    /// disagree on the key name (content extraction uses <c>path</c>, browser uses <c>url</c>, RAM uses
    /// <c>destination_path</c>), so we probe a small ordered set — first non-empty wins.</summary>
    private static readonly string[] PathKeys =
        { "source_path", "path", "file", "container_path", "url", "target", "image", "destination_path" };

    /// <summary>Candidate field keys carrying the source-doc SHA-256 (for staleness detection, Q8). Only
    /// present on some facts (hash provider / RAM manifest); absent for most content facts, so staleness
    /// is honestly "not determinable" for those (§4 "when available").</summary>
    private static readonly string[] Sha256Keys = { "source_doc_sha256", "sha256" };

    private static string? Pick(IReadOnlyDictionary<string, string?> fields, string[] keys)
    {
        foreach (var k in keys)
            if (fields.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v))
                return v;
        return null;
    }

    public static string? SourcePath(Fact f) => Pick(f.Fields, PathKeys);
    public static string? SourceDocSha256(Fact f) => Pick(f.Fields, Sha256Keys);
    public static string? ExtractionMethod(Fact f) =>
        f.Fields.TryGetValue("extraction_method", out var v) ? v : null;
    public static string? OcrConfidence(Fact f) =>
        f.Fields.TryGetValue("ocr_confidence", out var v) ? v : null;
    public static string? Truncated(Fact f) =>
        f.Fields.TryGetValue("truncated", out var v) ? v : null;

    /// <summary>The searchable text for a fact = its non-empty field VALUES joined by newline (Q2 "all
    /// string-bearing facts"). A fact with no non-empty value contributes no body and is skipped by the
    /// builder — indexing an empty row is pure noise.</summary>
    public static string BuildBody(Fact f)
    {
        var parts = new List<string>();
        foreach (var kv in f.Fields)
            if (!string.IsNullOrWhiteSpace(kv.Value))
                parts.Add(kv.Value!);
        return string.Join('\n', parts);
    }

    /// <summary>(first-copy path, digest) -> its extracted text, for only the leaders some copy row points at with the same digest (empty when the scan had no copies).</summary>
    public static Dictionary<(string Path, string Sha256), string> LeaderTexts(IReadOnlyList<Fact> facts)
    {
        var wanted = new HashSet<(string, string)>();
        foreach (var f in facts)
            if (CopyKey(f) is { } key) wanted.Add(key);
        var texts = new Dictionary<(string, string), string>();
        if (wanted.Count == 0) return texts;
        foreach (var f in facts)
            if (f.Fields.GetValueOrDefault("path") is { } path && f.Fields.GetValueOrDefault("source_doc_sha256") is { } sha && wanted.Contains((path, sha))
                && f.Fields.GetValueOrDefault("text_content") is { Length: > 0 } text)
                texts.TryAdd((path, sha), text);
        return texts;
    }

    /// <summary>A copy row's lookup key into <see cref="LeaderTexts"/>: (its first copy's path, its own digest); null for any other row.</summary>
    public static (string Path, string Sha256)? CopyKey(Fact f) =>
        f.Fields.GetValueOrDefault("same_content_as") is { Length: > 0 } leader && f.Fields.GetValueOrDefault("source_doc_sha256") is { Length: > 0 } sha ? (leader, sha) : null;

    /// <summary>Self-check the FTS5 extension is actually compiled into the linked <c>e_sqlite3</c>
    /// (docs/decisions/content-search-index.md §2 — it ships in <c>bundle_e_sqlite3</c>). Creates a
    /// throwaway in-memory FTS5 table + runs one MATCH. Throws a clear message if FTS5 is missing rather
    /// than failing cryptically deep in a build. Cheap enough to run once before any real build.</summary>
    public static void AssertFts5Available()
    {
        using var cn = new SqliteConnection("Data Source=:memory:");
        cn.Open();
        try
        {
            using (var c = cn.CreateCommand())
            {
                c.CommandText = "CREATE VIRTUAL TABLE t USING fts5(x); INSERT INTO t(x) VALUES('hello world');";
                c.ExecuteNonQuery();
            }
            using var q = cn.CreateCommand();
            q.CommandText = "SELECT count(*) FROM t WHERE t MATCH 'hello';";
            var n = Convert.ToInt64(q.ExecuteScalar());
            if (n != 1)
                throw new InvalidOperationException("FTS5 self-check returned an unexpected row count.");
        }
        catch (SqliteException ex)
        {
            throw new InvalidOperationException(
                "SQLite FTS5 is not available in the linked native provider — the content-search index " +
                "cannot be built. Expected FTS5 compiled into bundle_e_sqlite3.", ex);
        }
    }
}

/// <summary>
/// Resolves a hit's staleness (Q8) into a machine category (for UI styling) + a PLAIN, NON-TECHNICAL
/// message a non-technical investigator can act on. The crux (user-directed): a REASON message appears
/// ONLY in the two cases the tool genuinely cannot auto-resolve (evidence not connected, or no baseline
/// fingerprint was stored). When the tool CAN resolve it — a baseline exists AND current evidence is
/// available — it checks silently and shows only the plain result, no explanation. "Unknown when
/// evidence isn't mounted" is the TRUTHFUL state, not a bug — the fix is naming the reason, not forcing
/// a false answer. Pure + file-free, so it unit-tests directly.
/// </summary>
public static class StalenessResolver
{
    public const string Unchanged = "Unchanged";  // resolved: current == baseline
    public const string Changed = "Changed";      // resolved: current != baseline (or the file is gone)
    public const string Unknown = "Unknown";      // self-unsolvable: no baseline, or evidence not connected

    /// <param name="indexedSha256">The baseline fingerprint stored in the index, if any.</param>
    /// <param name="evidenceConnected">True when the operator supplied a way to read CURRENT evidence
    /// for this hit (e.g. <c>--evidence-root</c>).</param>
    /// <param name="currentSha256">The current evidence fingerprint, when it could be read.</param>
    public static (string Category, string Message) Resolve(string? indexedSha256, bool evidenceConnected, string? currentSha256)
    {
        // Self-unsolvable case 2: no baseline stored (an old index built before hashes were emitted).
        if (string.IsNullOrWhiteSpace(indexedSha256))
            return (Unknown, "Couldn't check if this file changed — the original file's fingerprint wasn't saved when this index was created.");

        // Self-unsolvable case 1: the evidence isn't connected, so there's nothing to compare against.
        if (!evidenceConnected)
            return (Unknown, "To check whether this file changed, open the index again with the evidence drive connected.");

        // Resolved silently — show ONLY the plain result, no explanation.
        // Evidence connected but this file isn't there any more ⇒ it was changed/removed.
        if (string.IsNullOrWhiteSpace(currentSha256))
            return (Changed, "⚠ This file was changed after the index was made.");

        return string.Equals(indexedSha256.Trim(), currentSha256.Trim(), StringComparison.OrdinalIgnoreCase)
            ? (Unchanged, "Unchanged since indexing")
            : (Changed, "⚠ This file was changed after the index was made.");
    }
}
