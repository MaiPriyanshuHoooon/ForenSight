using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;
using ForenSight.Core;

namespace ForenSight.Modules.Search;

/// <summary>
/// Gateway #10 (docs/gateways/content-search-index.md §6, Option A) content-index EXPORTER — the write
/// side. Builds an FTS5 index over ALL string-bearing facts (Q2), stamps it with the currency metadata
/// (Q8), seals it in an AES-256-GCM envelope (Q7), and writes ONE portable <c>content-index.fts.db</c>
/// (Q1) to the <c>--output</c> root beside <c>report.html</c> — the single permitted persistent-write
/// channel (§0). Full rebuild every run (Q6, incremental deferred).
///
/// The plaintext FTS5 db is built in <c>:memory:</c> and serialized straight into the sealed envelope, so
/// no cleartext index file is ever written to any disk. The run's <c>:memory:</c> fact store is untouched
/// and still wipes on exit; this index is the deliberate, disclosed export, not leaked state.
/// </summary>
public sealed class ContentIndexExporter : IContentIndexExporter
{
    public const string FileName = "content-index.fts.db";
    private const long DefaultSoftCapBytes = 1024L * 1024 * 1024; // 1 GiB of indexed text (Q10 soft cap)

    private readonly IndexKeySource _key;
    private readonly long _softCapBytes;
    private readonly byte[]? _signingSeed;

    private ContentIndexExporter(IndexKeySource key, long softCapBytes, byte[]? signingSeed)
    {
        _key = key;
        _softCapBytes = softCapBytes;
        _signingSeed = signingSeed;
    }

    /// <summary>Passphrase-encrypted exporter (Q7 portable default — Argon2id KDF).</summary>
    public static ContentIndexExporter WithPassphrase(string passphrase, long? softCapBytes = null, byte[]? signingSeed = null) =>
        new(IndexKeySource.FromPassphrase(passphrase), softCapBytes ?? DefaultSoftCapBytes, signingSeed);

    /// <summary>Licence-bound exporter (Q7 stricter mode — HKDF over licence + controller-serial). The
    /// <paramref name="derivedKey"/> comes from <c>LicenseService.DeriveIndexKeyAsync</c> — only a valid
    /// licence yields one, so the index is unreadable off the creating USB.</summary>
    public static ContentIndexExporter WithLicenceKey(byte[] derivedKey, long? softCapBytes = null, byte[]? signingSeed = null) =>
        new(IndexKeySource.FromLicenceKey(derivedKey), softCapBytes ?? DefaultSoftCapBytes, signingSeed);

    public async Task ExportAsync(
        IReadOnlyList<Fact> facts, ScanMetadata metadata, string outputDirectory,
        FootprintLog footprint, CancellationToken cancellationToken)
    {
        ContentIndexModel.AssertFts5Available();

        // ponytail: whole index held in RAM (no plaintext file anywhere); stream-to-encrypted-VFS if it outgrows memory.
        long indexedTextBytes = 0;
        int indexedFactCount = 0;
        byte[] plaintext;
        using (var cn = new SqliteConnection("Data Source=:memory:;Pooling=False"))
        {
            cn.Open();
            using (var pragma = cn.CreateCommand()) { pragma.CommandText = "PRAGMA temp_store=MEMORY;"; pragma.ExecuteNonQuery(); }
            using (var ddl = cn.CreateCommand()) { ddl.CommandText = ContentIndexModel.CreateTableSql; ddl.ExecuteNonQuery(); }

            using var tx = cn.BeginTransaction();
            using (var ins = cn.CreateCommand())
            {
                ins.CommandText =
                    """
                    INSERT INTO content
                        (body, module_id, sub_artifact, source_path, extraction_method,
                         source_doc_sha256, ocr_confidence, truncated, classification, severity)
                    VALUES ($body,$mod,$sub,$path,$method,$sha,$ocr,$trunc,$class,$sev);
                    """;
                var pBody = ins.CreateParameter(); pBody.ParameterName = "$body"; ins.Parameters.Add(pBody);
                var pMod = ins.CreateParameter(); pMod.ParameterName = "$mod"; ins.Parameters.Add(pMod);
                var pSub = ins.CreateParameter(); pSub.ParameterName = "$sub"; ins.Parameters.Add(pSub);
                var pPath = ins.CreateParameter(); pPath.ParameterName = "$path"; ins.Parameters.Add(pPath);
                var pMethod = ins.CreateParameter(); pMethod.ParameterName = "$method"; ins.Parameters.Add(pMethod);
                var pSha = ins.CreateParameter(); pSha.ParameterName = "$sha"; ins.Parameters.Add(pSha);
                var pOcr = ins.CreateParameter(); pOcr.ParameterName = "$ocr"; ins.Parameters.Add(pOcr);
                var pTrunc = ins.CreateParameter(); pTrunc.ParameterName = "$trunc"; ins.Parameters.Add(pTrunc);
                var pClass = ins.CreateParameter(); pClass.ParameterName = "$class"; ins.Parameters.Add(pClass);
                var pSev = ins.CreateParameter(); pSev.ParameterName = "$sev"; ins.Parameters.Add(pSev);

                var softCapWarned = false;
                // A byte-identical copy carries no text of its own (Content Extraction read one file per content); its row indexes its first copy's text so a search still finds the copy's path.
                var leaderText = ContentIndexModel.LeaderTexts(facts);
                foreach (var f in facts)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var body = ContentIndexModel.BuildBody(f);
                    if (f.Fields.GetValueOrDefault("same_content_as") is { Length: > 0 } leader && leaderText.TryGetValue(leader, out var text))
                        body = body + '\n' + text;
                    if (string.IsNullOrEmpty(body))
                        continue; // an all-empty fact has nothing searchable — indexing it is pure noise

                    pBody.Value = body;
                    pMod.Value = f.ModuleId;
                    pSub.Value = f.SubArtifact;
                    pPath.Value = (object?)ContentIndexModel.SourcePath(f) ?? DBNull.Value;
                    pMethod.Value = (object?)ContentIndexModel.ExtractionMethod(f) ?? DBNull.Value;
                    pSha.Value = (object?)ContentIndexModel.SourceDocSha256(f) ?? DBNull.Value;
                    pOcr.Value = (object?)ContentIndexModel.OcrConfidence(f) ?? DBNull.Value;
                    pTrunc.Value = (object?)ContentIndexModel.Truncated(f) ?? DBNull.Value;
                    pClass.Value = f.Classification.ToString();
                    pSev.Value = (object?)f.Severity?.ToString() ?? DBNull.Value;
                    ins.ExecuteNonQuery();

                    indexedTextBytes += Encoding.UTF8.GetByteCount(body);
                    indexedFactCount++;

                    // Q10 soft cap: warn ONCE on exceed, keep going (no hard cap in v1).
                    if (!softCapWarned && indexedTextBytes > _softCapBytes)
                    {
                        softCapWarned = true;
                        footprint.Record(FootprintKind.Other, "search.contentindex",
                            $"Content index SOFT CAP exceeded: indexed text passed {_softCapBytes:N0} bytes " +
                            $"(soft cap, tunable via --index-soft-cap-mb). Indexing continues — no hard cap in v1 " +
                            " — but the resulting.db on --output media may be large.");
                    }
                }
            }
            WriteManifest(cn, metadata, indexedFactCount, facts.Count, indexedTextBytes, _softCapBytes);
            tx.Commit();
            try
            {
                plaintext = Serialize(cn);
            }
            catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or InvalidOperationException)
            {
                // Degrade, never abort the scan: facts.json and the report still get written; no index, no plaintext file.
                footprint.Record(FootprintKind.Other, "search.contentindex",
                    $"Content-search index NOT EXPORTED — the in-memory index could not be serialized ({ex.GetType().Name}: {ex.Message}). " +
                    "No content-index.fts.db was written and no plaintext copy of the index exists on any disk; the in-memory " +
                    "copy was discarded. facts.json and report.html are unaffected. Re-run with --export-index on a build whose " +
                    "bundled SQLite exports sqlite3_serialize.");
                return;
            }
        }

        // ---- seal the finished db into the single --output artifact --------------------------
        var envelope = ContentIndexEnvelope.Seal(plaintext, _key, _signingSeed);
        CryptographicOperations.ZeroMemory(plaintext);

        Directory.CreateDirectory(outputDirectory);
        var outPath = Path.Combine(outputDirectory, FileName);
        await File.WriteAllBytesAsync(outPath, envelope, cancellationToken);

        var sealedSha = Convert.ToHexString(SHA256.HashData(envelope)).ToLowerInvariant();
        var keyClassName = _key.Class == IndexKeyClass.PassphraseArgon2id
            ? "operator passphrase (Argon2id KDF — portable, openable on any machine with the passphrase)"
            : "licence + controller-serial HKDF — unreadable off the creating USB";

        footprint.Record(FootprintKind.Other, "search.contentindex",
            $"Content-search index EXPORTED to '{outPath}' ({envelope.Length:N0} bytes, SHA-256 {sealedSha}). " +
            $"CONTAINS EXTRACTED EVIDENCE CONTENT AT REST — full document/OCR interiors + any PII therein — " +
            $"encrypted with AES-256-GCM; key class: {keyClassName}. Indexed {indexedFactCount:N0} of " +
            $"{facts.Count:N0} facts ({indexedTextBytes:N0} bytes of text). This is a deliberate, " +
            "operator-requested export (--export-index); the ephemeral :memory: fact store is untouched and " +
            "still wipes on exit — only this sealed .db and the report persist. It is the most sensitive " +
            "artifact ForenSight produces: treat it as evidence and store it securely." +
            (_signingSeed is not null ? " Signed with an Ed25519 key (verified on re-open)." : " Unsigned (SHA-256 + AES-GCM auth tag are the integrity floor)."));
    }

    [DllImport("e_sqlite3", EntryPoint = "sqlite3_serialize", CallingConvention = CallingConvention.Cdecl)]
    private static extern IntPtr Sqlite3Serialize(IntPtr db, [MarshalAs(UnmanagedType.LPStr)] string schema, out long size, uint flags);

    [DllImport("e_sqlite3", EntryPoint = "sqlite3_free", CallingConvention = CallingConvention.Cdecl)]
    private static extern void Sqlite3Free(IntPtr p);

    // The in-memory db's bytes via sqlite3_serialize (exported by the bundled e_sqlite3 on win-x64/osx-arm64/linux-x64).
    internal static byte[] Serialize(SqliteConnection cn)
    {
        var buf = Sqlite3Serialize(cn.Handle!.DangerousGetHandle(), "main", out var size, 0);
        if (buf == IntPtr.Zero)
            throw new InvalidOperationException("sqlite3_serialize returned NULL (out of memory) — the content index was not exported.");
        try
        {
            if (size > Array.MaxLength)
                throw new InvalidOperationException($"the serialized index is {size:N0} bytes, larger than one managed array can hold");
            var bytes = new byte[size];
            Marshal.Copy(buf, bytes, 0, bytes.Length);
            ZeroNative(buf, size);
            return bytes;
        }
        finally { Sqlite3Free(buf); }
    }

    // Zeroes the native plaintext in 64 KiB strides, so wiping it never allocates a second full-size buffer.
    private static void ZeroNative(IntPtr buf, long size)
    {
        var zeros = new byte[Math.Min(size, 64 * 1024)];
        for (long done = 0; done < size; done += zeros.Length)
            Marshal.Copy(zeros, 0, buf + (nint)done, (int)Math.Min(zeros.Length, size - done));
    }

    private static void WriteManifest(
        SqliteConnection cn, ScanMetadata m, int indexedFactCount, int sourceFactCount,
        long indexedTextBytes, long softCapBytes)
    {
        using var cmd = cn.CreateCommand();
        cmd.CommandText = "INSERT INTO index_manifest(key,value) VALUES ($k,$v);";
        var pk = cmd.CreateParameter(); pk.ParameterName = "$k"; cmd.Parameters.Add(pk);
        var pv = cmd.CreateParameter(); pv.ParameterName = "$v"; cmd.Parameters.Add(pv);
        void Put(string k, string? v) { pk.Value = k; pv.Value = (object?)v ?? DBNull.Value; cmd.ExecuteNonQuery(); }

        Put("schema_version", ContentIndexModel.SchemaVersion.ToString());
        Put("tokenizer", ContentIndexModel.Tokenizer);
        Put("tool_version", m.ToolVersion);
        Put("scan_start_utc", m.ScanStartUtc.ToString("O"));
        Put("scan_end_utc", m.ScanEndUtc.ToString("O"));
        Put("host_os", m.HostOs.ToString());
        Put("privilege_level", m.PrivilegeLevel);
        Put("modules_run", string.Join(", ", m.ModulesRun.Where(r => !r.NotRun).Select(r => $"{r.Id} ({r.DisplayName})"))); // never-started modules did not run
        Put("index_build_utc", DateTimeOffset.UtcNow.ToString("O"));
        Put("source_fact_count", sourceFactCount.ToString());
        Put("indexed_fact_count", indexedFactCount.ToString());
        Put("indexed_text_bytes", indexedTextBytes.ToString());
        Put("soft_cap_bytes", softCapBytes.ToString());
        Put("soft_cap_exceeded", (indexedTextBytes > softCapBytes).ToString());
    }
}
