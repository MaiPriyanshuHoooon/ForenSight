using System.Security.Cryptography;
using ForenSight.Core;
using ForenSight.Modules.Search;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Persistent Full-Text Content Search Index (Gateway #10, docs/decisions/content-search-index.md §6,
/// Option A — SQLite FTS5). Covers the genuinely-new plumbing: the AES-256-GCM envelope round-trip +
/// tamper/wrong-key refusal (Q7/Q8), the build→seal→re-open→query end-to-end over synthetic facts (Q2
/// facet, Q4 tokenizer, Q5 BM25/snippet/provenance/NEVER-full-body), the parameterised-MATCH invalid-
/// query containment (Q4), and the pure staleness comparison (Q8). No real case data — synthetic facts
/// only.
/// </summary>
public sealed class ContentSearchIndexTests
{
    private static Fact ContentFact(string module, string sub, string path, string method, string body,
        string? sha = null, Severity? severity = null)
    {
        var fields = new Dictionary<string, string?>
        {
            ["path"] = path,
            ["extraction_method"] = method,
            ["text_content"] = body,
            ["truncated"] = "False",
        };
        if (sha is not null) fields["sha256"] = sha;
        return new Fact(module, sub, FactClassification.SystemContextMetric, fields, severity);
    }

    private static async Task<string> BuildIndexAsync(string dir, string passphrase, IReadOnlyList<Fact> facts)
    {
        var metadata = new ScanMetadata("1.0.0", null, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow,
            HostOsDetector.Current, "Standard", new List<ModuleRun> { new("crossplatform.contentextraction", "Document Content") },
            dir, null, 0, 0, new List<ScanSetting>());
        var exporter = ContentIndexExporter.WithPassphrase(passphrase);
        await exporter.ExportAsync(facts, metadata, dir, new FootprintLog(), CancellationToken.None);
        return Path.Combine(dir, ContentIndexExporter.FileName);
    }

    // ---- FTS5 availability (the load-bearing §2 grounding fact) --------------------------------

    [Fact]
    public void Fts5_is_compiled_into_the_linked_sqlite()
    {
        ContentIndexModel.AssertFts5Available(); // throws if FTS5 is missing
    }

    // ---- envelope round-trip + Q8 refusals ----------------------------------------------------

    [Fact]
    public void Envelope_passphrase_roundtrips_and_wrong_passphrase_is_refused()
    {
        var plaintext = RandomNumberGenerator.GetBytes(4096);
        var sealed_ = ContentIndexEnvelope.Seal(plaintext, IndexKeySource.FromPassphrase("correct horse"), signingSeed: null);

        var ok = ContentIndexEnvelope.Open(sealed_, "correct horse", null, null);
        Assert.True(ok.Ok);
        Assert.Equal(plaintext, ok.Plaintext);

        var wrong = ContentIndexEnvelope.Open(sealed_, "battery staple", null, null);
        Assert.False(wrong.Ok);
        Assert.NotNull(wrong.RefusalReason);
    }

    [Fact]
    public void Envelope_tamper_is_refused_gcm_auth_failure()
    {
        var plaintext = RandomNumberGenerator.GetBytes(2048);
        var sealed_ = ContentIndexEnvelope.Seal(plaintext, IndexKeySource.FromPassphrase("pw"), signingSeed: null);
        sealed_[^1] ^= 0xFF; // flip a ciphertext/tag byte

        var opened = ContentIndexEnvelope.Open(sealed_, "pw", null, null);
        Assert.False(opened.Ok); // never silently trusted (Q8)
        Assert.Null(opened.Plaintext);
    }

    [Fact]
    public void Envelope_wrong_key_class_is_a_clean_refusal_not_a_crash()
    {
        var sealed_ = ContentIndexEnvelope.Seal(RandomNumberGenerator.GetBytes(512),
            IndexKeySource.FromLicenceKey(RandomNumberGenerator.GetBytes(32)), signingSeed: null);
        // Give it a passphrase when it is licence-bound.
        var opened = ContentIndexEnvelope.Open(sealed_, "some passphrase", null, null);
        Assert.False(opened.Ok);
        Assert.Contains("license-bound", opened.RefusalReason);
    }

    // ---- build → seal → re-open → query end-to-end ---------------------------------------------

    [Fact]
    public async Task Build_seal_reopen_query_returns_bm25_ranked_hits_with_snippet_and_provenance()
    {
        using var dir = new TempDirectory();
        var facts = new List<Fact>
        {
            ContentFact("crossplatform.contentextraction", "Document Content", "/ev/wire.docx", "ooxml-zip-xml",
                "please action the wire transfer to Sokolov by Friday", sha: "aaaa"),
            ContentFact("crossplatform.contentextraction", "Document Content", "/ev/notes.txt", "plaintext",
                "grocery list eggs milk bread", sha: "bbbb"),
            ContentFact("crossplatform.browser", "History", "https://example.test/x", "browser",
                "unrelated browsing about wire fencing", sha: null),
        };
        var indexPath = await BuildIndexAsync(dir.Path, "pw", facts);
        Assert.True(File.Exists(indexPath));

        var opened = await ContentIndexSession.OpenAsync(indexPath, "pw", null, new FootprintLog(), CancellationToken.None);
        Assert.True(opened.Ok);
        using var session = opened.Session!;

        // provenance stamp populated from ScanMetadata (Q8 currency stamp)
        Assert.Equal("1.0.0", session.ProvenanceStamp["tool_version"]);
        Assert.Equal("3", session.ProvenanceStamp["source_fact_count"]);
        Assert.Contains("crossplatform.contentextraction", session.AvailableModules);

        var resp = session.Search("\"wire transfer\"", null, null, 20, 0);
        Assert.True(resp.Ok);
        var hit = Assert.Single(resp.Hits);
        Assert.Equal("/ev/wire.docx", hit.SourcePath);
        Assert.Equal("ooxml-zip-xml", hit.ExtractionMethod); // provenance badge (Q5)
        Assert.Contains("[", hit.Snippet); // snippet highlight markers present
        Assert.DoesNotContain("grocery", hit.Snippet); // NEVER the full/other body (Q5)

        // boolean query across two docs, ranked
        var both = session.Search("wire", null, null, 20, 0);
        Assert.True(both.Ok);
        Assert.Equal(2, both.Hits.Count); // wire.docx + browser "wire fencing"
    }

    [Fact]
    public async Task Module_scope_facet_narrows_results()
    {
        using var dir = new TempDirectory();
        var facts = new List<Fact>
        {
            ContentFact("crossplatform.contentextraction", "Document Content", "/ev/a.txt", "plaintext", "target keyword alpha"),
            ContentFact("crossplatform.browser", "History", "https://t/x", "browser", "target keyword alpha in a url"),
        };
        var indexPath = await BuildIndexAsync(dir.Path, "pw", facts);
        var opened = await ContentIndexSession.OpenAsync(indexPath, "pw", null, new FootprintLog(), CancellationToken.None);
        using var session = opened.Session!;

        var all = session.Search("keyword", null, null, 20, 0);
        Assert.Equal(2, all.Hits.Count);

        var scoped = session.Search("keyword", new[] { "crossplatform.browser" }, null, 20, 0);
        var only = Assert.Single(scoped.Hits);
        Assert.Equal("crossplatform.browser", only.ModuleId);
    }

    [Fact]
    public async Task Sub_artifact_facet_narrows_and_severity_and_hierarchy_surface()
    {
        using var dir = new TempDirectory();
        var facts = new List<Fact>
        {
            ContentFact("crossplatform.browser", "History", "https://t/x", "browser", "target keyword alpha"),
            ContentFact("crossplatform.browser", "Downloads", "https://t/y", "browser", "target keyword alpha",
                severity: Severity.High),
        };
        var indexPath = await BuildIndexAsync(dir.Path, "pw", facts);
        var opened = await ContentIndexSession.OpenAsync(indexPath, "pw", null, new FootprintLog(), CancellationToken.None);
        using var session = opened.Session!;

        // Sub-artifact facet narrows (Q2 amended) — independent of the module facet.
        var downloads = session.Search("keyword", null, new[] { "Downloads" }, 20, 0);
        var hit = Assert.Single(downloads.Hits);
        Assert.Equal("Downloads", hit.SubArtifact);
        // Severity frozen at index-build surfaces on the hit (amended Q5).
        Assert.Equal("High", hit.Severity);

        // Unscoped search sees both sub-artifacts; the frozen-null severity stays null.
        var all = session.Search("keyword", null, null, 20, 0);
        Assert.Equal(2, all.Hits.Count);
        Assert.Contains(all.Hits, h => h.SubArtifact == "History" && h.Severity is null);

        // Hierarchical facet: sub-artifacts scoped to the picked module self-populate from the index.
        var subs = session.SubArtifactsForModules(new[] { "crossplatform.browser" });
        Assert.Contains("History", subs);
        Assert.Contains("Downloads", subs);
    }

    [Fact]
    public async Task Malformed_query_returns_friendly_message_never_throws()
    {
        using var dir = new TempDirectory();
        var indexPath = await BuildIndexAsync(dir.Path, "pw", new List<Fact>
        {
            ContentFact("m", "s", "/p", "plaintext", "hello world"),
        });
        var opened = await ContentIndexSession.OpenAsync(indexPath, "pw", null, new FootprintLog(), CancellationToken.None);
        using var session = opened.Session!;

        var resp = session.Search("\"unbalanced quote", null, null, 20, 0); // malformed FTS5 MATCH
        Assert.False(resp.Ok);
        Assert.NotNull(resp.InvalidQueryMessage);
        Assert.Contains("Invalid query", resp.InvalidQueryMessage);
    }

    [Fact]
    public async Task Reopen_with_wrong_passphrase_is_refused_and_scratch_is_wiped()
    {
        using var dir = new TempDirectory();
        var before = Directory.GetFiles(Path.GetTempPath(), "forensight-index-open-*.db").Length;
        var indexPath = await BuildIndexAsync(dir.Path, "right", new List<Fact>
        {
            ContentFact("m", "s", "/p", "plaintext", "secret content"),
        });

        var opened = await ContentIndexSession.OpenAsync(indexPath, "wrong", null, new FootprintLog(), CancellationToken.None);
        Assert.False(opened.Ok);
        Assert.Null(opened.Session);
        // a refused decrypt never wrote a scratch db
        Assert.Equal(before, Directory.GetFiles(Path.GetTempPath(), "forensight-index-open-*.db").Length);
    }

    // ---- staleness resolver: plain messaging, reason only when self-unsolvable (Q8, part C) ----

    [Fact]
    public void Staleness_no_baseline_says_fingerprint_was_not_saved()
    {
        var (cat, msg) = StalenessResolver.Resolve(indexedSha256: null, evidenceConnected: true, currentSha256: "abc");
        Assert.Equal(StalenessResolver.Unknown, cat);
        Assert.Contains("fingerprint wasn't saved", msg);
    }

    [Fact]
    public void Staleness_evidence_not_connected_says_reconnect_the_drive()
    {
        var (cat, msg) = StalenessResolver.Resolve("abc", evidenceConnected: false, currentSha256: null);
        Assert.Equal(StalenessResolver.Unknown, cat);
        Assert.Contains("evidence drive connected", msg);
    }

    [Fact]
    public void Staleness_resolved_states_show_only_the_result_no_reason()
    {
        var (freshCat, freshMsg) = StalenessResolver.Resolve("abc", evidenceConnected: true, currentSha256: "abc");
        Assert.Equal(StalenessResolver.Unchanged, freshCat);
        Assert.Equal("Unchanged since indexing", freshMsg); // exact result line, no explanation appended

        var (changedCat, changedMsg) = StalenessResolver.Resolve("abc", evidenceConnected: true, currentSha256: "xyz");
        Assert.Equal(StalenessResolver.Changed, changedCat);
        Assert.StartsWith("⚠", changedMsg);

        // evidence connected but the indexed file is gone ⇒ changed/removed (resolved, not a reason case)
        var (goneCat, _) = StalenessResolver.Resolve("abc", evidenceConnected: true, currentSha256: null);
        Assert.Equal(StalenessResolver.Changed, goneCat);
    }

    // ---- (B) evidence-root re-hash flows through Search as an on-demand lookup -----------------

    [Fact]
    public async Task Search_with_current_hash_lookup_resolves_unchanged_and_changed()
    {
        using var dir = new TempDirectory();
        var facts = new List<Fact>
        {
            ContentFact("m", "s", "/ev/same.txt", "plaintext", "alpha content", sha: "1111"),
            ContentFact("m", "s", "/ev/edited.txt", "plaintext", "alpha content", sha: "2222"),
        };
        var indexPath = await BuildIndexAsync(dir.Path, "pw", facts);
        var opened = await ContentIndexSession.OpenAsync(indexPath, "pw", null, new FootprintLog(), CancellationToken.None);
        using var session = opened.Session!;

        // current-hash lookup: same.txt unchanged, edited.txt now hashes differently
        string? Lookup(string path) => path switch
        {
            "/ev/same.txt" => "1111",
            "/ev/edited.txt" => "9999",
            _ => null,
        };
        var resp = session.Search("alpha", null, null, 20, 0, Lookup);
        Assert.True(resp.Ok);
        var same = resp.Hits.Single(h => h.SourcePath == "/ev/same.txt");
        var edited = resp.Hits.Single(h => h.SourcePath == "/ev/edited.txt");
        Assert.Equal(StalenessResolver.Unchanged, same.Staleness);
        Assert.Equal(StalenessResolver.Changed, edited.Staleness);

        // no lookup ⇒ every hit reports "not connected" (baseline exists but nothing to compare to)
        var noEvidence = session.Search("alpha", null, null, 20, 0);
        Assert.All(noEvidence.Hits, h => Assert.Equal(StalenessResolver.Unknown, h.Staleness));
    }
}
