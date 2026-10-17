using System.Collections.Concurrent;
using System.Text.Json;
using ForenSight.Core;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Pins the UTF-8 reader in <see cref="EphemeralFactStore.All"/> to the STJ deserialiser it replaced: same keys in
/// the same order, same values, same enums, and a byte-identical facts.json.
/// </summary>
public sealed class EphemeralFactStoreReadBackTests
{
    private static Dictionary<string, string?> D(params (string K, string? V)[] kv)
    {
        var d = new Dictionary<string, string?>();
        foreach (var (k, v) in kv) d[k] = v;
        return d;
    }

    private static List<Fact> Varied()
    {
        var facts = new List<Fact>();
        for (var i = 0; i < 9_000; i++) // ~19k rows: more than one 16,384-row chunk, alternating key sets in one sub-artifact
        {
            facts.Add(new Fact("macos.artifacts.lab", "macOS FSEvents", FactClassification.SystemContextMetric,
                D(("path", $"/Users/a/{i}.txt"), ("flags", "Created, Modified"), ("risk_indicator", null))));
            facts.Add(i % 3 == 0
                // Same sub-artifact, keys reordered, one missing and one extra: the shape hint must not leak.
                ? new Fact("macos.artifacts.lab", "macOS FSEvents", FactClassification.SystemContextMetric,
                    D(("flags", "x"), ("path", $"p{i}"), ("extra \"quoted\" key", "v")))
                : new Fact("crossplatform.filecategory", "Document Files", FactClassification.ThreatAnomaly,
                    D(("path", "C:\\Users\\Bob\\Desktop\\résumé ✓ 履歴書 \U0001F600.docx"),
                      ("json_in_value", "{\"nested\": {\"a\": [1, 2, {\"b\": null}]}, \"esc\": \"\\u0000\\t\\n\"}"),
                      ("control", "tab\there\nnewline\r\u0001\u001f end"),
                      ("rtl", "\u202Eexe.txt"),
                      ("html", "<script>alert('x')</script> & +"),
                      ("empty", ""),
                      ("null", null),
                      ("ключ", "значение"),
                      ("lone surrogate-free \u2028 key", "\u2029"),
                      ("nul\u0000in key", "lone \uD800 high, lone \uDC00 low, \uFFFF and \uFFFE"))));
            if (i % 250 == 0)
                facts.Add(new Fact("analyzers.keywordhash", "Keyword Hit", FactClassification.ThreatAnomaly,
                    D(("matchKind", "pii:Email"), ("value", $"a{i}@b.example")), (Severity)(i / 250 % 5)));
            if (i % 500 == 0)
                facts.Add(new Fact("crossplatform.osmetrics", "Empty", FactClassification.SystemContextMetric, D()));
            if (i % 700 == 1) // empty object and a one-key prefix under a warm shape hint
            {
                facts.Add(new Fact("macos.artifacts.lab", "macOS FSEvents", FactClassification.SystemContextMetric, D()));
                facts.Add(new Fact("macos.artifacts.lab", "macOS FSEvents", FactClassification.SystemContextMetric, D(("path", null))));
            }
        }
        return facts;
    }

    // The pre-change read-back as the oracle: serialise as Bind() does, round-trip through a real SQLite TEXT column, then STJ-deserialise.
    private static List<Fact> Oracle(List<Fact> input)
    {
        using var db = new SqliteConnection("Data Source=:memory:");
        db.Open();
        using (var create = db.CreateCommand()) { create.CommandText = "CREATE TABLE t (seq INTEGER PRIMARY KEY, j TEXT NOT NULL);"; create.ExecuteNonQuery(); }
        using (var insert = db.CreateCommand())
        {
            insert.CommandText = "INSERT INTO t (j) VALUES ($j);";
            var p = insert.Parameters.Add("$j", SqliteType.Text);
            foreach (var f in input)
            {
                p.Value = JsonSerializer.Serialize((Dictionary<string, string>)(object)new Dictionary<string, string?>(f.Fields),
                    ForenSightJsonContext.Default.DictionaryStringString);
                insert.ExecuteNonQuery();
            }
        }
        var output = new List<Fact>(input.Count);
        using var select = db.CreateCommand();
        select.CommandText = "SELECT j FROM t ORDER BY seq;";
        using var reader = select.ExecuteReader();
        for (var i = 0; reader.Read(); i++)
        {
            var f = input[i];
            var raw = JsonSerializer.Deserialize(reader.GetString(0), ForenSightJsonContext.Default.DictionaryStringString) ?? new Dictionary<string, string>();
            output.Add(new Fact(f.ModuleId, f.SubArtifact, Enum.Parse<FactClassification>(f.Classification.ToString()),
                (IReadOnlyDictionary<string, string?>)(object)raw, f.Severity is null ? null : Enum.Parse<Severity>(f.Severity.ToString()!)));
        }
        return output;
    }

    [Fact]
    public async Task All_returns_the_same_facts_in_the_same_key_order_as_the_stj_deserialiser()
    {
        var input = Varied();
        using var store = new EphemeralFactStore();
        store.AddRange(input);
        var actual = store.All();
        var expected = Oracle(input);

        Assert.Equal(expected.Count, actual.Count);
        for (var i = 0; i < expected.Count; i++)
        {
            Assert.Equal(expected[i].ModuleId, actual[i].ModuleId);
            Assert.Equal(expected[i].SubArtifact, actual[i].SubArtifact);
            Assert.Equal(expected[i].Classification, actual[i].Classification);
            Assert.Equal(expected[i].Severity, actual[i].Severity);
            Assert.Equal(expected[i].Fields.ToList(), actual[i].Fields.ToList()); // ordered key/value sequence
        }

        var dir = Directory.CreateTempSubdirectory("readback-");
        try
        {
            var before = await ScanRunner.WriteFactsJsonAsync(Path.Combine(dir.FullName, "a.json"), expected, CancellationToken.None);
            var after = await ScanRunner.WriteFactsJsonAsync(Path.Combine(dir.FullName, "b.json"), actual, CancellationToken.None);
            Assert.Equal(before.Sha256, after.Sha256);
        }
        finally { dir.Delete(recursive: true); }
    }

    [Fact]
    public void Field_keys_and_names_are_shared_across_rows()
    {
        using var store = new EphemeralFactStore();
        store.AddRange(Varied());
        var fs = store.All().Where(f => f.SubArtifact == "macOS FSEvents" && f.Fields.ContainsKey("risk_indicator")).ToList();
        Assert.Same(fs[0].Fields.Keys.First(), fs[^1].Fields.Keys.First());
        Assert.Same(fs[0].ModuleId, fs[^1].ModuleId);
    }

    // Each malformed or unusual row must decode exactly as STJ did, or be rejected where STJ rejected it.
    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("\"text\"")]
    [InlineData("1")]
    [InlineData("{\"a\":1}")]
    [InlineData("{\"a\":true}")]
    [InlineData("{\"a\":{\"b\":\"c\"}}")]
    [InlineData("{\"a\":\"1\",\"b\":\"2\",\"a\":\"3\"}")]
    [InlineData("{\"a\":\"b\"} x")]
    [InlineData("{\"a\":\"b\"}{}")]
    [InlineData("null null")]
    [InlineData("{\"a\":\"b\"")]
    [InlineData("{\"a\":\"b\"}   ")]
    [InlineData("{\"\\u0000k\":\"\\uD800\\uFFFF\"}")]
    public void ToFact_matches_stj_on_edge_rows(string json)
    {
        Dictionary<string, string>? stj = null;
        Exception? stjError = null;
        try { stj = JsonSerializer.Deserialize(json, ForenSightJsonContext.Default.DictionaryStringString) ?? new Dictionary<string, string>(); }
        catch (Exception e) { stjError = e; }

        Fact? fact = null;
        Exception? error = null;
        try { fact = EphemeralFactStore.ToFact(("m", "s", FactClassification.ThreatAnomaly, System.Text.Encoding.UTF8.GetBytes(json), null), new ConcurrentDictionary<string, string>()); }
        catch (Exception e) { error = e; }

        if (stjError is not null)
        {
            Assert.True(error is JsonException, $"STJ threw {stjError.GetType()}, ToFact threw {error?.GetType()}");
            return;
        }
        Assert.Null(error);
        Assert.Equal(stj!.Select(kv => KeyValuePair.Create(kv.Key, (string?)kv.Value)).ToList(), fact!.Fields.ToList());
    }

    [Fact]
    public void A_json_null_row_reads_back_as_an_empty_dictionary_like_the_old_fallback()
    {
        var fact = EphemeralFactStore.ToFact(("m", "s", FactClassification.ThreatAnomaly, "null"u8.ToArray(), null),
            new ConcurrentDictionary<string, string>());
        Assert.Empty(fact.Fields);
    }
}
