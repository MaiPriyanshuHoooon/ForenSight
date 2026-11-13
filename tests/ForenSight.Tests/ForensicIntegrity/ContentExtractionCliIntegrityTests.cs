using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for Document + OCR Content Extraction (Gateway
/// #9), run out-of-process against a synthetic evidence corpus
/// (<see cref="ContentExtractionCliIntegrityFixture"/>) — never real case data. This is the
/// crown-jewel gate for this module: proves the Lab-Mode + explicit-opt-in double gate is a real,
/// byte-identical no-op in Live Triage; proves the enabled run reads only what it decides to
/// extract (never the unsupported sibling); proves zero timestamp mutation and zero stray writes;
/// proves ephemeral scratch is purged; and proves the extracted text reaches the EXISTING Gateway
/// #4 analyzer with zero analyzer changes, end to end, in a real process.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class ContentExtractionCliIntegrityTests : IClassFixture<ContentExtractionCliIntegrityFixture>
{
    private readonly ContentExtractionCliIntegrityFixture _f;

    public ContentExtractionCliIntegrityTests(ContentExtractionCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        Assert.True(_f.ExitCode1 == 0, $"run 1 (off) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (--lab --content-extraction) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    // ---- (a) Live Triage / opt-in-off: a TRUE no-op, byte-identical footprint ------------------

    [Fact]
    public void Off_mode_emits_zero_Document_Content_facts_and_zero_content_extraction_footprint()
    {
        using var facts = FactsJsonl.Parse(_f.FactsJson1);
        Assert.DoesNotContain(facts.RootElement.EnumerateArray(), f => f.GetProperty("SubArtifact").GetString() == "Document Content");

        using var footprint = JsonDocument.Parse(_f.FootprintJson1);
        Assert.DoesNotContain(footprint.RootElement.EnumerateArray(),
            e => e.GetProperty("Detail").GetString()!.Contains("Content Extraction"));
    }

    [Fact]
    public void Off_mode_never_opens_any_corpus_file_zero_atime_mtime_ctime_mutation()
    {
        foreach (var path in new[] { _f.PlantedPath, _f.SiblingPath })
        {
            var before = _f.CorpusBefore[path];
            var after = _f.CorpusAfterRun1[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed with the module off.");
            Assert.True(before.AtimeEpoch == after.AtimeEpoch, $"{path}: atime changed — a document body was read with --lab/--content-extraction both off.");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
        }
    }

    // ---- (b) enabled run: extraction happens, and the existing analyzer reaches it -------------

    [Fact]
    public void Enabled_mode_extracts_the_planted_file_into_a_Document_Content_fact()
    {
        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var docFacts = facts.RootElement.EnumerateArray()
            .Where(f => f.GetProperty("SubArtifact").GetString() == "Document Content")
            .ToList();

        var fact = Assert.Single(docFacts, f => f.GetProperty("Fields").GetProperty("path").GetString() == _f.PlantedPath);
        Assert.Equal("text", fact.GetProperty("Fields").GetProperty("format").GetString());
        Assert.Contains(ContentExtractionCliIntegrityFixture.PlantedKeyword, fact.GetProperty("Fields").GetProperty("text_content").GetString());
        // A collector fact is never pre-scored — Severity is the analyzer's job only.
        Assert.Equal(JsonValueKind.Null, fact.GetProperty("Severity").ValueKind);

        // Never opens the unsupported-extension sibling even though the run is fully enabled.
        Assert.DoesNotContain(docFacts, f => f.GetProperty("Fields").GetProperty("path").GetString() == _f.SiblingPath);
    }

    [Fact]
    public void Enabled_mode_planted_read_never_mutates_size_mtime_or_ctime()
    {
        // mtime/ctime must be untouched unconditionally — a read never legitimately changes
        // content or metadata-change time. atime is the already-disclosed Unix `strictatime`
        // caveat (same discipline as every other CLI-integrity fixture's promoted-read check) and
        // is deliberately NOT hard-asserted here.
        var before = _f.CorpusBefore[_f.PlantedPath];
        var after = _f.CorpusAfterRun2[_f.PlantedPath];
        Assert.True(before.SizeBytes == after.SizeBytes, "PlantedPath: size changed — the extraction read must never write.");
        Assert.True(before.MtimeEpoch == after.MtimeEpoch, "PlantedPath: mtime changed by the extraction read.");
        Assert.True(before.CtimeEpoch == after.CtimeEpoch, "PlantedPath: ctime changed by the extraction read.");
    }

    [Fact]
    public void Enabled_mode_never_opens_the_unsupported_sibling_zero_atime_mtime_ctime_mutation()
    {
        // The negative control: SiblingPath sits in the exact same directory as PlantedPath and
        // would be an "open everything under --target" false-positive read if the module's own
        // format allowlist weren't actually gating what gets opened.
        var before = _f.CorpusAfterRun1[_f.SiblingPath]; // baseline carried forward (already proven untouched there)
        var after = _f.CorpusAfterRun2[_f.SiblingPath];
        Assert.True(before.SizeBytes == after.SizeBytes, "SiblingPath: size changed.");
        Assert.True(before.AtimeEpoch == after.AtimeEpoch, "SiblingPath: atime changed — an unsupported-extension file was opened.");
        Assert.True(before.MtimeEpoch == after.MtimeEpoch, "SiblingPath: mtime changed.");
        Assert.True(before.CtimeEpoch == after.CtimeEpoch, "SiblingPath: ctime changed.");
    }

    [Fact]
    public void Enabled_mode_keyword_hit_lands_via_the_existing_analyzer_with_zero_analyzer_changes()
    {
        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var hit = Assert.Single(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() == "Keyword Hit");

        var fields = hit.GetProperty("Fields");
        Assert.Equal("text_content", fields.GetProperty("fieldName").GetString());
        Assert.Equal("keyword", fields.GetProperty("matchKind").GetString());
        Assert.Contains(ContentExtractionCliIntegrityFixture.PlantedKeyword, fields.GetProperty("matchedValue").GetString());
        Assert.Equal("Low", hit.GetProperty("Severity").GetString());   // the fixture file sits under the OS temp tree, not a user folder
        Assert.Equal("ThreatAnomaly", hit.GetProperty("Classification").GetString());
    }

    [Fact]
    public void Enabled_mode_pii_hit_on_the_planted_test_card_is_Low_outside_a_user_file()
    {
        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var hit = Assert.Single(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() == "PII Hit"
                 && f.GetProperty("Fields").GetProperty("matchKind").GetString() == "pii:CreditCard");

        var fields = hit.GetProperty("Fields");
        Assert.Equal("text_content", fields.GetProperty("fieldName").GetString());
        Assert.Equal("True", fields.GetProperty("checksumValid").GetString(), ignoreCase: true);
        // Luhn-valid but a documented test number outside a user file: Low on the evidence ladder.
        Assert.Equal("Low", hit.GetProperty("Severity").GetString());
    }

    // ---- (c) ephemeral scratch is purged, both runs -------------------------------------------

    [Fact]
    public void Neither_run_leaves_a_content_extraction_scratch_directory_behind()
    {
        var leaked = _f.OuterTempAfter.Where(n => n.StartsWith("forensight-content-scratch-", StringComparison.Ordinal)).ToList();
        Assert.True(leaked.Count == 0, $"Leaked content-extraction scratch dir(s) in {Path.GetTempPath()}: {string.Join(", ", leaked)}");
    }

    [Fact]
    public void Neither_run_writes_outside_its_declared_output_directory()
    {
        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        Assert.True(newTempEntries.Count == 0,
            $"Unexpected new entries in {_f.CliTempDir}: {string.Join(", ", newTempEntries)}");

        var expected = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOff).Select(Path.GetFileName).ToHashSet());
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOn).Select(Path.GetFileName).ToHashSet());

        // The corpus directory itself holds exactly the two fixture files we created — no stray
        // attachment/rasterization spill, no lock file, nothing left behind by either run.
        Assert.Equal(
            new HashSet<string> { _f.PlantedPath, _f.SiblingPath },
            Directory.GetFiles(_f.CorpusDir).ToHashSet());
    }
}
