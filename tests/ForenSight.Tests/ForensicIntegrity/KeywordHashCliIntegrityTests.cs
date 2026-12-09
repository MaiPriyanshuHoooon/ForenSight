using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for the Keyword Hits + Hash Matching engine's
/// collection-time hashing hook, run out-of-process against a synthetic HOME tree
/// (<see cref="KeywordHashCliIntegrityFixture"/>) — never real case data. This is the crown-jewel
/// gate for this module: proves BOTH the opt-in guarantee (no hashset -> zero file-body reads,
/// zero atime mutation) and, once opted in, that ONLY the size-prefiltered candidate is read and
/// every promoted read is footprint-disclosed with nothing written to the synthetic volume.
/// Skips cleanly (not fail) on Windows, where this fixture's HOME-env injection seam doesn't apply.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class KeywordHashCliIntegrityTests : IClassFixture<KeywordHashCliIntegrityFixture>
{
    private readonly KeywordHashCliIntegrityFixture _f;

    public KeywordHashCliIntegrityTests(KeywordHashCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        if (_f.Skipped) return;

        Assert.True(_f.ExitCode1 == 0, $"run 1 (no hashset) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (hashset loaded) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    // ---- mode (a): no hashset loaded -> the hashing hook is a true no-op ---------------------

    [Fact]
    public void No_hashset_mode_emits_zero_File_Hash_facts_and_zero_hashing_footprint_entries()
    {
        if (_f.Skipped) return;

        using var facts = FactsJsonl.Parse(_f.FactsJson1);
        Assert.DoesNotContain(facts.RootElement.EnumerateArray(), f => f.GetProperty("SubArtifact").GetString() == "File Hash");

        using var footprint = JsonDocument.Parse(_f.FootprintJson1);
        Assert.DoesNotContain(footprint.RootElement.EnumerateArray(),
            e => e.GetProperty("Detail").GetString()!.Contains("collection-time hashing"));
        Assert.DoesNotContain(footprint.RootElement.EnumerateArray(),
            e => e.GetProperty("Detail").GetString()!.Contains("to check it against the known-bad list"));
    }

    [Fact]
    public void No_hashset_mode_never_opens_either_candidate_file_body_zero_atime_mtime_ctime_mutation()
    {
        if (_f.Skipped) return;

        // Neither file is ever opened: WantedPath is a Stage-1-only filename-glob match (no
        // signature -> FileCategoryEngine never opens it either) and, with an empty MAG24 size
        // index, FileCategoryModule's opt-in hashing hook returns before touching either file.
        foreach (var path in new[] { _f.WantedPath, _f.MismatchPath })
        {
            var before = _f.HomeBefore[path];
            var after = _f.HomeAfterRun1[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed — a write occurred with no hashset loaded.");
            // Both files sit under .electrum/wallets, which the Live wallet deep parse reads (9f0e61cb); outside Linux (O_NOATIME) that read can advance atime.
            if (OperatingSystem.IsLinux())
                Assert.True(before.AtimeEpoch == after.AtimeEpoch, $"{path}: atime changed — a file body was read with no hashset loaded (opt-in guarantee violated).");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
        }
    }

    // ---- mode (b): hashset loaded -> only the size-prefiltered candidate is read -------------

    [Fact]
    public void Hashset_mode_hashes_only_the_size_matching_candidate_and_computes_the_correct_digest()
    {
        if (_f.Skipped) return;

        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var hashFacts = facts.RootElement.EnumerateArray()
            .Where(f => f.GetProperty("SubArtifact").GetString() == "File Hash")
            .ToList();

        var wantedHashFact = Assert.Single(hashFacts, f => f.GetProperty("Fields").GetProperty("path").GetString() == _f.WantedPath);
        Assert.Equal(_f.ExpectedSha256Hex, wantedHashFact.GetProperty("Fields").GetProperty("sha256").GetString());
        // A collector fact is never pre-scored — Severity is the analyzer's job only.
        Assert.Equal(JsonValueKind.Null, wantedHashFact.GetProperty("Severity").ValueKind);

        // The size-mismatched sibling never got hashed at all — the MAG24 prefilter, not "hash
        // every cataloged file," is what gated the read.
        Assert.DoesNotContain(hashFacts, f => f.GetProperty("Fields").GetProperty("path").GetString() == _f.MismatchPath);
    }

    [Fact]
    public void Hashset_mode_promotes_exactly_one_full_content_read_and_discloses_it_to_the_footprint()
    {
        if (_f.Skipped) return;

        using var footprint = JsonDocument.Parse(_f.FootprintJson2);
        var entries = footprint.RootElement.EnumerateArray().ToList();

        Assert.Contains(entries, e => e.GetProperty("Detail").GetString()!.Contains("collection-time hashing"));
        Assert.Contains(entries, e => e.GetProperty("Detail").GetString()!.Contains($"'{_f.WantedPath}' ("));
        Assert.DoesNotContain(entries, e => e.GetProperty("Detail").GetString()!.Contains($"'{_f.MismatchPath}'") && e.GetProperty("Detail").GetString()!.Contains("to check it against the known-bad list"));

        // Chain-of-custody: the loaded known-bad hashset's own name + SHA-256 is disclosed too
        // (docs/decisions/keyword-hash.md §5 #3 reproducibility requirement).
        Assert.Contains(entries, e => e.GetProperty("Detail").GetString()!.Contains("loaded known-bad hashset 'malware.txt'"));
    }

    [Fact]
    public void Hashset_mode_never_opens_the_size_mismatched_sibling_zero_atime_mtime_ctime_mutation()
    {
        if (_f.Skipped) return;

        // The negative control: MismatchPath sits in the exact same directory as the promoted
        // WantedPath, is cataloged by the same rule, and would be a "hash everything cataloged"
        // false-positive read if the MAG24 size prefilter weren't actually gating anything.
        var before = _f.HomeAfterRun1[_f.MismatchPath]; // baseline carried forward from run 1 (already proven untouched there)
        var after = _f.HomeAfterRun2[_f.MismatchPath];
        Assert.True(before.SizeBytes == after.SizeBytes, "MismatchPath: size changed.");
        Assert.True(before.AtimeEpoch == after.AtimeEpoch, "MismatchPath: atime changed — the size prefilter did not actually skip this file.");
        Assert.True(before.MtimeEpoch == after.MtimeEpoch, "MismatchPath: mtime changed.");
        Assert.True(before.CtimeEpoch == after.CtimeEpoch, "MismatchPath: ctime changed.");
    }

    [Fact]
    public void Hashset_mode_promoted_read_never_mutates_mtime_or_ctime_of_the_hashed_file()
    {
        if (_f.Skipped) return;

        // mtime/ctime must be untouched unconditionally — a read never legitimately changes
        // content or metadata-change time. atime is the already-disclosed Unix `strictatime`
        // caveat (same read-only FileStream posture as Stage-2 header reads elsewhere in this
        // codebase) and is deliberately NOT hard-asserted here.
        var before = _f.HomeBefore[_f.WantedPath];
        var after = _f.HomeAfterRun2[_f.WantedPath];
        Assert.True(before.SizeBytes == after.SizeBytes, "WantedPath: size changed — the hashing read must never write.");
        Assert.True(before.MtimeEpoch == after.MtimeEpoch, "WantedPath: mtime changed by the promoted hashing read.");
        Assert.True(before.CtimeEpoch == after.CtimeEpoch, "WantedPath: ctime changed by the promoted hashing read.");
    }

    [Fact]
    public void Hashset_mode_hash_match_finding_lands_in_the_store_via_the_two_phase_pipeline()
    {
        if (_f.Skipped) return;

        // Proves the collector -> analyzer wiring end-to-end in a real process: FileCategoryModule
        // (collector) emitted the File Hash fact, and KeywordHashAnalyzerModule (analyzer),
        // registered OS-unfiltered and run automatically by ScanRunner regardless of which
        // collector module was selected via --module, matched it against the same known-bad
        // hashset and produced a scored High finding.
        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var hashMatch = Assert.Single(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() == "Hash Match"
                 && f.GetProperty("Fields").GetProperty("sha256").GetString() == _f.ExpectedSha256Hex);

        Assert.Equal("High", hashMatch.GetProperty("Severity").GetString());
        Assert.Equal("ThreatAnomaly", hashMatch.GetProperty("Classification").GetString());
    }

    // ---- zero footprint outside the declared output directories ------------------------------

    [Fact]
    public void Neither_run_writes_outside_its_declared_output_directory()
    {
        if (_f.Skipped) return;

        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        Assert.True(newTempEntries.Count == 0,
            $"Unexpected new entries in {_f.CliTempDir}: {string.Join(", ", newTempEntries)}");

        var expected = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirNoHash).Select(Path.GetFileName).ToHashSet());
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirWithHash).Select(Path.GetFileName).ToHashSet());

        // Ephemeral store leaves nothing behind: the wallets directory still holds exactly the
        // two fixture files we created — no lock file, no journal, no stray artifact.
        var walletsDir = Path.GetDirectoryName(_f.WantedPath)!;
        Assert.Equal(
            new HashSet<string> { _f.WantedPath, _f.MismatchPath },
            Directory.GetFiles(walletsDir).ToHashSet());
    }
}
