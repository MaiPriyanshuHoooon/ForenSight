using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for the Encryption/FDE §9.2 file-triage stage
/// (docs/gateways/encryption-fde.md §4 Option C), run out-of-process against a synthetic HOME
/// tree (<see cref="EncryptionFileTriageCliIntegrityFixture"/>) — never real case data. This is
/// the crown-jewel gate for the §9.2 half of Gateway #5: proves BOTH the opt-in guarantee (flag
/// off -&gt; the File Category walk's behaviour is byte-identical, zero extra file-body reads) and,
/// once opted in, that ONLY the size/entropy-qualifying residue candidate is read, every sampled
/// path is footprint-disclosed, and an already-classified sibling picks up zero incremental read
/// from this stage. Skips cleanly (not fail) on Windows, where this fixture's HOME-env injection
/// seam doesn't apply.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class EncryptionFileTriageCliIntegrityTests : IClassFixture<EncryptionFileTriageCliIntegrityFixture>
{
    private readonly EncryptionFileTriageCliIntegrityFixture _f;

    public EncryptionFileTriageCliIntegrityTests(EncryptionFileTriageCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        if (_f.Skipped) return;

        Assert.True(_f.ExitCode1 == 0, $"run 1 (flag off) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (flag on) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    // ---- default posture (flag OFF): byte-identical to plain File Category behaviour ----------

    [Fact]
    public void Flag_off_emits_zero_encryption_facts_and_zero_file_triage_footprint_entries()
    {
        if (_f.Skipped) return;

        using var facts = FactsJsonl.Parse(_f.FactsJson1);
        Assert.DoesNotContain(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() is "EFS Encrypted File" or "Archive Encryption" or "Potential Encrypted Container");

        using var footprint = JsonDocument.Parse(_f.FootprintJson1);
        Assert.DoesNotContain(footprint.RootElement.EnumerateArray(),
            e => e.GetProperty("Detail").GetString()!.Contains("Encryption/FDE file-triage enabled"));
        Assert.DoesNotContain(footprint.RootElement.EnumerateArray(),
            e => e.GetProperty("Detail").GetString()!.Contains("Encryption/FDE: sampled"));
    }

    [Fact]
    public void Flag_off_never_opens_either_residue_candidate_zero_atime_mtime_ctime_mutation()
    {
        if (_f.Skipped) return;

        // Neither residue file matches any File Category rule (wrong extension), and with the
        // residue sink null (flag off), FileCategoryModule never hands them to the triage stage
        // at all — they are never opened, by construction.
        foreach (var path in new[] { _f.ContainerCandidate, _f.SmallResidue })
        {
            var before = _f.HomeBefore[path];
            var after = _f.HomeAfterRun1[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed — a write occurred with the flag off.");
            Assert.True(before.AtimeEpoch == after.AtimeEpoch, $"{path}: atime changed — a file body was read with the flag off (opt-in guarantee violated).");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
        }
    }

    // ---- flag ON: only the size/entropy-qualifying residue candidate is read ------------------

    [Fact]
    public void Flag_on_flags_only_the_qualifying_residue_candidate_as_a_potential_container()
    {
        if (_f.Skipped) return;

        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        // Scoped to THIS fixture's tree: the collector also sweeps removable volumes by design, so a
        // real qualifying file on the host (e.g. under /Volumes) is a legitimate extra hit, not a
        // regression. Asserting over every fact on the machine made this test host-dependent.
        var fixtureRoot = Path.GetDirectoryName(_f.ContainerCandidate)!;
        var containerFacts = facts.RootElement.EnumerateArray()
            .Where(f => f.GetProperty("SubArtifact").GetString() == "Potential Encrypted Container")
            .Where(f => f.GetProperty("Fields").GetProperty("path").GetString()!.StartsWith(fixtureRoot, StringComparison.Ordinal))
            .ToList();

        var hit = Assert.Single(containerFacts);
        Assert.Equal(_f.ContainerCandidate, hit.GetProperty("Fields").GetProperty("path").GetString());
        // A collector fact is never pre-scored — Severity is the analyzer's job only.
        Assert.Equal(JsonValueKind.Null, hit.GetProperty("Severity").ValueKind);

        // The size-gated-out sibling never produced a finding at all.
        Assert.DoesNotContain(containerFacts, f => f.GetProperty("Fields").GetProperty("path").GetString() == _f.SmallResidue);
    }

    [Fact]
    public void Flag_on_discloses_the_file_triage_stage_and_every_sampled_path_individually()
    {
        if (_f.Skipped) return;

        using var footprint = JsonDocument.Parse(_f.FootprintJson2);
        var entries = footprint.RootElement.EnumerateArray().ToList();

        Assert.Contains(entries, e => e.GetProperty("Detail").GetString()!.Contains("Encryption/FDE file-triage enabled"));
        Assert.Contains(entries, e => e.GetProperty("Detail").GetString()!.Contains($"Encryption/FDE: sampled '{_f.ContainerCandidate}'"));

        // The size-gated-out sibling and the already-classified VM disk were never sampled.
        Assert.DoesNotContain(entries, e => e.GetProperty("Detail").GetString()!.Contains($"sampled '{_f.SmallResidue}'"));
        Assert.DoesNotContain(entries, e => e.GetProperty("Detail").GetString()!.Contains($"sampled '{_f.ClassifiedVmdk}'"));
    }

    [Fact]
    public void Flag_on_never_opens_the_size_gated_out_sibling_zero_atime_mtime_ctime_mutation()
    {
        if (_f.Skipped) return;

        // The negative control: SmallResidue sits in the exact same directory as the promoted
        // ContainerCandidate, is also unclassified residue, and would be a "sample every residue
        // file" false-positive read if the size gate weren't actually gating anything.
        var before = _f.HomeAfterRun1[_f.SmallResidue]; // carried forward — already proven untouched in run 1
        var after = _f.HomeAfterRun2[_f.SmallResidue];
        Assert.True(before.SizeBytes == after.SizeBytes, "SmallResidue: size changed.");
        Assert.True(before.AtimeEpoch == after.AtimeEpoch, "SmallResidue: atime changed — the size gate did not actually skip this file.");
        Assert.True(before.MtimeEpoch == after.MtimeEpoch, "SmallResidue: mtime changed.");
        Assert.True(before.CtimeEpoch == after.CtimeEpoch, "SmallResidue: ctime changed.");
    }

    [Fact]
    public void Flag_on_promoted_read_never_mutates_mtime_or_ctime_of_the_sampled_file()
    {
        if (_f.Skipped) return;

        // mtime/ctime must be untouched unconditionally — a read never legitimately changes
        // content or metadata-change time. atime is the already-disclosed strictatime caveat
        // (same posture as File Category's own Stage-2 header reads) and is deliberately NOT
        // hard-asserted here.
        var before = _f.HomeBefore[_f.ContainerCandidate];
        var after = _f.HomeAfterRun2[_f.ContainerCandidate];
        Assert.True(before.SizeBytes == after.SizeBytes, "ContainerCandidate: size changed — the sampling read must never write.");
        Assert.True(before.MtimeEpoch == after.MtimeEpoch, "ContainerCandidate: mtime changed by the promoted sampling read.");
        Assert.True(before.CtimeEpoch == after.CtimeEpoch, "ContainerCandidate: ctime changed by the promoted sampling read.");
    }

    [Fact]
    public void Classified_sibling_gets_zero_incremental_read_from_the_file_triage_stage()
    {
        if (_f.Skipped) return;

        // ClassifiedVmdk is opened by File Category's own pre-existing Stage-2 signature
        // confirmation on EVERY run, flag or no flag (already established/disclosed behaviour,
        // see FileCategoryCliIntegrityTests). The proof that the encryption file-triage stage
        // adds ZERO additional touch to an already-classified file: its timestamps after run 1
        // (flag off) and after run 2 (flag on) are IDENTICAL — the same single Stage-2 read
        // happened both times, and the file-triage stage never opened its body a second time
        // (only a metadata-only FileAttributes.Encrypted stat, which never touches atime).
        var afterRun1 = _f.HomeAfterRun1[_f.ClassifiedVmdk];
        var afterRun2 = _f.HomeAfterRun2[_f.ClassifiedVmdk];
        Assert.Equal(afterRun1.SizeBytes, afterRun2.SizeBytes);
        Assert.Equal(afterRun1.MtimeEpoch, afterRun2.MtimeEpoch);
        Assert.Equal(afterRun1.CtimeEpoch, afterRun2.CtimeEpoch);
        Assert.Equal(afterRun1.AtimeEpoch, afterRun2.AtimeEpoch);
    }

    // ---- zero footprint outside the declared output directories -------------------------------

    [Fact]
    public void Neither_run_writes_outside_its_declared_output_directory()
    {
        if (_f.Skipped) return;

        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        Assert.True(newTempEntries.Count == 0,
            $"Unexpected new entries in {_f.CliTempDir}: {string.Join(", ", newTempEntries)}");

        var expected = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOff).Select(Path.GetFileName).ToHashSet());
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOn).Select(Path.GetFileName).ToHashSet());

        // Ephemeral store leaves nothing behind: the VM dir still holds exactly the three
        // fixture files we created — no lock file, no journal, no stray artifact.
        var vmDir = Path.GetDirectoryName(_f.ClassifiedVmdk)!;
        Assert.Equal(
            new HashSet<string> { _f.ClassifiedVmdk, _f.ContainerCandidate, _f.SmallResidue },
            Directory.GetFiles(vmDir).ToHashSet());
    }
}
