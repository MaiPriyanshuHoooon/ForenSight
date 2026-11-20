using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for a real end-to-end scan
/// (`triage scan --module crossplatform.ramacquisition`), run out-of-process on the real dev
/// host (macOS) against a synthetic target directory
/// (<see cref="RamAcquisitionCliIntegrityFixture"/>) — never real case data. Covers the §6 Q6
/// opt-in gate's target-touch posture and the ON run's real macOS honest-unsupported manifest +
/// real §8.2 logical volatile-state facts, plus the headline §4/§6.1 invariant for this module:
/// zero writes anywhere outside --output, in either run.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class RamAcquisitionCliIntegrityTests : IClassFixture<RamAcquisitionCliIntegrityFixture>
{
    private readonly RamAcquisitionCliIntegrityFixture _f;

    public RamAcquisitionCliIntegrityTests(RamAcquisitionCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        Assert.True(_f.ExitCode1 == 0, $"run 1 (capture-ram off) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (capture-ram on) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    [Fact]
    public void Neither_run_touches_the_target_directory_at_all()
    {
        // crossplatform.ramacquisition never reads --target — its facts come from OS-state
        // queries (macOS) or a vendored acquirer that streams straight to --output (Windows/
        // Linux), never the operator-specified evidence path. Asserted unconditionally (size +
        // atime + mtime + ctime): if a future change ever starts reading target files here, this
        // is the regression to catch. This is the HEADLINE assertion for the one module that
        // cannot be zero-footprint on the target (§4) — the deliverable image/driver-load must
        // never touch the target itself.
        foreach (var path in _f.SyntheticFiles)
        {
            var before = _f.TargetBefore[path];
            var afterRun1 = _f.TargetAfterRun1[path];
            var afterRun2 = _f.TargetAfterRun2[path];

            Assert.True(before.SizeBytes == afterRun1.SizeBytes && before.SizeBytes == afterRun2.SizeBytes, $"{path}: size changed.");
            Assert.True(before.AtimeEpoch == afterRun1.AtimeEpoch && before.AtimeEpoch == afterRun2.AtimeEpoch, $"{path}: atime changed.");
            Assert.True(before.MtimeEpoch == afterRun1.MtimeEpoch && before.MtimeEpoch == afterRun2.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == afterRun1.CtimeEpoch && before.CtimeEpoch == afterRun2.CtimeEpoch, $"{path}: ctime changed.");
        }
    }

    [Fact]
    public void Capture_off_run_produces_zero_facts_and_discloses_the_opt_in_skip()
    {
        // §6 Q6, LOCKED: without --capture-ram the module returns 0 facts — since this is the
        // ONLY module selected for this scan, facts.json for the whole run must hold no facts at
        // all (an empty JSON Lines file), not just "missing this module's facts".
        using var facts = FactsJsonl.Parse(_f.FactsJson1);
        Assert.Equal(JsonValueKind.Array, facts.RootElement.ValueKind);
        Assert.Empty(facts.RootElement.EnumerateArray());

        using var footprint = JsonDocument.Parse(_f.FootprintJson1);
        Assert.Contains(footprint.RootElement.EnumerateArray(), e =>
            e.GetProperty("Detail").GetString()!.Contains("was not captured") &&
            e.GetProperty("Detail").GetString()!.Contains("opt-in only"));
    }

    [Fact]
    public void Capture_on_run_produces_the_real_macos_honest_unsupported_manifest_and_real_82_facts()
    {
        // macOS-only by construction: this pins the Apple Silicon honest-"unsupported" manifest shape. Windows has a real acquirer plus the §8.3 minidump fallback, so its manifest is a different deliverable and belongs in the P3 VM verification, not here.
        if (!OperatingSystem.IsMacOS())
            return;

        using var facts = FactsJsonl.Parse(_f.FactsJson2);
        var all = facts.RootElement.EnumerateArray().ToList();

        var manifest = Assert.Single(all, f => f.GetProperty("SubArtifact").GetString() == "RAM Capture Manifest");
        var fields = manifest.GetProperty("Fields");
        Assert.Equal("MacOS", fields.GetProperty("os").GetString());
        Assert.Contains("a physical memory image is not supported on this hardware", fields.GetProperty("mechanism").GetString());
        Assert.Equal("true", fields.GetProperty("degraded").GetString());
        Assert.Equal("false", fields.GetProperty("driver_or_module_loaded").GetString());
        Assert.Equal(JsonValueKind.Null, fields.GetProperty("destination_path").ValueKind);

        Assert.Contains(all, f => f.GetProperty("SubArtifact").GetString() == "Memory Statistics");
    }

    [Fact]
    public void Neither_run_emits_files_outside_the_declared_output_directory()
    {
        var newTempEntries = _f.OuterTempAfter.Except(_f.OuterTempBefore).ToList();
        Assert.True(newTempEntries.Count == 0,
            $"Unexpected new entries in {_f.CliTempDir}: {string.Join(", ", newTempEntries)}");

        var newWorkingDirEntries = _f.WorkingDirAfter.Except(_f.WorkingDirBefore).ToList();
        Assert.True(newWorkingDirEntries.Count == 0,
            $"Unexpected new entries in {_f.WorkingDir}: {string.Join(", ", newWorkingDirEntries)}");
    }

    [Fact]
    public void Both_output_directories_contain_exactly_the_core_report_files_no_stray_image_or_binary()
    {
        // §4/§6.1: any memory image + any extracted acquirer binary must land ONLY under --output and be purged after the run.
        // The three core report files are always present; the only tolerated extras are the Windows §8.3 minidump fallback's own dumps and hash sidecars, which are a by-design deliverable, never a leftover acquirer binary or orphaned ".forensight-acquirer-*" scratch dir.
        var core = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        foreach (var dir in new[] { _f.OutputDirOff, _f.OutputDirOn })
        {
            var entries = Directory.GetFileSystemEntries(dir).Select(Path.GetFileName).ToList();
            Assert.Equal(core, entries.Where(core.Contains).ToHashSet());
            Assert.All(entries.Where(e => !core.Contains(e)), e => Assert.Matches(@"^(minidump-.+\.dmp(\.(md5|sha256))?|hashes)$", e!)); // hashes/ holds the image's digest row when one was taken
        }
    }
}
