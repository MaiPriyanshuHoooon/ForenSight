using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for a real end-to-end scan
/// (`triage scan --module crossplatform.liveioc`), run out-of-process on the real dev host
/// (macOS) against a synthetic target directory (<see cref="LiveIocCliIntegrityFixture"/>) —
/// never real case data. Covers the module's target-touch posture, the §6 Q5 screenshot opt-in's
/// output-folder-only destination, and clean output-directory contents.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class LiveIocCliIntegrityTests : IClassFixture<LiveIocCliIntegrityFixture>
{
    private readonly LiveIocCliIntegrityFixture _f;

    public LiveIocCliIntegrityTests(LiveIocCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        Assert.True(_f.ExitCode1 == 0, $"run 1 (screenshot off) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (screenshot on) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    [Fact]
    public void Neither_run_touches_the_target_directory_at_all()
    {
        // crossplatform.liveioc never reads --target — its facts come from live process/socket/
        // ARP/persistence state, never the operator-specified evidence path. Asserted
        // unconditionally: if a future change ever starts reading target files here, this is the
        // regression to catch.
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
    public void The_live_snapshot_actually_ran_and_produced_real_process_facts()
    {
        // Sanity gate: `ps -axo ...` is a real command on this host, so at least one "Process
        // Snapshot" fact must exist — proving the assertions above aren't vacuously true because
        // nothing ran at all.
        using var facts = FactsJsonl.Parse(_f.FactsJson1);
        Assert.Contains(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() == "Process Snapshot");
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
    public void Screenshot_off_run_output_directory_contains_exactly_the_core_report_files()
    {
        var expected = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOff).Select(Path.GetFileName).ToHashSet());
    }

    [Fact]
    public void Screenshot_on_run_writes_the_png_only_under_output_never_elsewhere()
    {
        // §6 Q5: capture is TCC-gated (Screen Recording permission) — in a sandboxed test runner
        // it may legitimately succeed OR be denied-and-skipped (same prompt-and-skip UX as the
        // Safari Full-Disk-Access precedent). Either outcome is a pass; what must ALWAYS hold is
        // the destination — at most one PNG, and only under --output.
        var outputFiles = Directory.GetFiles(_f.OutputDirOn).Select(Path.GetFileName).ToHashSet();
        var pngsInOutput = outputFiles.Where(n => n!.EndsWith(".png", StringComparison.OrdinalIgnoreCase)).ToList();
        Assert.True(pngsInOutput.Count <= 1, $"Expected at most one screenshot PNG in --output, found: {string.Join(", ", pngsInOutput)}");

        var coreFiles = outputFiles.Where(n => n is "facts.json" or "footprint.json" or "report.html" or "case.sqlite" or "SHA256SUMS.txt").ToHashSet();
        Assert.Equal(new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" }, coreFiles);

        // No PNG anywhere it shouldn't be: target tree, outer temp (outside this run's own
        // scratch subtree, already asserted empty above), or the CLI working directory.
        Assert.DoesNotContain(Directory.GetFiles(_f.TargetDir), f => f.EndsWith(".png", StringComparison.OrdinalIgnoreCase));

        if (pngsInOutput.Count == 1)
        {
            // Capture actually succeeded on this host — cross-check the fact/footprint trail
            // agrees the PNG lives under --output, not some other path.
            using var facts = FactsJsonl.Parse(_f.FactsJson2);
            var shot = facts.RootElement.EnumerateArray()
                .FirstOrDefault(f => f.GetProperty("SubArtifact").GetString() == "Desktop Screenshot");
            if (shot.ValueKind == JsonValueKind.Object)
            {
                var path = shot.GetProperty("Fields").GetProperty("path").GetString();
                Assert.NotNull(path);
                Assert.Equal(Path.GetFullPath(_f.OutputDirOn), Path.GetFullPath(Path.GetDirectoryName(path!)!));
            }
        }
    }
}
