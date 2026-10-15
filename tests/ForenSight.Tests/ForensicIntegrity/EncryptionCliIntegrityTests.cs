using System.Text.Json;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 forensic-integrity assertions for a real end-to-end scan
/// (`triage scan --module crossplatform.encryption`), run out-of-process on the real dev host
/// (macOS) against a synthetic target directory (<see cref="EncryptionCliIntegrityFixture"/>) —
/// never real case data. Covers the §9.1 pre-scan's target-touch posture and the §9.3 recovery-
/// key opt-in's non-Windows gating, complementing the in-process forced-HostOs unit tests in
/// EncryptionDetectionTests (which cover the Windows/Linux/Unknown paths this Mac can't run for
/// real) with a genuine macOS runtime execution of the FileVault path.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class EncryptionCliIntegrityTests : IClassFixture<EncryptionCliIntegrityFixture>
{
    private readonly EncryptionCliIntegrityFixture _f;

    public EncryptionCliIntegrityTests(EncryptionCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Both_cli_runs_complete_successfully()
    {
        Assert.True(_f.ExitCode1 == 0, $"run 1 (recovery-key off) exited {_f.ExitCode1}.\nstdout:\n{_f.StdOut1}\nstderr:\n{_f.StdErr1}");
        Assert.True(_f.ExitCode2 == 0, $"run 2 (recovery-key on) exited {_f.ExitCode2}.\nstdout:\n{_f.StdOut2}\nstderr:\n{_f.StdErr2}");
    }

    [Fact]
    public void Neither_run_touches_the_target_directory_at_all()
    {
        // crossplatform.encryption never reads --target — its facts come from OS-state queries,
        // raw-device attempts, and the live process list, never the operator-specified evidence
        // path. Asserted unconditionally (size + atime + mtime + ctime): if a future change ever
        // starts reading target files here, this is the regression to catch.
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
    public void The_fde_prescan_actually_ran_and_produced_real_facts()
    {
        // Sanity gate: prove the assertions above aren't vacuously true because nothing ran at all.
        using var facts = FactsJsonl.Parse(_f.FactsJson1);

        if (OperatingSystem.IsLinux())
        {
            // Linux differs in KIND, not just in provider name, and an unencrypted Linux host running
            // this suite UNELEVATED legitimately produces zero encryption facts:
            //   - `fdesetup`/`manage-bde` always report a volume state even when FDE is off, so
            //     macOS/Windows always yield an "FDE Volume State" fact. `lsblk` only ever LISTS LUKS
            //     containers, so a host with no LUKS correctly yields none.
            //   - the raw first-sector signature tier needs root to open /dev/*, so unelevated it
            //     emits no "Volume Header Signature" fact either.
            // Both were verified against the real Ubuntu 26.04 host: `lsblk -rno NAME,FSTYPE` shows no
            // crypto_LUKS row and there is no /etc/crypttab, and the same scan run under sudo DOES
            // produce 18 Volume Header Signature facts. So the empty fact set here is legitimate.
            // Asserting on facts would therefore assert the test machine is encrypted AND elevated;
            // the footprint is where the proof that the pre-scan really ran actually lives.
            using var footprint = JsonDocument.Parse(_f.FootprintJson1);
            var details = footprint.RootElement.EnumerateArray()
                .Select(e => e.GetProperty("Detail").GetString() ?? "").ToList();

            Assert.Contains(details, d => d.Contains("lsblk"));
            Assert.Contains(details, d => d.Contains("first-sector signature read skipped")
                                       || d.Contains("raw first-sector read of"));

            // ForenSight ships elevated-only, so when the suite IS run as root (the supported
            // configuration) demand the stronger proof: the raw tier must actually reach the block
            // devices and emit real signature facts. Measured on the real host — the identical scan
            // yields 0 such facts unelevated and 18 under sudo.
            if (TestElevation.IsRoot)
                Assert.Contains(facts.RootElement.EnumerateArray(),
                    f => f.GetProperty("SubArtifact").GetString() == "Volume Header Signature");
            return;
        }

        var expectedProvider = OperatingSystem.IsWindows() ? "BitLocker" : "FileVault";
        Assert.Contains(facts.RootElement.EnumerateArray(),
            f => f.GetProperty("SubArtifact").GetString() == "FDE Volume State"
                 && f.GetProperty("Fields").GetProperty("os_provider").GetString()!.Contains(expectedProvider));
    }

    [Fact]
    public void Recovery_key_opt_in_never_emits_a_secret_on_this_non_windows_host_in_either_run()
    {
        // The §9.3 stage is gated behind `context.HostOs == HostOs.Windows` BEFORE the opt-in
        // flag or elevation are ever checked — on macOS the entire stage is a clean no-op even
        // when the flag is explicitly set. No "recovery_password" field and no BitLocker-secific
        // fact/footprint entry should appear in either run.
        foreach (var json in new[] { _f.FactsJson1, _f.FactsJson2 })
        {
            using var facts = FactsJsonl.Parse(json);
            Assert.DoesNotContain(facts.RootElement.EnumerateArray(), f => f.GetProperty("SubArtifact").GetString() == "BitLocker Recovery Key");
            Assert.DoesNotContain(facts.RootElement.EnumerateArray(),
                f => f.GetProperty("Fields").TryGetProperty("recovery_password", out _));
        }

        foreach (var json in new[] { _f.FootprintJson1, _f.FootprintJson2 })
        {
            using var footprint = JsonDocument.Parse(json);
            Assert.DoesNotContain(footprint.RootElement.EnumerateArray(),
                e => e.GetProperty("Detail").GetString()!.Contains("BitLocker recovery password"));
        }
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

        var expected = new HashSet<string?> { "facts.json", "footprint.json", "report.html", "case.sqlite", "SHA256SUMS.txt" };
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOff).Select(Path.GetFileName).ToHashSet());
        Assert.Equal(expected, Directory.GetFiles(_f.OutputDirOn).Select(Path.GetFileName).ToHashSet());
    }
}
