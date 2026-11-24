using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// Planning.md §19 / docs/decisions/licensing.md §7 Q7 (LOCKED strict): "No licence ⇒ no module runs,
/// period." This is the one property in the whole licensing gateway that must be proven end-to-end,
/// out-of-process, through the real CLI — every other §7 property is proven closer to the code in
/// <c>LicensingTests</c>/<c>LicensingScanRunnerTests</c>, but THIS is the one a patched-out in-process
/// check could still fake. There must be no path where a bad licence still runs a collector.
/// </summary>
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class LicenseRefusalCliIntegrityTests : IClassFixture<LicenseRefusalCliIntegrityFixture>
{
    private readonly LicenseRefusalCliIntegrityFixture _f;

    public LicenseRefusalCliIntegrityTests(LicenseRefusalCliIntegrityFixture fixture) => _f = fixture;

    [Fact]
    public void Missing_license_exits_2_and_creates_nothing_under_output()
    {
        Assert.True(_f.MissingLicenseExitCode == 2,
            $"expected exit 2 for a missing licence, got {_f.MissingLicenseExitCode}.\nstderr:\n{_f.MissingLicenseStdErr}");
        Assert.Contains("LICENCE REFUSED", _f.MissingLicenseStdErr);
        Assert.Contains("Missing", _f.MissingLicenseStdErr);

        // The refusal happens before ScanRunner ever runs (Program.cs returns 2 before calling
        // ScanRunner.RunAsync), so --output is never even created — not merely empty.
        Assert.False(Directory.Exists(_f.MissingLicenseOutputDir),
            $"--output directory '{_f.MissingLicenseOutputDir}' must not exist after a licence refusal (no facts, no report).");
    }

    [Fact]
    public void Tampered_signature_exits_2_and_creates_nothing_under_output()
    {
        Assert.True(_f.TamperedLicenseExitCode == 2,
            $"expected exit 2 for a tampered signature, got {_f.TamperedLicenseExitCode}.\nstderr:\n{_f.TamperedLicenseStdErr}");
        Assert.Contains("LICENCE REFUSED", _f.TamperedLicenseStdErr);
        Assert.Contains("InvalidSignature", _f.TamperedLicenseStdErr);

        Assert.False(Directory.Exists(_f.TamperedLicenseOutputDir),
            $"--output directory '{_f.TamperedLicenseOutputDir}' must not exist after a licence refusal (no facts, no report).");
    }

    [Fact]
    public void Neither_refused_run_touches_the_synthetic_target_directory()
    {
        // Zero modules ran, so there is nothing for the target-immutability assertion to catch by
        // construction — still worth asserting explicitly (same discipline as CliScanIntegrityTests):
        // a future regression that makes the licence gate itself read/touch --target must fail here.
        foreach (var path in _f.TargetBefore.Keys)
        {
            var before = _f.TargetBefore[path];
            var after = _f.TargetAfter[path];
            Assert.True(before.SizeBytes == after.SizeBytes, $"{path}: size changed.");
            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
            Assert.True(before.AtimeEpoch == after.AtimeEpoch, $"{path}: atime changed.");
        }
    }
}
