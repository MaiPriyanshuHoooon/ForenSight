using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Licensing;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Wires the §15 licence gate INTO <see cref="ScanRunner"/> itself (docs/gateways/licensing.md §7
/// Q7/Q8) — <see cref="LicensingTests"/> covers <see cref="LicenseGate.CreateAsync"/> in isolation,
/// this file proves the two guarantees ScanRunner is supposed to add on top: (1) an invalid gate is
/// a hard stop BEFORE anything is written under --output (Q7 defence-in-depth, second site to the
/// CLI's own launch-time refusal), and (2) the per-dispatch <see cref="ILicenseGate.ReVerifyEntitled"/>
/// re-check actually blocks a non-entitled module mid-run — not merely at one launch-time boolean —
/// while letting an entitled sibling collector run to completion in the SAME pass.
/// </summary>
public sealed class LicensingScanRunnerTests
{
    private const string Serial = "SCANRUNNER-TEST-SERIAL-7788";

    private static (LicenseAnchor Anchor, byte[] Seed, byte[] ContentKey) NewAnchor(EntitlementTable? table = null)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var pub = Ed25519Signing.PublicFromSeed(seed);
        var contentKey = RandomNumberGenerator.GetBytes(32);
        var tableBytes = JsonSerializer.SerializeToUtf8Bytes(table ?? DevProvisioning.DefaultTable(), LicensingJsonContext.Default.EntitlementTable);
        var blob = LicenseCrypto.Seal(contentKey, tableBytes);
        return (new LicenseAnchor(pub, blob), seed, contentKey);
    }

    private static async Task<ILicenseGate> IssueAndCreateGateAsync(
        byte[] seed, byte[] contentKey, LicenseAnchor anchor, string tier, string licenseDir)
    {
        var fingerprint = DeviceFingerprint.Compute(Serial);
        var bundle = new DevProvisioning.Bundle(
            Convert.ToBase64String(seed), Convert.ToBase64String(Ed25519Signing.PublicFromSeed(seed)),
            Convert.ToBase64String(contentKey));
        var json = DevProvisioning.IssueLicense(bundle, tier, leVerified: false, "unit-test", 365,
            fingerprint, DeviceFingerprint.ComputeBytes(Serial));
        var path = Path.Combine(licenseDir, "test.forensight");
        await File.WriteAllTextAsync(path, json);
        return await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None,
            () => Task.FromResult(new SerialReadResult(Serial, "test injected serial")));
    }

    [Fact]
    public async Task RunAsync_throws_before_writing_anything_under_output_when_the_gate_is_invalid()
    {
        var (anchor, _, _) = NewAnchor();
        using var scratch = new TempDirectory();

        // No licence file at all -> Missing -> IsValid == false.
        var gate = await LicenseGate.CreateAsync(
            Path.Combine(scratch.Path, "does-not-exist.forensight"), new FootprintLog(), anchor,
            CancellationToken.None, () => Task.FromResult(new SerialReadResult(Serial, "test injected serial")));
        Assert.False(gate.Decision.IsValid);

        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output"); // deliberately NOT pre-created
        Directory.CreateDirectory(target);

        var collector = new MarkerCollectorModule("crossplatform.osmetrics", "OS Artifacts");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => ScanRunner.RunAsync(
            collector, Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: gate));

        Assert.Contains("Missing", ex.Message);
        // Q7: the launch-time refusal happens before ScanRunner ever creates --output (§3 — the
        // only place it may write), so a rejected licence leaves NOTHING behind: no facts, no
        // footprint, no report.
        Assert.False(Directory.Exists(output));
    }

    [Fact]
    public async Task RunAsync_with_a_MISSING_gate_fails_closed_runs_no_module_and_writes_nothing()
    {
        // M2 root cause: a forgotten gate argument must NEVER mean "no enforcement". Passing null hard-
        // fails BEFORE any collector is invoked or --output is created — the fail-closed lock-in.
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);
        var collector = new MarkerCollectorModule("crossplatform.osmetrics", "OS Artifacts");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => ScanRunner.RunAsync(
            collector, Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None, licenseGate: null));

        Assert.Contains("fails", ex.Message); // "fails CLOSED"
        Assert.False(collector.WasInvoked);    // no module ran
        Assert.False(Directory.Exists(output)); // nothing written under --output
    }

    [Fact]
    public async Task RunAsync_with_the_explicit_unenforced_sentinel_runs_the_module()
    {
        // The deliberate opt-out sentinel is the ONLY way to run gate-less — proving the fail-closed
        // change didn't break the in-process harness path.
        using var scratch = new TempDirectory();
        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);
        var collector = new MarkerCollectorModule("crossplatform.osmetrics", "OS Artifacts");

        var result = await ScanRunner.RunAsync(
            collector, Array.Empty<IAnalyzerModule>(), target, output, labMode: false,
            new ProgressBroadcaster(), new FootprintLog(), CancellationToken.None,
            licenseGate: UnenforcedLicenseGate.Instance);

        Assert.True(collector.WasInvoked);
        Assert.Contains(result.Facts, f => f.ModuleId == "crossplatform.osmetrics");
    }

    [Fact]
    public async Task ReVerifyEntitled_blocks_a_non_entitled_module_mid_run_while_its_entitled_sibling_still_completes()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        using var scratch = new TempDirectory();
        var licenseDir = Path.Combine(scratch.Path, "license");
        Directory.CreateDirectory(licenseDir);

        // BASIC tier (DevProvisioning.DefaultTable): entitles crossplatform.osmetrics, NOT this
        // test's made-up module id — proves the Q8 per-dispatch crypto re-check, not just the Q6
        // registry-level pre-filter, is what stops it (ScanRunner is handed BOTH collectors
        // directly, bypassing any registry filtering, exactly as the CLI's explicit `--module a,b`
        // path does).
        var gate = await IssueAndCreateGateAsync(seed, contentKey, anchor, "BASIC", licenseDir);
        Assert.True(gate.Decision.IsValid);
        Assert.True(gate.ReVerifyEntitled("crossplatform.osmetrics"));
        Assert.False(gate.ReVerifyEntitled("test.not-entitled"));

        var target = Path.Combine(scratch.Path, "target");
        var output = Path.Combine(scratch.Path, "output");
        Directory.CreateDirectory(target);

        var entitled = new MarkerCollectorModule("crossplatform.osmetrics", "OS Artifacts");
        var notEntitled = new MarkerCollectorModule("test.not-entitled", "Not Entitled (test fixture)");
        var footprint = new FootprintLog();

        var result = await ScanRunner.RunAsync(
            new ICollectorModule[] { entitled, notEntitled }, Array.Empty<IAnalyzerModule>(),
            target, output, labMode: false, new ProgressBroadcaster(), footprint, CancellationToken.None,
            licenseGate: gate);

        // The entitled sibling ran to completion in the SAME pass — a non-entitled module being
        // skipped is not a whole-run abort.
        Assert.Contains(result.Metadata.ModulesRun, m => m.Id == "crossplatform.osmetrics");
        Assert.Contains(result.Facts, f => f.ModuleId == "crossplatform.osmetrics");

        // The non-entitled module never ran: no ModuleRun credit, no facts, and its CollectAsync
        // was never even invoked (proven separately below).
        Assert.DoesNotContain(result.Metadata.ModulesRun, m => m.Id == "test.not-entitled");
        Assert.DoesNotContain(result.Facts, f => f.ModuleId == "test.not-entitled");
        Assert.False(notEntitled.WasInvoked);
        Assert.True(entitled.WasInvoked);

        Assert.Contains(footprint.Snapshot(), e =>
            e.Detail.Contains("test.not-entitled") && e.Detail.Contains("not entitled"));

        // The run still completed normally and wrote a report (a skipped module degrades that one
        // module, not the whole scan).
        Assert.True(File.Exists(result.ReportPath));
    }

    private sealed class MarkerCollectorModule : ICollectorModule
    {
        public MarkerCollectorModule(string id, string displayName)
        {
            Id = id;
            DisplayName = displayName;
        }

        public string Id { get; }
        public string DisplayName { get; }
        public IReadOnlySet<HostOs> SupportedOs { get; } =
            new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

        public bool WasInvoked { get; private set; }

        public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
        {
            WasInvoked = true;
            return Task.FromResult<IReadOnlyList<Fact>>(new List<Fact>
            {
                new(Id, "Marker Fact", FactClassification.SystemContextMetric,
                    new Dictionary<string, string?> { ["marker"] = Id }),
            });
        }
    }
}
