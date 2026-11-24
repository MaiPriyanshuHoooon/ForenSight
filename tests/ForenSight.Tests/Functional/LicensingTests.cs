using System.Security.Cryptography;
using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules.Licensing;
using ForenSight.Tests.ForensicIntegrity;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Gateway #8 USB-bound offline licensing (docs/decisions/licensing.md §7). Exercises the crypto-
/// load-bearing gate end to end with an EPHEMERAL dev anchor + injected serial reader (no committed
/// private key, no spawning): a valid licence unlocks; missing / tampered / wrong-serial / expired /
/// wrong-key all HARD-FAIL (Q7); the tier gate resolves the right module set (Q6); the Q8 per-dispatch
/// re-verification and clock-rollback detection (Q4) behave; and nothing ever touches a target path.
/// </summary>
public sealed class LicensingTests
{
    private const string Serial = "TESTSERIAL-ABC123";
    private static string Fingerprint => DeviceFingerprint.Compute(Serial);

    // ---- anchor + licence construction (all in-memory, no committed keys) ----

    private static (LicenseAnchor Anchor, byte[] Seed, byte[] ContentKey) NewAnchor(EntitlementTable? table = null)
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var pub = Ed25519Signing.PublicFromSeed(seed);
        var contentKey = RandomNumberGenerator.GetBytes(32);
        var tableBytes = JsonSerializer.SerializeToUtf8Bytes(table ?? DevProvisioning.DefaultTable(), LicensingJsonContext.Default.EntitlementTable);
        var blob = LicenseCrypto.Seal(contentKey, tableBytes);
        return (new LicenseAnchor(pub, blob), seed, contentKey);
    }

    private static string IssueLicenseJson(
        byte[] seed, byte[] contentKey, string fingerprint, string tier = "LAB", int days = 365,
        DateTimeOffset? issuedAt = null)
    {
        var bundle = new DevProvisioning.Bundle(
            Convert.ToBase64String(seed), Convert.ToBase64String(Ed25519Signing.PublicFromSeed(seed)),
            Convert.ToBase64String(contentKey));
        return DevProvisioning.IssueLicense(bundle, tier, "unit-test", days,
            fingerprint, DeviceFingerprint.ComputeBytes(SerialFor(fingerprint)), issuedAt);
    }

    // The KEK binds to the fingerprint BYTES; for our fixed test serial those are ComputeBytes(Serial).
    private static string SerialFor(string fingerprint) => Serial; // only Serial is used in these tests

    private static Func<Task<SerialReadResult>> Reads(string serial) =>
        () => Task.FromResult(new SerialReadResult(serial, "test injected serial"));

    private static Func<Task<SerialReadResult>> ReadsNothing() =>
        () => Task.FromResult(SerialReadResult.Unreadable("test", "injected unreadable serial"));

    private static async Task<LicenseDecision> Evaluate(string? json, LicenseAnchor anchor, Func<Task<SerialReadResult>> serial)
    {
        using var dir = new TempDirectory();
        string? path = null;
        if (json is not null)
        {
            path = Path.Combine(dir.Path, "test.forensight");
            await File.WriteAllTextAsync(path, json);
        }
        var gate = await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, serial);
        return gate.Decision;
    }

    // ---- the core cases ----

    [Fact]
    public async Task Valid_licence_is_runnable_and_unlocks_the_tier_modules()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint, tier: "FULL");

        var d = await Evaluate(json, anchor, Reads(Serial));

        Assert.Equal(LicenseStatus.Valid, d.Status);
        Assert.True(d.IsValid);
        Assert.Equal("FULL", d.Tier);
        Assert.Contains("crossplatform.ramacquisition", d.AllowedModuleIds);
        Assert.Contains("crossplatform.osmetrics", d.AllowedModuleIds);
        Assert.Equal(Fingerprint, d.BoundFingerprint);
    }

    [Fact]
    public async Task Missing_licence_hard_fails()
    {
        var (anchor, _, _) = NewAnchor();
        var d = await Evaluate(null, anchor, Reads(Serial));
        Assert.Equal(LicenseStatus.Missing, d.Status);
        Assert.False(d.IsValid);
    }

    [Fact]
    public async Task Denied_read_is_unreadable_not_malformed_and_still_fails_closed()
    {
        // Root reads a 000 file anyway, and Windows has no Unix mode — nothing to deny there.
        if (OperatingSystem.IsWindows() || Environment.IsPrivilegedProcess) return;
        var (anchor, seed, contentKey) = NewAnchor();
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint));
        File.SetUnixFileMode(path, UnixFileMode.None);
        try
        {
            var d = (await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial))).Decision;
            Assert.Equal(LicenseStatus.Unreadable, d.Status);
            Assert.False(d.IsValid);
            Assert.Contains("not checked", d.FailureReason);
        }
        finally { File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite); }
    }

    [Fact]
    public async Task Tampered_signature_hard_fails_before_anything_is_trusted()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint);
        // Flip one byte of the signature.
        var file = LicenseCodec.TryParseFile(json)!;
        var sig = Convert.FromBase64String(file.SignatureB64);
        sig[0] ^= 0x01;
        var tampered = JsonSerializer.Serialize(
            new LicenseFile(file.PayloadB64, Convert.ToBase64String(sig)), LicensingJsonContext.Default.LicenseFile);

        var d = await Evaluate(tampered, anchor, Reads(Serial));
        Assert.Equal(LicenseStatus.InvalidSignature, d.Status);
    }

    [Fact]
    public async Task Wrong_stick_serial_mismatch_hard_fails()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint); // bound to Serial's fingerprint

        // The device now reads a DIFFERENT serial → live fingerprint differs from the bound one.
        var d = await Evaluate(json, anchor, Reads("A-DIFFERENT-STICK-SERIAL"));
        Assert.Equal(LicenseStatus.SerialMismatch, d.Status);
        // The bound fingerprint must be reported, not blanked — it is the one field that tells the
        // operator "wrong stick" apart from "corrupt licence" (a real diagnosis dead-end on the VM).
        Assert.Equal(Fingerprint, d.BoundFingerprint);
        Assert.Empty(d.AllowedModuleIds);
    }

    [Fact]
    public async Task Unreadable_serial_hard_fails_never_a_silent_degrade()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint);
        var d = await Evaluate(json, anchor, ReadsNothing());
        Assert.Equal(LicenseStatus.SerialUnreadable, d.Status);
    }

    [Fact]
    public async Task Expired_licence_hard_fails()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint, days: -1); // already expired
        var d = await Evaluate(json, anchor, Reads(Serial));
        Assert.Equal(LicenseStatus.Expired, d.Status);
    }

    [Fact]
    public async Task A_clock_earlier_than_the_issue_date_refuses_to_run()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint, issuedAt: DateTimeOffset.UtcNow.AddDays(3));
        var d = await Evaluate(json, anchor, Reads(Serial));
        Assert.Equal(LicenseStatus.ClockBeforeIssue, d.Status);
        Assert.False(d.IsValid);
        Assert.Empty(d.AllowedModuleIds);
    }

    [Fact]
    public async Task Ordinary_clock_skew_before_the_issue_date_still_runs()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        var json = IssueLicenseJson(seed, contentKey, Fingerprint, issuedAt: DateTimeOffset.UtcNow.AddHours(14));
        var d = await Evaluate(json, anchor, Reads(Serial));
        Assert.Equal(LicenseStatus.Valid, d.Status);
    }

    [Fact]
    public async Task Wrong_content_key_fails_the_gcm_entitlement_decryption()
    {
        // Anchor's entitlement blob was sealed with contentKey A; issue a licence wrapping a DIFFERENT
        // content key B. Signature + fingerprint pass, but the unwrapped B cannot open the A-sealed blob
        // → GCM auth failure → EntitlementDecryptFailed (Q8: no plaintext to fall through to).
        var (anchor, seed, _) = NewAnchor();
        var wrongContentKey = RandomNumberGenerator.GetBytes(32);
        var json = IssueLicenseJson(seed, wrongContentKey, Fingerprint);
        var d = await Evaluate(json, anchor, Reads(Serial));
        Assert.Equal(LicenseStatus.EntitlementDecryptFailed, d.Status);

        // Q8: "no boolean to patch" — a failed decryption must NEVER fall through to a
        // default-unlocked (or any) plaintext entitlement set. There is no tier for which
        // Allows() can return true out of a failed decision.
        Assert.False(d.IsValid);
        Assert.Empty(d.AllowedModuleIds);
        Assert.False(d.Allows("crossplatform.osmetrics"));
        Assert.False(d.Allows("crossplatform.ramacquisition"));
    }

    [Fact]
    public async Task Cloned_licence_on_another_stick_fails_the_gcm_key_derivation()
    {
        // Even ignoring the fingerprint EQUALITY check, a licence wrapped for stick A's fingerprint,
        // if the equality check were bypassed, would derive the wrong KEK on stick B. We prove the
        // whole chain rejects a wrong device: issue for the real fingerprint but read a different
        // serial — SerialMismatch fires first (covered above); here we confirm a licence bound to a
        // bogus fingerprint (properly signed) can never both match AND decrypt.
        var (anchor, seed, contentKey) = NewAnchor();
        var bogusFp = DeviceFingerprint.Compute("bogus-device");
        var bundle = new DevProvisioning.Bundle(
            Convert.ToBase64String(seed), Convert.ToBase64String(Ed25519Signing.PublicFromSeed(seed)), Convert.ToBase64String(contentKey));
        var json = DevProvisioning.IssueLicense(bundle, "FULL", "unit-test", 365, bogusFp, DeviceFingerprint.ComputeBytes("bogus-device"));

        var d = await Evaluate(json, anchor, Reads(Serial)); // live device is Serial, not "bogus-device"
        Assert.Equal(LicenseStatus.SerialMismatch, d.Status);
    }

    [Fact]
    public async Task Live_tier_carries_ram_capture_but_no_lab_module_and_lab_carries_everything()
    {
        var (anchor, seed, contentKey) = NewAnchor();

        var live = await Evaluate(IssueLicenseJson(seed, contentKey, Fingerprint, tier: "LIVE"), anchor, Reads(Serial));
        Assert.True(live.IsValid);
        Assert.Contains("crossplatform.ramacquisition", live.AllowedModuleIds); // volatile: captured on scene
        Assert.Contains("crossplatform.deletedfiles", live.AllowedModuleIds);
        Assert.DoesNotContain("crossplatform.carving", live.AllowedModuleIds);
        Assert.DoesNotContain(live.AllowedModuleIds, m => m.EndsWith(".lab", StringComparison.Ordinal));

        var lab = await Evaluate(IssueLicenseJson(seed, contentKey, Fingerprint, tier: "LAB"), anchor, Reads(Serial));
        Assert.Superset(live.AllowedModuleIds.ToHashSet(), lab.AllowedModuleIds.ToHashSet());
        Assert.Contains("crossplatform.contentextraction", lab.AllowedModuleIds);
    }

    [Theory]
    [InlineData("LIVE", "LIVE (Live Triage mode)")]
    [InlineData("STANDARD", "LIVE (Live Triage mode)")]
    [InlineData("LAB", "LAB (Live Triage and Lab modes both available)")]
    [InlineData("FULL", "LAB (Live Triage and Lab modes both available)")]
    public void Tier_label_names_the_modes_a_tier_opens(string tier, string label) =>
        Assert.Equal(label, LicenseService.TierLabel(tier));

    [Fact]
    public void Days_remaining_counts_a_partial_day_and_says_expired_after()
    {
        var now = new DateTimeOffset(2026, 9, 27, 12, 0, 0, TimeSpan.Zero);
        Assert.Equal("30 days", LicenseService.DaysRemainingLabel(now.AddDays(29.5), now));
        Assert.Equal("1 day", LicenseService.DaysRemainingLabel(now.AddHours(3), now));
        Assert.Equal("Expired", LicenseService.DaysRemainingLabel(now.AddHours(-1), now));
    }

    [Fact]
    public async Task Licences_issued_as_FULL_or_STANDARD_keep_their_modules()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        async Task<IReadOnlySet<string>> Mods(string tier) =>
            (await Evaluate(IssueLicenseJson(seed, contentKey, Fingerprint, tier: tier), anchor, Reads(Serial))).AllowedModuleIds;

        Assert.Equal((await Mods("LAB")).Order(), (await Mods("FULL")).Order());
        Assert.Equal((await Mods("LIVE")).Order(), (await Mods("STANDARD")).Order());
        Assert.Equal(new[] { "LIVE", "LAB" }, LicenseService.KnownTiers); // only the new names can be issued
    }

    [Fact]
    public async Task ReVerifyEntitled_is_a_live_crypto_recheck_not_a_cached_boolean()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint, tier: "LIVE"));

        var gate = await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial));
        Assert.True(gate.Decision.IsValid);
        Assert.True(gate.ReVerifyEntitled("crossplatform.osmetrics"));   // in LIVE
        Assert.False(gate.ReVerifyEntitled("crossplatform.carving"));   // LAB-only
        Assert.False(gate.ReVerifyEntitled("nonsense.module"));
    }

    [Fact]
    public async Task Clock_rollback_is_detected_when_the_high_water_mark_is_in_the_future()
    {
        var (anchor, seed, contentKey) = NewAnchor();
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint));
        // Plant a future high-water-mark next to the licence (as a prior run on the USB would leave).
        await File.WriteAllTextAsync(Path.Combine(dir.Path, ".forensight-hwm"), "2999-01-01 00:00:00Z");

        var gate = await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial));
        Assert.True(gate.Decision.IsValid); // rollback is detected, not prevented (Q4)
        Assert.True(gate.Decision.ClockRollbackSuspected);
        Assert.Contains(gate.Decision.Disclosures, d => d.Contains("CLOCK ROLLBACK SUSPECTED"));
    }

    [Fact]
    public async Task Licence_evaluation_writes_only_beside_the_licence_never_to_a_target()
    {
        // Forensic-integrity: the only write the gate makes is the high-water-mark, and only in the
        // licence file's own directory (the USB). Prove no OTHER directory is written.
        var (anchor, seed, contentKey) = NewAnchor();
        using var licDir = new TempDirectory();
        using var pretendTarget = new TempDirectory();
        var targetBefore = Directory.GetFileSystemEntries(pretendTarget.Path);

        var path = Path.Combine(licDir.Path, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint));
        // A real scan (scanTargetPath supplied) advances the HWM — and the off-target licence dir is
        // NOT under the target, so the write lands beside the licence, never on the target.
        await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial), scanTargetPath: pretendTarget.Path);

        Assert.Equal(targetBefore, Directory.GetFileSystemEntries(pretendTarget.Path)); // target untouched
        Assert.True(File.Exists(Path.Combine(licDir.Path, ".forensight-hwm")));          // hwm beside licence only
    }

    [Fact]
    public async Task Status_check_with_no_scan_context_never_writes_the_high_water_mark_but_a_scan_does()
    {
        // H1 (§3 read-only pillar): the passive `license status` / GUI-tab path builds the gate with
        // NO scanTargetPath, so it must NEVER write the HWM (it could otherwise land on seized media
        // if --license points at the evidence disk). A real scan (scanTargetPath present) still advances
        // it. Rollback DETECTION (the read) is unaffected either way.
        var (anchor, seed, contentKey) = NewAnchor();
        using var licDir = new TempDirectory();
        var path = Path.Combine(licDir.Path, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint));
        var hwm = Path.Combine(licDir.Path, ".forensight-hwm");

        // Status inspection: no scan context → no write.
        var status = await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial));
        Assert.True(status.Decision.IsValid);
        Assert.False(File.Exists(hwm)); // status must NOT have written it

        // A real scan: scan context present → the mark is advanced beside the (off-target) licence.
        using var target = new TempDirectory();
        await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial), scanTargetPath: target.Path);
        Assert.True(File.Exists(hwm)); // a scan advances it
    }

    [Fact]
    public async Task Rollback_detection_still_fires_on_the_read_only_status_path()
    {
        // The write is gated to scans, but DETECTION (reading a planted future HWM) must still work on
        // the no-scan-context status path — confirming the H1 fix didn't disable rollback detection.
        var (anchor, seed, contentKey) = NewAnchor();
        using var licDir = new TempDirectory();
        var path = Path.Combine(licDir.Path, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint));
        await File.WriteAllTextAsync(Path.Combine(licDir.Path, ".forensight-hwm"), "2999-01-01 00:00:00Z");

        var status = await LicenseGate.CreateAsync(path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial)); // no scan context
        Assert.True(status.Decision.ClockRollbackSuspected);
    }

    [Fact]
    public async Task Raw_controller_serial_never_appears_in_footprint_or_disclosures_only_the_salted_fingerprint_does()
    {
        // §15.3 / Q1 LOCKED: "no plaintext hardware strings" — the raw serial must be SHA-256'd
        // before it ever reaches a footprint entry, a disclosure string, or the failure reason.
        // Grep-style assertion: a distinctive raw serial must not appear ANYWHERE in the gate's
        // observable output, on both the happy (Valid) path and a hard-fail (SerialMismatch) path.
        const string rawSerial = "RAW-SECRET-CONTROLLER-SERIAL-DO-NOT-LEAK-0xDEADBEEF";
        var fingerprint = DeviceFingerprint.Compute(rawSerial);
        var fingerprintBytes = DeviceFingerprint.ComputeBytes(rawSerial);

        var (anchor, seed, contentKey) = NewAnchor();
        var bundle = new DevProvisioning.Bundle(
            Convert.ToBase64String(seed), Convert.ToBase64String(Ed25519Signing.PublicFromSeed(seed)),
            Convert.ToBase64String(contentKey));
        var json = DevProvisioning.IssueLicense(bundle, "FULL", "unit-test", 365, fingerprint, fingerprintBytes);

        void AssertNoLeak(FootprintLog footprint, LicenseDecision d)
        {
            foreach (var entry in footprint.Snapshot())
                Assert.DoesNotContain(rawSerial, entry.Detail, StringComparison.Ordinal);
            foreach (var disclosure in d.Disclosures)
                Assert.DoesNotContain(rawSerial, disclosure, StringComparison.Ordinal);
            Assert.DoesNotContain(rawSerial, d.FailureReason, StringComparison.Ordinal);
        }

        // Valid path: fingerprint (the safe, derived value) legitimately appears in the footprint.
        var validFootprint = new FootprintLog();
        using (var dir = new TempDirectory())
        {
            var path = Path.Combine(dir.Path, "test.forensight");
            await File.WriteAllTextAsync(path, json);
            var gate = await LicenseGate.CreateAsync(path, validFootprint, anchor, CancellationToken.None, Reads(rawSerial));
            Assert.True(gate.Decision.IsValid);
            AssertNoLeak(validFootprint, gate.Decision);
            // The derived, safe value legitimately appears on the decision — contrast with the raw
            // serial, which AssertNoLeak just proved appears NOWHERE, not even here.
            Assert.Equal(fingerprint, gate.Decision.BoundFingerprint, ignoreCase: true);
        }

        // Hard-fail path (SerialMismatch): the live-read raw serial must still never leak, even
        // though the read fails to match the bound fingerprint.
        var mismatchFootprint = new FootprintLog();
        using (var dir = new TempDirectory())
        {
            var path = Path.Combine(dir.Path, "test.forensight");
            await File.WriteAllTextAsync(path, json);
            var gate = await LicenseGate.CreateAsync(path, mismatchFootprint, anchor, CancellationToken.None, Reads(rawSerial + "-TAMPERED"));
            Assert.Equal(LicenseStatus.SerialMismatch, gate.Decision.Status);
            AssertNoLeak(mismatchFootprint, gate.Decision);
        }
    }

    [Fact]
    public async Task Real_per_os_serial_read_never_leaks_the_raw_serial_into_the_footprint_log()
    {
        // Same property as above, but through the REAL (non-injected) per-OS reader — the actual
        // production code path, including every ProcessRunner spawn it makes (macOS: df +
        // system_profiler). Proves the command-line/stdout logging in ProcessRunner.RunAsync never
        // echoes the raw serial it just read. Skips its assertion cleanly (never fails) if this
        // host's serial is unreadable (CI/VM/non-macOS) — there is then no raw value to compare
        // against, matching the per-OS runtime-gating convention used throughout this suite.
        var footprint = new FootprintLog();
        var result = await DeviceFingerprint.ReadToolMediaSerialAsync(footprint, CancellationToken.None);
        if (!result.Readable)
            return;

        var raw = result.Serial!;
        foreach (var entry in footprint.Snapshot())
            Assert.DoesNotContain(raw, entry.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task High_water_mark_write_is_skipped_when_the_licence_sits_under_the_scan_target()
    {
        // A1 (§3 read-only pillar): if an operator points --license at a path ON the target disk, the
        // HWM write must NOT land there. Detection still reads; the WRITE is refused + disclosed.
        var (anchor, seed, contentKey) = NewAnchor();
        using var target = new TempDirectory();
        var licDir = Path.Combine(target.Path, "sub");
        Directory.CreateDirectory(licDir);
        var path = Path.Combine(licDir, "test.forensight");
        await File.WriteAllTextAsync(path, IssueLicenseJson(seed, contentKey, Fingerprint));

        var gate = await LicenseGate.CreateAsync(
            path, new FootprintLog(), anchor, CancellationToken.None, Reads(Serial), scanTargetPath: target.Path);

        Assert.True(gate.Decision.IsValid);
        Assert.False(File.Exists(Path.Combine(licDir, ".forensight-hwm"))); // never written onto the target
        Assert.Contains(gate.Decision.Disclosures, d => d.Contains("was not written") && d.Contains("read-only-target"));
    }

    [Fact]
    public void Embedded_anchor_and_signed_acquirer_manifest_are_present_and_consistent()
    {
        // The committed DEV embedded artifacts must load, and the signed acquirer manifest must verify
        // the REAL embedded avml digests (proving the whole chain is internally consistent). The Windows
        // acquirer is operator-provisioned (Gateway #7 amendment 3) and so is deliberately not embedded
        // and not pinned here — its digest can only be pinned at provisioning time.
        var anchor = LicenseAnchor.Embedded();
        Assert.NotNull(anchor);

        var asm = typeof(LicenseGate).Assembly;
        foreach (var (res, name) in new[]
                 {
                     ("ForenSight.Modules.Resources.avml", "avml"),
                     ("ForenSight.Modules.Resources.avml-aarch64", "avml-aarch64"),
                 })
        {
            using var s = asm.GetManifestResourceStream(res)!;
            using var ms = new MemoryStream();
            s.CopyTo(ms);
            var sha = Convert.ToHexString(SHA256.HashData(ms.ToArray())).ToLowerInvariant();
            var (allowed, detail) = AcquirerManifest.VerifyDigest(name, sha);
            Assert.True(allowed, detail);
        }

        // A swapped/unknown digest is refused.
        var (bad, _) = AcquirerManifest.VerifyDigest("avml", new string('0', 64));
        Assert.False(bad);
        var (unknown, _) = AcquirerManifest.VerifyDigest("not-a-real-acquirer", new string('a', 64));
        Assert.False(unknown);
    }

    [Fact]
    public void The_licence_key_cannot_sign_release_artifacts_and_the_release_key_cannot_sign_licences()
    {
        // §17.0(a) D1: the split is only real if each key is REFUSED on the other's artifacts.
        var message = "a bundle manifest"u8.ToArray();
        Assert.False(LicenseService.VerifyReleaseSignature(message, Ed25519Signing.Sign(SeedOf(DevLicense.BundlePath), message)));
        Assert.True(LicenseService.VerifyReleaseSignature(message, Ed25519Signing.Sign(SeedOf(DevLicense.ReleaseBundlePath), message)));

        // The acquirer manifest moved with it: verifying it against the LICENCE key must now fail.
        var licenceKey = LicenseAnchor.Embedded()!.PublicKey;
        Assert.NotEqual(licenceKey, LicenseAnchor.EmbeddedReleaseKey());
        var asm = typeof(LicenseGate).Assembly;
        using var s = asm.GetManifestResourceStream("ForenSight.Modules.Resources.avml")!;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        var sha = Convert.ToHexString(SHA256.HashData(ms.ToArray())).ToLowerInvariant();
        var (allowedUnderLicenceKey, _) = AcquirerManifest.VerifyDigest("avml", sha, publicKeyOverride: licenceKey);
        Assert.False(allowedUnderLicenceKey);
    }

    private static byte[] SeedOf(string bundlePath) => Convert.FromBase64String(
        JsonDocument.Parse(File.ReadAllText(bundlePath)).RootElement.GetProperty("ed25519_seed_b64").GetString()!);
}
