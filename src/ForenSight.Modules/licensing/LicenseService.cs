using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// The PUBLIC entry point to the licensing module (docs/gateways/licensing.md §7). The crypto, serial
/// readers, and DTOs stay <c>internal</c>; the CLI and the GUI drive the licence system exclusively
/// through this facade, so there is one licence code path shared by both (Planning.md §19), never a
/// divergent GUI reimplementation.
/// </summary>
public static class LicenseService
{
    // Every acquirer file name the signed manifest can pin. This is the COMPLETE set: AVML for
    // Linux/macOS (embedded), and ForenSight's own ForenRam for Windows (native/winram, sidecar).
    // Magnet DumpIt was the operator-provisioned Windows acquirer under Gateway #7 amendment 3;
    // ForenRam replaced it, and its binaries were removed from the sidecar entirely on 2026-09-13,
    // so no third-party Windows acquirer is reachable, pinnable or shipped. An acquirer that is not
    // pinned here is refused at exec time (fail-closed), never trusted.
    private static readonly string[] AcquirerBinaryNames =
        { "avml", "avml-aarch64", "forenram_x64.exe", "forenram_arm64.exe" };

    /// <summary>Build the launch-time gate for a licence file (or its absence). The returned
    /// <see cref="ILicenseGate.Decision"/> is Q7-authoritative: if it is not valid, the caller must
    /// refuse to run any module. Pass <paramref name="scanTargetPath"/> when a scan is about to run so
    /// the clock-rollback high-water-mark write refuses to land on the target disk (§3 A1 guard).</summary>
    public static async Task<ILicenseGate> CreateGateAsync(
        string? licensePath, FootprintLog footprint, CancellationToken ct, string? scanTargetPath = null) =>
        await LicenseGate.CreateAsync(licensePath, footprint, anchor: null, ct, serialReader: null, scanTargetPath);

    /// <summary>Gateway #10 (docs/gateways/content-search-index.md §6 Q7) licence-bound index key.
    /// Verifies the licence at <paramref name="licensePath"/> (signature + device binding + expiry +
    /// entitlement decrypt) and, ONLY if valid, returns the 32-byte AES key for the content-index
    /// envelope's stricter licence-bound mode. Returns a null key + the failure <see cref="LicenseDecision"/>
    /// otherwise — the caller must refuse. Used symmetrically on export (seal) and on re-open (decrypt);
    /// the same USB + licence reproduce the same key, so the index is unreadable elsewhere.</summary>
    public static async Task<(byte[]? Key, LicenseDecision Decision)> DeriveIndexKeyAsync(
        string? licensePath, FootprintLog footprint, CancellationToken ct)
    {
        var gate = await LicenseGate.CreateAsync(licensePath, footprint, anchor: null, ct);
        return (gate.Decision.IsValid ? gate.DeriveContentIndexKey() : null, gate.Decision);
    }

    /// <summary>Verify a detached Ed25519 signature made with the release key — the same key that signs
    /// licences and the acquirer manifest (ship plan §1.3). Used by `triage update apply` on a bundle
    /// manifest BEFORE a single byte of that bundle is trusted. Returns false, never throws, when the
    /// public key is not embedded or the signature does not verify.</summary>
    public static bool VerifyReleaseSignature(byte[] message, byte[] signature)
    {
        var publicKey = LicenseAnchor.Embedded()?.PublicKey;
        return publicKey is not null && Ed25519Signing.Verify(publicKey, message, signature);
    }

    /// <summary>Read the live tool-media controller serial and compute its salted fingerprint (for
    /// `license issue-dev` binding + a `license status` display when no licence is present). Returns the
    /// fingerprint hex (or null if unreadable) plus a provenance note.</summary>
    public static async Task<(string? Fingerprint, string Source, string? Note)> ReadFingerprintAsync(
        FootprintLog footprint, CancellationToken ct)
    {
        var serial = await DeviceFingerprint.ReadToolMediaSerialAsync(footprint, ct);
        return serial.Readable
            ? (DeviceFingerprint.Compute(serial.Serial!), serial.Source, serial.Note)
            : (null, serial.Source, serial.Note);
    }

    /// <summary>DEV/LAB provisioning: generate a dev keypair + sealed entitlement blob + signed acquirer
    /// manifest into <paramref name="outDir"/>, reading the acquirer binaries from
    /// <paramref name="acquirersDir"/> (whichever of <see cref="AcquirerBinaryNames"/> are present). The private bundle is
    /// written to <paramref name="outDir"/> and MUST be kept off-repo; the public artifacts are the ones
    /// embedded in the binary at §17.</summary>
    public static void KeygenDev(string outDir, string acquirersDir)
    {
        var acquirers = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        // Every vendored acquirer, per architecture. A name missing here is not a soft failure: the
        // manifest pins by FILE NAME, so an unlisted binary is refused at exec time (fail-closed).
        foreach (var name in AcquirerBinaryNames)
        {
            var path = Path.Combine(acquirersDir, name);
            if (File.Exists(path))
                acquirers[name] = File.ReadAllBytes(path);
        }
        DevProvisioning.GenerateToDirectory(outDir, acquirers);
    }

    /// <summary>
    /// DEV/LAB: re-sign ONLY the acquirer manifest, reusing the existing provisioning bundle's key.
    ///
    /// <see cref="KeygenDev"/> cannot do this job: it mints a NEW Ed25519 keypair, which would
    /// invalidate every licence ever issued under the old one. Adding or updating a vendored acquirer
    /// (a second architecture, a replacement for a blocklisted driver) changes only which digests are
    /// pinned, so only the manifest needs to change. Without this path the choice was "invalidate the
    /// field's licences" or "ship an acquirer the manifest refuses to exec".
    ///
    /// Writes <c>forensight-acquirers.manifest</c> and <c>.sig</c> into <paramref name="outDir"/>.
    /// Returns the acquirer names that were pinned, for the operator to eyeball.
    /// </summary>
    public static IReadOnlyList<string> ResignAcquirerManifest(string bundlePath, string acquirersDir, string outDir)
    {
        var acquirers = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var name in AcquirerBinaryNames)
        {
            var path = Path.Combine(acquirersDir, name);
            if (File.Exists(path))
                acquirers[name] = File.ReadAllBytes(path);
        }

        var bundle = DevProvisioning.LoadBundle(bundlePath);
        var (json, sig) = AcquirerManifest.Build(acquirers, Convert.FromBase64String(bundle.SeedB64));
        Directory.CreateDirectory(outDir);
        File.WriteAllText(Path.Combine(outDir, AcquirerManifest.ManifestResourceName_Bare), json);
        File.WriteAllBytes(Path.Combine(outDir, AcquirerManifest.SignatureResourceName_Bare), sig);
        return acquirers.Keys.ToList();
    }

    /// <summary>
    /// DEV/LAB: re-seal ONLY the entitlements table, reusing the existing provisioning bundle's
    /// content key. Same rationale as <see cref="ResignAcquirerManifest"/>: <see cref="KeygenDev"/>
    /// mints a NEW Ed25519 keypair and would invalidate every licence ever issued under the old one, so
    /// a module tier-placement change (editing <see cref="DevProvisioning.DefaultTable"/>) needs its own
    /// narrower path. Writes <c>entitlements.bin</c> into <paramref name="outDir"/>.
    /// </summary>
    public static void ResealEntitlementsDev(string bundlePath, string outDir) =>
        DevProvisioning.ResealEntitlements(DevProvisioning.LoadBundle(bundlePath), outDir);

    /// <summary>DEV/LAB provisioning: mint a signed licence bound to THIS host's live tool-media
    /// fingerprint. Returns the licence JSON, or null if the serial is unreadable (Q5 — cannot bind).</summary>
    public static async Task<string?> IssueDevAsync(
        string bundlePath, string tier, bool leVerified, string licensee, int validityDays,
        FootprintLog footprint, CancellationToken ct)
    {
        var serial = await DeviceFingerprint.ReadToolMediaSerialAsync(footprint, ct);
        if (!serial.Readable)
            return null;
        var bundle = DevProvisioning.LoadBundle(bundlePath);
        return DevProvisioning.IssueLicense(
            bundle, tier, leVerified, licensee, validityDays,
            DeviceFingerprint.Compute(serial.Serial!), DeviceFingerprint.ComputeBytes(serial.Serial!));
    }
}
