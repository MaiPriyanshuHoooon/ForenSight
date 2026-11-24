using ForenSight.Core;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// The PUBLIC entry point to the licensing module (docs/decisions/licensing.md §7). The crypto, serial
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
    // The PDF page render helper + its pdfium (Gateway #16 §A.1) are pinned by their sidecar-relative path, one slot per shipped RID.
    private static readonly string[] AcquirerBinaryNames =
    {
        "avml", "avml-aarch64", "forenram_x64.exe", "forenram_arm64.exe",
        "pdf-render/macos-arm64/pdf-render", "pdf-render/macos-arm64/libpdfium.dylib",
        "pdf-render/macos-x64/pdf-render", "pdf-render/macos-x64/libpdfium.dylib",
        "pdf-render/linux-x64/pdf-render", "pdf-render/linux-x64/libpdfium.so",
        "pdf-render/windows-x64/pdf-render.exe", "pdf-render/windows-x64/pdfium.dll",
    };

    /// <summary>Start reading the tool medium's serial in the background so a scan's gate does not wait on it.</summary>
    public static void PrewarmMediumRead() => DeviceFingerprint.Prewarm();

    /// <summary>Build the launch-time gate for a licence file (or its absence). The returned
    /// <see cref="ILicenseGate.Decision"/> is Q7-authoritative: if it is not valid, the caller must
    /// refuse to run any module. Pass <paramref name="scanTargetPath"/> when a scan is about to run so
    /// the clock-rollback high-water-mark write refuses to land on the target disk (§3 A1 guard).</summary>
    public static async Task<ILicenseGate> CreateGateAsync(
        string? licensePath, FootprintLog footprint, CancellationToken ct, string? scanTargetPath = null) =>
        await LicenseGate.CreateAsync(licensePath, footprint, anchor: null, ct, serialReader: null, scanTargetPath);

    /// <summary>Gateway #10 (docs/decisions/content-search-index.md §6 Q7) licence-bound index key.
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

    /// <summary>Verify a detached Ed25519 signature made with the RELEASE key — a key distinct from the
    /// licence key since §17.0(a), shared only with the acquirer manifest (ship plan §1.3). Used by
    /// `triage update apply` on a bundle manifest BEFORE a single byte of that bundle is trusted.
    /// Returns false, never throws, when the public key is not embedded or the signature does not verify.</summary>
    public static bool VerifyReleaseSignature(byte[] message, byte[] signature)
    {
        var publicKey = LicenseAnchor.EmbeddedReleaseKey();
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
    /// <paramref name="bundlePath"/> is the RELEASE bundle since §17.0(a), not the licence bundle.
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

    /// <summary>What this host's tool medium is, for the customer side of the licence round trip
    /// (ship plan §2.2 L1). <paramref name="Fingerprint"/> null ⇒ the controller serial is unreadable and
    /// NO request may be written: substituting another disk's serial is the defect that shipped twice
    /// (§2.1a). <paramref name="Medium"/> is descriptive only and may be null.</summary>
    public sealed record MediumIdentity(string? Fingerprint, string? Medium, string Source, string? Note);

    /// <summary>A validated licence request as the vendor sees it (ship plan §2.2 L2). Carries no
    /// authority: tier, expiry and the LE flag are the vendor's CLI flags, never these fields.</summary>
    public sealed record LicenseRequestView(
        string Fingerprint, string Medium, string HostOs, string ToolVersion, DateTimeOffset RequestedUtc);

    /// <summary>Feature tiers a licence may be issued at — read back from the sealed entitlement table
    /// rather than a second hardcoded list that could drift out of step with it.</summary>
    public static IReadOnlyCollection<string> KnownTiers => DevProvisioning.IssuableTiers;

    /// <summary>The tier in plain words; retired FULL / STANDARD read as the tier they alias.</summary>
    public static string TierLabel(string? tier) => tier?.ToUpperInvariant() switch
    {
        null or "" => "—",
        "LIVE" or "STANDARD" => "LIVE (Live Triage mode)",
        "LAB" or "FULL" => "LAB (Live Triage and Lab modes both available)",
        var other => other,
    };

    /// <summary>Whole days left before expiry, counted up so the last partial day still reads as 1.</summary>
    public static string DaysRemainingLabel(DateTimeOffset? expiryUtc, DateTimeOffset now)
    {
        if (expiryUtc is null)
            return "—";
        var days = (int)Math.Ceiling((expiryUtc.Value - now).TotalDays);
        return days switch
        {
            > 1 => $"{days} days",
            1 => "1 day",
            _ => "Expired",
        };
    }

    /// <summary>L1: identify the medium the running binary sits on — the one a licence would bind to.
    /// Read-only device query; writes nothing.</summary>
    public static async Task<MediumIdentity> ReadMediumAsync(FootprintLog footprint, CancellationToken ct)
    {
        var serial = await DeviceFingerprint.ReadToolMediaSerialAsync(footprint, ct);
        return new MediumIdentity(
            serial.Readable ? DeviceFingerprint.Compute(serial.Serial!) : null,
            serial.Medium, serial.Source, serial.Note);
    }

    /// <summary>L1: the request JSON for a medium whose fingerprint was read. Caller must have checked
    /// <see cref="MediumIdentity.Fingerprint"/> is non-null — there is no placeholder fingerprint.</summary>
    public static string BuildRequestJson(MediumIdentity medium, string hostOs, string toolVersion)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(medium.Fingerprint);
        // Trimmed here so a verbose OS banner cannot make a request our own issue command then rejects.
        return LicenseRequestCodec.Write(new LicenseRequestFile(
            LicenseRequestCodec.Schema, medium.Fingerprint,
            LicenseRequestCodec.Fit(medium.Medium ?? "not reported by this device"),
            LicenseRequestCodec.Fit(hostOs), LicenseRequestCodec.Fit(toolVersion), DateTimeOffset.UtcNow));
    }

    /// <summary>L2: parse and validate an UNTRUSTED request file received from a customer. Returns the
    /// request, or null plus the reason — never a coerced one.</summary>
    public static (LicenseRequestView? Request, string? Error) ParseRequest(string json)
    {
        var (r, error) = LicenseRequestCodec.TryParse(json);
        return r is null
            ? (null, error)
            : (new LicenseRequestView(r.Fingerprint, r.Medium, r.HostOs, r.ToolVersion, r.RequestedUtc), null);
    }

    /// <summary>L2: mint a signed licence bound to a fingerprint that came from a REQUEST FILE rather
    /// than this host. Identical signing path to <see cref="IssueDevAsync"/>; only the source of the
    /// fingerprint differs. Rejects a fingerprint that is not 64 lowercase hex, so a malformed value
    /// can never reach the payload.</summary>
    public static string IssueForFingerprint(
        string bundlePath, string fingerprint, string tier, string licensee, int validityDays)
    {
        if (!LicenseRequestCodec.IsFingerprint(fingerprint))
            throw new ArgumentException("fingerprint must be 64 lowercase hex characters", nameof(fingerprint));
        var bundle = DevProvisioning.LoadBundle(bundlePath);
        return DevProvisioning.IssueLicense(
            bundle, tier, licensee, validityDays, fingerprint, Convert.FromHexString(fingerprint));
    }

    /// <summary>L3: append one row to the vendor's append-only issuance ledger.</summary>
    public static void AppendLedger(
        string ledgerPath, string licensee, string tier, string fingerprint,
        string medium, DateTimeOffset expiryUtc, string toolVersion) =>
        IssuanceLedger.Append(ledgerPath, DateTimeOffset.UtcNow, licensee, tier,
            fingerprint, medium, expiryUtc, toolVersion);

    /// <summary>The ledger that sits beside an output licence when the operator names no other.</summary>
    public static string DefaultLedgerPathFor(string licenseOutputPath) =>
        Path.Combine(
            Path.GetDirectoryName(Path.GetFullPath(licenseOutputPath)) ?? ".", IssuanceLedger.DefaultFileName);

    /// <summary>DEV/LAB provisioning: mint a signed licence bound to THIS host's live tool-media
    /// fingerprint. Returns the licence JSON, or null if the serial is unreadable (Q5 — cannot bind).</summary>
    public static async Task<string?> IssueDevAsync(
        string bundlePath, string tier, string licensee, int validityDays,
        FootprintLog footprint, CancellationToken ct)
    {
        var serial = await DeviceFingerprint.ReadToolMediaSerialAsync(footprint, ct);
        if (!serial.Readable)
            return null;
        var bundle = DevProvisioning.LoadBundle(bundlePath);
        return DevProvisioning.IssueLicense(
            bundle, tier, licensee, validityDays,
            DeviceFingerprint.Compute(serial.Serial!), DeviceFingerprint.ComputeBytes(serial.Serial!));
    }
}
