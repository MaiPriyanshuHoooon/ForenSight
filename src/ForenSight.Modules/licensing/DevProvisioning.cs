using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// DEV / LAB provisioning tooling (docs/gateways/licensing.md §7 Q9, §17). This is the offline lab
/// signing-station role, reduced to a dev helper: generate an Ed25519 keypair + a random entitlement
/// content key, seal the tier→module table, and mint signed licences bound to a device fingerprint.
///
/// SECURITY: the private seed + content key produced here are the §17 lab secrets. This build commits
/// NO private key — the dev bundle is written to an operator-chosen dir (kept off-repo), and the
/// SHIPPING binary embeds only the PUBLIC key + the sealed (public-safe) entitlement blob. The real
/// keys are generated + kept on the offline signing station at §17.
/// </summary>
internal static class DevProvisioning
{
    /// <summary>The dev provisioning secret bundle (seed + content key + the plaintext table it sealed).</summary>
    internal sealed record Bundle(
        [property: JsonPropertyName("ed25519_seed_b64")] string SeedB64,
        [property: JsonPropertyName("ed25519_public_b64")] string PublicB64,
        [property: JsonPropertyName("content_key_b64")] string ContentKeyB64);

    // File names written by keygen-dev.
    public const string BundleFile = "dev-provisioning.json";      // PRIVATE — never commit / never ship
    // §17.0(a): the release seed lives in its OWN file so the two keys can be stored apart.
    public const string ReleaseBundleFile = "dev-release-provisioning.json";  // PRIVATE — never commit / never ship
    public const string PublicKeyFile = "license-pubkey.bin";      // embed in the binary (public, safe)
    public const string ReleasePublicKeyFile = "release-pubkey.bin";  // embed in the binary (public, safe)
    public const string EntitlementsFile = "entitlements.bin";     // embed in the binary (sealed, safe)
    public const string ManifestFile = AcquirerManifest.ManifestResourceName_Bare;      // acquirer manifest json
    public const string ManifestSigFile = AcquirerManifest.SignatureResourceName_Bare;  // its Ed25519 signature

    /// <summary>The default entitlement table: every shipped collector id, tiered. FULL unlocks all;
    /// le_only_modules is the latent LE-only gate authority (Q6) — it currently names nothing, but
    /// the registry gate is wired to read it.</summary>
    public static EntitlementTable DefaultTable()
    {
        var basic = new List<string> { "crossplatform.osmetrics", "crossplatform.filecategory" };
        var standard = new List<string>(basic)
            { "crossplatform.browser", "crossplatform.encryption", "crossplatform.liveioc",
              // crossplatform.deletedfiles (Gateway #11): trash/Recycle-Bin + NTFS $MFT deleted-entry
              // recovery — a core triage collector, same tier as Browser Artifacts.
              "crossplatform.deletedfiles",
              // windows.artifacts (Gateway #15 phase-1a): Prefetch/Amcache/Shimcache/USBSTOR/
              // MountedDevices/Run-keys — Live-tier per docs/gateways/filesystem-system-artifacts.md
              // §6 Q6 ("Live-tier artifacts are STANDARD"; the Lab-tier MFT/EVTX timeline parsers
              // will be FULL later, not built yet).
              "windows.artifacts",
              // windows.eventlogs (Gateway #20, APPROVED 2026-08-21): 8 curated channels + curated
              // event-ID set — the Live-tier counterpart to windows.artifacts, same STANDARD
              // placement (Q1: user-approved split, curated Live tier is on-scene-appropriate per the
              // gateway's own §3 cost measurement).
              "windows.eventlogs",
              // macos.artifacts (Gateway #15 phase-2a): persistence/execution-usage/TCC/recent-MRU/
              // shell-history/install-Gatekeeper — the macOS Live-tier counterpart to
              // windows.artifacts, same STANDARD placement per §6 Q6.
              "macos.artifacts",
              // linux.artifacts (Gateway #15 phase-3a): auth/logons (wtmp/btmp/utmp/lastlog/auth.log)
              // + shell history + persistence (systemd/cron/rc.local/autostart) + SSH + package
              // history (dpkg/apt/dnf/rpm) + recent/mount (xbel/fstab/passwd) — the Linux Live-tier
              // counterpart to windows.artifacts/macos.artifacts, same STANDARD placement per §6 Q6.
              "linux.artifacts",
              // linux.containers (Gateway #21): container inventory (Docker + podman rootful/
              // rootless) — same STANDARD Live-tier placement as linux.artifacts.
              "linux.containers" };
        // crossplatform.contentextraction (Gateway #9): a Lab-Mode-only, explicit-opt-in heavy
        // module (document parsing + OCR) — same FULL-tier-only placement as RAM acquisition.
        // crossplatform.carving (Gateway #12): Lab-Mode-only, explicit-opt-in deep signature carving —
        // same FULL-tier-only placement as RAM acquisition and content extraction.
        // windows.artifacts.lab (Gateway #15 phase-1c): the full $MFT super-timeline + $UsnJrnl walk —
        // Lab-Mode-gated heavy/whole-artifact parsers per §6.6, same FULL-tier placement as the other
        // Lab-only modules above (distinct from windows.artifacts' STANDARD Live-tier subset).
        // macos.artifacts.lab (Gateway #15 phase-2b): the FSEvents directory parse — Lab-Mode-gated,
        // same FULL-tier placement as windows.artifacts.lab (its macOS counterpart).
        // linux.artifacts.lab (Gateway #15 phase-3b): journald (uncompressed-object path) +
        // syslog/messages + audit.log — Lab-Mode-gated, same FULL-tier placement as
        // windows.artifacts.lab/macos.artifacts.lab (this suite's third and final OS Lab tier).
        var full = new List<string>(standard)
            { "crossplatform.ramacquisition", "crossplatform.contentextraction", "crossplatform.carving",
              "windows.artifacts.lab", "macos.artifacts.lab", "linux.artifacts.lab",
              // windows.eventlogs.lab (Gateway #20): every channel present, every record — the
              // Lab-tier deep-parse counterpart to windows.eventlogs, same FULL-tier placement as
              // windows.artifacts.lab (its sibling in this module family).
              "windows.eventlogs.lab",
              // linux.containers.lab (Gateway #21): full podman layer walk + whiteouts + hashing —
              // same FULL-tier Lab placement as linux.artifacts.lab.
              "linux.containers.lab" };
        return new EntitlementTable(
            new Dictionary<string, List<string>>
            {
                ["BASIC"] = basic,
                ["STANDARD"] = standard,
                ["FULL"] = full,
            },
            LeOnlyModules: new List<string>());
    }

    /// <summary>Generate the TWO provisioning bundles (§17.0(a): a licence keypair and a separate release
    /// keypair) + the embeddable artifacts — both public keys, the sealed entitlement blob, and the
    /// acquirer manifest signed with the RELEASE key. Writes everything to <paramref name="outDir"/>.</summary>
    public static void GenerateToDirectory(string outDir, IReadOnlyDictionary<string, byte[]> acquirerBytes)
    {
        Directory.CreateDirectory(outDir);
        var seed = RandomNumberGenerator.GetBytes(Ed25519Signing.PrivateSeedLen);
        var pub = Ed25519Signing.PublicFromSeed(seed);
        var contentKey = RandomNumberGenerator.GetBytes(LicenseCrypto.KeyLen);

        var table = DefaultTable();
        var tableBytes = JsonSerializer.SerializeToUtf8Bytes(table, LicensingJsonContext.Default.EntitlementTable);
        var entitlementsBlob = LicenseCrypto.Seal(contentKey, tableBytes);

        var bundle = new Bundle(Convert.ToBase64String(seed), Convert.ToBase64String(pub), Convert.ToBase64String(contentKey));

        // §17.0(a) D1 SPLIT: a second keypair signs release artifacts (update bundles + the acquirer
        // manifest). A leaked licence key costs revenue; a leaked release key ships malware to an LEA.
        var releaseSeed = RandomNumberGenerator.GetBytes(Ed25519Signing.PrivateSeedLen);
        var releasePub = Ed25519Signing.PublicFromSeed(releaseSeed);
        // No content key on the release side — entitlement sealing is licence-key business only.
        var releaseBundle = new Bundle(Convert.ToBase64String(releaseSeed), Convert.ToBase64String(releasePub), "");

        File.WriteAllText(Path.Combine(outDir, BundleFile),
            JsonSerializer.Serialize(bundle, ProvisioningJsonContext.Default.Bundle));
        File.WriteAllText(Path.Combine(outDir, ReleaseBundleFile),
            JsonSerializer.Serialize(releaseBundle, ProvisioningJsonContext.Default.Bundle));
        File.WriteAllBytes(Path.Combine(outDir, PublicKeyFile), pub);
        File.WriteAllBytes(Path.Combine(outDir, ReleasePublicKeyFile), releasePub);
        File.WriteAllBytes(Path.Combine(outDir, EntitlementsFile), entitlementsBlob);

        // Signed acquirer manifest (folds the Gateway #7 M1 deferral): pin each vendored acquirer's
        // SHA-256, signed with the RELEASE key — it is a vendor-artifact claim, not a licence claim.
        var (manifestJson, manifestSig) = AcquirerManifest.Build(acquirerBytes, releaseSeed);
        File.WriteAllText(Path.Combine(outDir, ManifestFile), manifestJson);
        File.WriteAllBytes(Path.Combine(outDir, ManifestSigFile), manifestSig);
    }

    /// <summary>Mint a signed licence bound to <paramref name="fingerprint"/> (Q8: wrap the bundle's
    /// content key under the KEK derived from this fingerprint + fresh per-licence key material).</summary>
    public static string IssueLicense(
        Bundle bundle, string tier, bool leVerified, string licensee, int validityDays,
        string fingerprint, byte[] fingerprintBytes, DateTimeOffset? issuedAt = null)
    {
        var seed = Convert.FromBase64String(bundle.SeedB64);
        var contentKey = Convert.FromBase64String(bundle.ContentKeyB64);

        var keyMaterial = RandomNumberGenerator.GetBytes(LicenseCrypto.KeyLen);
        var kek = LicenseCrypto.DeriveKek(fingerprintBytes, keyMaterial);
        var wrapped = LicenseCrypto.Seal(kek, contentKey);

        var now = issuedAt ?? DateTimeOffset.UtcNow; // tests only; real issuance is always "now"
        var payload = new LicensePayload(
            Licensee: licensee,
            FeatureTier: tier,
            LeVerified: leVerified,
            IssueUtc: now,
            ExpiryUtc: now.AddDays(validityDays),
            BoundFingerprint: fingerprint,
            KeyMaterialB64: Convert.ToBase64String(keyMaterial),
            WrappedContentKeyB64: Convert.ToBase64String(wrapped));

        return LicenseCodec.WriteLicenseFile(payload, seed);
    }

    public static Bundle LoadBundle(string bundlePath) =>
        JsonSerializer.Deserialize(File.ReadAllText(bundlePath), ProvisioningJsonContext.Default.Bundle)
            ?? throw new JsonException("dev provisioning bundle deserialised to null");

    /// <summary>
    /// DEV/LAB: re-seal ONLY <see cref="EntitlementsFile"/> from the CURRENT <see cref="DefaultTable"/>,
    /// reusing the existing bundle's content key — no new Ed25519 keypair, so <see cref="PublicKeyFile"/>
    /// is untouched and every licence issued under this bundle (already-minted <c>.forensight</c> files
    /// on any host) stays valid. Mirrors <c>LicenseService.ResignAcquirerManifest</c>'s same rationale
    /// (<see cref="GenerateToDirectory"/> would mint a fresh keypair and invalidate every issued licence)
    /// for the entitlements table specifically — needed whenever a module's tier placement changes
    /// (§15/DefaultTable edits) without a full re-provisioning event.
    /// </summary>
    public static void ResealEntitlements(Bundle bundle, string outDir)
    {
        Directory.CreateDirectory(outDir);
        var contentKey = Convert.FromBase64String(bundle.ContentKeyB64);
        var table = DefaultTable();
        var tableBytes = JsonSerializer.SerializeToUtf8Bytes(table, LicensingJsonContext.Default.EntitlementTable);
        var entitlementsBlob = LicenseCrypto.Seal(contentKey, tableBytes);
        File.WriteAllBytes(Path.Combine(outDir, EntitlementsFile), entitlementsBlob);
    }
}

[JsonSourceGenerationOptions(WriteIndented = true)]
[JsonSerializable(typeof(DevProvisioning.Bundle))]
internal partial class ProvisioningJsonContext : JsonSerializerContext
{
}
