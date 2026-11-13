using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Modules.Licensing;

/// <summary>The signed acquirer manifest (docs/gateways/licensing.md §7 Q8 / folded Gateway #7 M1):
/// pins the SHA-256 of every acquirer binary — the embedded AVML builds, plus ForenSight's own Windows
/// ForenRam builds carried on the sidecar. Signed with the RELEASE Ed25519 key (§17.0(a)), not the
/// licence key.</summary>
internal sealed record AcquirerManifestModel(
    [property: JsonPropertyName("acquirers")] Dictionary<string, string> Acquirers);

[JsonSourceGenerationOptions(WriteIndented = false)]
[JsonSerializable(typeof(AcquirerManifestModel))]
internal partial class AcquirerManifestJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Enforced integrity verification of the vendored memory-acquirer binaries (docs/gateways/licensing.md
/// §7 Q8 — this is where the Gateway #7 M1 "hash logged only" deferral becomes a REFUSE-TO-EXEC).
/// Before an acquirer is chmod'd/spawned, its extracted-file SHA-256 must match a pinned digest in an
/// Ed25519-signed manifest verified against the embedded RELEASE public key (§17.0(a)). A swapped
/// resource ⇒ refuse to exec, not merely log — reusing the same Ed25519 verify path as the licence.
/// </summary>
internal static class AcquirerManifest
{
    public const string ManifestResourceName_Bare = "forensight-acquirers.manifest";
    public const string SignatureResourceName_Bare = "forensight-acquirers.manifest.sig";
    public const string ManifestResource = "ForenSight.Modules.Resources.forensight-acquirers.manifest";
    public const string SignatureResource = "ForenSight.Modules.Resources.forensight-acquirers.manifest.sig";

    /// <summary>Build a manifest over the given acquirer name→bytes and sign it (dev/lab tooling).</summary>
    public static (string ManifestJson, byte[] Signature) Build(IReadOnlyDictionary<string, byte[]> acquirerBytes, byte[] privateSeed)
    {
        var map = acquirerBytes.ToDictionary(
            kv => kv.Key,
            kv => Convert.ToHexString(SHA256.HashData(kv.Value)).ToLowerInvariant(),
            StringComparer.Ordinal);
        var json = JsonSerializer.Serialize(new AcquirerManifestModel(map), AcquirerManifestJsonContext.Default.AcquirerManifestModel);
        var sig = Ed25519Signing.Sign(privateSeed, Encoding.UTF8.GetBytes(json));
        return (json, sig);
    }

    /// <summary>
    /// Verify one acquirer's extracted-file digest against the signed manifest. Returns (allowed, detail).
    /// REFUSES (false) if: the manifest or its signature is missing, the signature does not verify, the
    /// public key is absent, the acquirer is not listed, or the digest does not match. The MemoryAcquirer
    /// runner treats a false as a hard refuse-to-exec (degrade, never run a swapped binary).
    /// </summary>
    public static (bool Allowed, string Detail) VerifyDigest(string acquirerName, string actualSha256Hex, byte[]? publicKeyOverride = null)
    {
        var asm = Assembly.GetExecutingAssembly();
        return VerifyDigest(acquirerName, actualSha256Hex, ReadResource(asm, ManifestResource), ReadResource(asm, SignatureResource),
            publicKeyOverride ?? ReadResource(asm, LicenseAnchor.ReleasePublicKeyResource));
    }

    /// <summary>The same refuse-unless-proven check over an explicit manifest + signature + key (tests sign one with the committed DEV release seed).</summary>
    internal static (bool Allowed, string Detail) VerifyDigest(string acquirerName, string actualSha256Hex, byte[]? manifestBytes, byte[]? sigBytes, byte[]? publicKey)
    {
        if (manifestBytes is null || sigBytes is null)
            return (false, "no signed acquirer manifest embedded — refusing to exec an unverifiable acquirer.");
        if (publicKey is null)
            return (false, "no embedded RELEASE public key to verify the acquirer manifest — refusing to exec.");
        if (!Ed25519Signing.Verify(publicKey, manifestBytes, sigBytes))
            return (false, "acquirer manifest signature did not verify — tampered manifest, refusing to exec.");

        AcquirerManifestModel? model;
        try
        {
            model = JsonSerializer.Deserialize(manifestBytes, AcquirerManifestJsonContext.Default.AcquirerManifestModel);
        }
        catch (JsonException)
        {
            return (false, "acquirer manifest is not valid JSON — refusing to exec.");
        }
        if (model is null || !model.Acquirers.TryGetValue(acquirerName, out var expected))
            return (false, $"acquirer '{acquirerName}' is not pinned in the signed manifest — refusing to exec.");

        if (!string.Equals(expected, actualSha256Hex, StringComparison.OrdinalIgnoreCase))
            return (false, $"acquirer '{acquirerName}' sha256 {actualSha256Hex} does NOT match the pinned {expected} — " +
                           "SWAPPED RESOURCE, refusing to exec.");

        return (true, $"acquirer '{acquirerName}' sha256 matches the Ed25519-signed manifest — cleared to exec.");
    }

    private static byte[]? ReadResource(Assembly asm, string name)
    {
        using var s = asm.GetManifestResourceStream(name);
        if (s is null)
            return null;
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }
}
