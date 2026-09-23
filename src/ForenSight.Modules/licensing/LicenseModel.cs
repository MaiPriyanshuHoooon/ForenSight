using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// The signed licence claim set (docs/gateways/licensing.md §7 Q6). Carries the entitlement claims
/// PLUS the two Q8 crypto inputs: <see cref="KeyMaterialB64"/> (the 32 secret bytes that salt the KEK)
/// and <see cref="WrappedContentKeyB64"/> (the entitlement content key, AES-GCM-wrapped under the KEK
/// derived from key material + the live fingerprint). No plaintext serial ever appears — only the
/// SHA-256 <see cref="BoundFingerprint"/> (§15.3).
/// </summary>
internal sealed record LicensePayload(
    [property: JsonPropertyName("licensee")] string Licensee,
    [property: JsonPropertyName("feature_tier")] string FeatureTier,
    [property: JsonPropertyName("le_verified")] bool LeVerified,
    [property: JsonPropertyName("issue_utc")] DateTimeOffset IssueUtc,
    [property: JsonPropertyName("expiry_utc")] DateTimeOffset ExpiryUtc,
    [property: JsonPropertyName("bound_fingerprint")] string BoundFingerprint,
    [property: JsonPropertyName("key_material_b64")] string KeyMaterialB64,
    [property: JsonPropertyName("wrapped_content_key_b64")] string WrappedContentKeyB64);

/// <summary>The on-disk licence file: the payload bytes (base64) + the Ed25519 detached signature over
/// EXACTLY those decoded bytes (base64). Signing the exact bytes sidesteps JSON-canonicalisation
/// ambiguity entirely.</summary>
internal sealed record LicenseFile(
    [property: JsonPropertyName("payload_b64")] string PayloadB64,
    [property: JsonPropertyName("signature_b64")] string SignatureB64);

/// <summary>
/// The crypto-load-bearing entitlement data (Q8): the tier→module map + the LE-only module set. Ships
/// AES-256-GCM-sealed inside the binary; only a genuine licence's content key decrypts it. A patched
/// launch check finds no plaintext module set to fall through to.
/// </summary>
internal sealed record EntitlementTable(
    [property: JsonPropertyName("tiers")] Dictionary<string, List<string>> Tiers,
    [property: JsonPropertyName("le_only_modules")] List<string> LeOnlyModules)
{
    /// <summary>Resolve the module ids a (tier, le_verified) pair unlocks. Unknown tier ⇒ empty set.</summary>
    public HashSet<string> Resolve(string tier, bool leVerified)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (Tiers.TryGetValue(tier, out var mods))
            foreach (var m in mods)
                set.Add(m);
        if (leVerified)
            foreach (var m in LeOnlyModules)
                set.Add(m);
        return set;
    }
}

/// <summary>Source-generated, reflection-free JSON (NativeAOT-safe, Planning.md §12) for the licence
/// DTOs — mirrors <see cref="ForenSight.Core.ForenSightJsonContext"/> for the module side.</summary>
[JsonSourceGenerationOptions(WriteIndented = false, DefaultIgnoreCondition = JsonIgnoreCondition.Never)]
[JsonSerializable(typeof(LicensePayload))]
[JsonSerializable(typeof(LicenseFile))]
[JsonSerializable(typeof(EntitlementTable))]
[JsonSerializable(typeof(LicenseRequestFile))]
internal partial class LicensingJsonContext : JsonSerializerContext
{
}

/// <summary>(De)serialisation + the byte-exact sign/verify envelope for licence files.</summary>
internal static class LicenseCodec
{
    public static byte[] PayloadBytes(LicensePayload payload) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(payload, LicensingJsonContext.Default.LicensePayload));

    public static LicensePayload ParsePayload(byte[] payloadBytes) =>
        JsonSerializer.Deserialize(payloadBytes, LicensingJsonContext.Default.LicensePayload)
            ?? throw new JsonException("licence payload deserialised to null");

    public static string WriteLicenseFile(LicensePayload payload, byte[] privateSeed)
    {
        var payloadBytes = PayloadBytes(payload);
        var sig = Ed25519Signing.Sign(privateSeed, payloadBytes);
        var file = new LicenseFile(Convert.ToBase64String(payloadBytes), Convert.ToBase64String(sig));
        return JsonSerializer.Serialize(file, LicensingJsonContext.Default.LicenseFile);
    }

    public static LicenseFile? TryParseFile(string json)
    {
        try
        {
            return JsonSerializer.Deserialize(json, LicensingJsonContext.Default.LicenseFile);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
