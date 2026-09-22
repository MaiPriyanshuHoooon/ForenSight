using System.Text.Json.Serialization;

namespace ForenSight.Core;

/// <summary>
/// A release bundle's signed manifest (ship plan §1.3, written by tools/build-bundle.py): what the
/// bundle is, and the SHA-256 of every file in it. The Ed25519 detached signature is over the
/// manifest's exact BYTES, so it is verified before this is ever deserialized.
/// </summary>
public sealed record BundleManifest(
    [property: JsonPropertyName("bundle_version")] string BundleVersion,
    [property: JsonPropertyName("rid")] string Rid,
    [property: JsonPropertyName("min_rollback_version")] string MinRollbackVersion,
    [property: JsonPropertyName("created_utc")] DateTimeOffset CreatedUtc,
    [property: JsonPropertyName("files")] List<BundleFile> Files);

/// <summary>One file in a bundle: its path relative to the version folder, its digest and its size.</summary>
public sealed record BundleFile(
    [property: JsonPropertyName("path")] string Path,
    [property: JsonPropertyName("sha256")] string Sha256,
    [property: JsonPropertyName("size")] long Size);
