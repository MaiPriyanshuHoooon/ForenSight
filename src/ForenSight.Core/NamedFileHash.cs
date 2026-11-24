namespace ForenSight.Core;

/// <summary>An MD5 and SHA-256 a record already carries for the file it names; the Hash Collected Files pass does not read such a file again.</summary>
public readonly record struct ObjectDigest(string? Path, string? Md5, string? Sha256);

/// <summary>One artifact store (a file a module parsed) read in full once by the Hash Collected Files pass.</summary>
public sealed record StoreHash(string ModuleId, string Path, long SizeBytes, string Md5, string Sha256);

/// <summary>What the pass returns: the same artifacts in the same order (a stamped artifact is a copy), new hash-match findings, and the stores hashed.</summary>
public sealed record NamedFileHashResult(IReadOnlyList<Fact> Facts, IReadOnlyList<Fact> Findings, IReadOnlyList<StoreHash> Stores);

/// <summary>
/// Hash Collected Files (docs/manual/13-architecture.md §13.7a): after system activity is excluded, reads every regular file the final results name plus each artifact
/// store a module parsed, and stamps MD5 and SHA-256. Lives in Modules (it touches target bytes); Core takes it as a delegate, like <see cref="NoiseClassifierDelegate"/>.
/// <paramref name="existingDigest"/> says which artifacts already carry an object digest. <paramref name="scanMemo"/> is the analysers' memo, so an already-loaded
/// known-bad set can match the new digests; a set that was not loaded is never loaded here.
/// </summary>
public delegate NamedFileHashResult NamedFileHashDelegate(
    IReadOnlyList<Fact> facts, Func<Fact, ObjectDigest?> existingDigest, CollectionContext context,
    IReadOnlyDictionary<string, Lazy<object>>? scanMemo, CancellationToken cancellationToken);
