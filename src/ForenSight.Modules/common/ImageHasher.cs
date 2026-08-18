using System.Security.Cryptography;

namespace ForenSight.Modules.Common;

/// <summary>Integrity result of hashing a persisted memory image (docs/gateways/ram-acquisition.md §6 Q4).</summary>
internal readonly record struct ImageHashResult(long ByteCount, string Sha256Hex, string Md5Hex);

/// <summary>
/// Single-pass SHA-256 + MD5 over the PERSISTED memory image file (docs/gateways/ram-acquisition.md
/// §6 Q4, LOCKED — resolves review deferral-D). The vendored acquirer (AVML / operator-provisioned DumpIt) writes the
/// image file itself to the off-target destination, so we hash the exact bytes that landed on the
/// evidence drive: one sequential read, two live <see cref="IncrementalHash"/> digests, no re-read of
/// the file after (a single pass is not a "second read" — it is the ONLY read). This is more
/// forensically defensible than hashing an in-flight stream, because it attests the artifact an
/// examiner will actually re-verify with <c>shasum -c</c> / <c>md5sum -c</c>.
///
/// MD5 rides alongside SHA-256 for cross-tool / legacy-forensic compatibility (Q4) — not a security
/// choice (the image is not a secret; both digests attest the same bytes). Distinct from
/// <see cref="FileHashProvider"/>, which is the Keyword/Hash module's SIZE-CAPPED candidate hasher
/// with its own fact emission — this one is uncapped (a memory image is legitimately GB-scale) and
/// returns the byte count the manifest + 0-byte guard need.
/// </summary>
internal static class ImageHasher
{
    // 1 MiB buffer — a memory image is gigabytes; a tiny buffer syscall-thrashes, an over-large one
    // wastes pinned memory for no sequential-I/O throughput gain.
    private const int BufferSize = 1024 * 1024;

    /// <summary>Hashes <paramref name="path"/> in one sequential pass, returning the byte count and
    /// both lowercase-hex digests. Throws on an unreadable/missing file — the caller treats that as a
    /// degraded capture (never a bogus success).</summary>
    public static async Task<ImageHashResult> HashFileAsync(string path, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);

        await using var fs = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize,
            FileOptions.SequentialScan | FileOptions.Asynchronous);

        var buffer = new byte[BufferSize];
        long total = 0;
        int read;
        while ((read = await fs.ReadAsync(buffer, ct)) > 0)
        {
            sha.AppendData(buffer, 0, read);
            md5.AppendData(buffer, 0, read);
            total += read;
        }

        return new ImageHashResult(
            total,
            Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant());
    }

    /// <summary>Writes the TWO independently-verifiable sidecars next to the image (§6 Q4): a
    /// `&lt;image&gt;.sha256` and a `&lt;image&gt;.md5`, each a single GNU-coreutils line
    /// `&lt;hexdigest&gt;  &lt;filename&gt;`. Separate files because a combined one would mix a 64-hex
    /// and a 32-hex line, and `sha256sum -c` / `md5sum -c` each reject the other algorithm's line
    /// (non-zero exit) — so an examiner can now cleanly `shasum -a256 -c &lt;image&gt;.sha256` and
    /// `md5sum -c &lt;image&gt;.md5` and get exit-0 on any machine.</summary>
    public static async Task WriteSidecarsAsync(string imagePath, ImageHashResult hash, CancellationToken ct)
    {
        var name = Path.GetFileName(imagePath);
        await File.WriteAllTextAsync(imagePath + ".sha256", $"{hash.Sha256Hex}  {name}\n", ct);
        await File.WriteAllTextAsync(imagePath + ".md5", $"{hash.Md5Hex}  {name}\n", ct);
    }
}
