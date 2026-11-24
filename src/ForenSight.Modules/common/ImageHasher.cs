using System.Security.Cryptography;

namespace ForenSight.Modules.Common;

/// <summary>Integrity result of hashing a persisted memory image (docs/decisions/ram-acquisition.md §6 Q4).</summary>
internal readonly record struct ImageHashResult(long ByteCount, string Sha256Hex, string Md5Hex);

/// <summary>
/// Single-pass SHA-256 + MD5 over the PERSISTED memory image file (docs/decisions/ram-acquisition.md
/// §6 Q4, LOCKED — resolves review deferral-D). The acquirer (AVML on Linux/macOS, ForenRam on Windows) writes the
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
    public static async Task<ImageHashResult> HashFileAsync(string path, CancellationToken ct, Action<long>? progress = null)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);

        await using var fs = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize,
            FileOptions.SequentialScan | FileOptions.Asynchronous);

        // Pipelined: the next block is read while this one is hashed, and SHA-256 and MD5 run on two
        // cores, so wall time is the slowest of the three rather than their sum (an 11.5 GB image took 42 s serially).
        var buffers = new[] { new byte[PipelineBlock], new byte[PipelineBlock] };
        var current = 0;
        long total = 0;
        var read = await fs.ReadAsync(buffers[current], ct);
        while (read > 0)
        {
            var block = buffers[current];
            var length = read;
            var next = fs.ReadAsync(buffers[current ^ 1], ct).AsTask();
            Parallel.Invoke(() => sha.AppendData(block, 0, length), () => md5.AppendData(block, 0, length));
            total += length;
            progress?.Invoke(total);
            read = await next;
            current ^= 1;
        }

        return new ImageHashResult(
            total,
            Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant());
    }

    private const int PipelineBlock = 4 * BufferSize;

    public static async Task WriteSidecarsAsync(string imagePath, ImageHashResult hash, CancellationToken ct)
    {
        var name = Path.GetFileName(imagePath);
        await File.WriteAllTextAsync(imagePath + ".sha256", $"{hash.Sha256Hex}  {name}\n", ct);
        await File.WriteAllTextAsync(imagePath + ".md5", $"{hash.Md5Hex}  {name}\n", ct);
    }
}
