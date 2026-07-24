using System.Security.Cryptography;

namespace ForenSight.Modules.Common;

/// <summary>Integrity result of a hash-on-write copy (docs/gateways/ram-acquisition.md §6 Q4).</summary>
internal readonly record struct StreamingHashResult(long ByteCount, string Sha256Hex, string Md5Hex);

/// <summary>
/// Streaming SHA-256 + MD5 computed ON WRITE (docs/gateways/ram-acquisition.md §6 Q4, LOCKED):
/// the acquirer's memory bytes are hashed AS THEY LAND, in a single pass, with no second read of
/// the multi-GB image file. The bytes are pulled from the acquirer's stdout stream, fed into both
/// <see cref="IncrementalHash"/> instances, and written straight to the external-destination file
/// in the same loop — one read, one write, two live digests, never a re-open of the finished dump.
///
/// MD5 rides alongside SHA-256 purely for cross-tool / legacy-forensic compatibility (Q4) — it is
/// NOT a security choice here (the image is not a secret; both digests attest the same bytes).
/// </summary>
internal static class StreamingHashWriter
{
    // 1 MiB copy buffer — a memory image is gigabytes; a tiny buffer would syscall-thrash, an
    // over-large one wastes pinned memory for no throughput gain on sequential I/O.
    private const int BufferSize = 1024 * 1024;

    /// <summary>Copies <paramref name="source"/> to <paramref name="destination"/> in one pass,
    /// returning the byte count and both lowercase-hex digests. Neither stream is disposed here —
    /// the caller owns both (the destination FileStream must be flushed/closed by the caller so the
    /// sidecar/manifest is written only after the bytes are durable).</summary>
    public static async Task<StreamingHashResult> CopyAsync(
        Stream source, Stream destination, CancellationToken ct)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);

        var buffer = new byte[BufferSize];
        long total = 0;
        int read;
        while ((read = await source.ReadAsync(buffer, ct)) > 0)
        {
            sha.AppendData(buffer, 0, read);
            md5.AppendData(buffer, 0, read);
            await destination.WriteAsync(buffer.AsMemory(0, read), ct);
            total += read;
        }

        return new StreamingHashResult(
            total,
            Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant());
    }

    /// <summary>The `.sha256` sidecar body (docs/gateways/ram-acquisition.md §6 Q4). Two lines,
    /// `&lt;hexdigest&gt;  &lt;filename&gt;` — the sha256sum/md5sum convention every forensic tool reads,
    /// so an examiner can `shasum -c` / `md5sum -c` the image on any machine.</summary>
    public static string SidecarText(string imageFileName, StreamingHashResult hash) =>
        $"{hash.Sha256Hex}  {imageFileName}\n{hash.Md5Hex}  {imageFileName}\n";
}
