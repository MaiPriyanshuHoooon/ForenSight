using System.Security.Cryptography;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Checks for <see cref="ImageHasher"/> — the single-pass SHA-256 + MD5 over the PERSISTED memory
/// image file (docs/decisions/ram-acquisition.md §6 Q4, LOCKED; resolves review deferral-D). The
/// acquirer writes the image itself, so we hash the exact bytes that landed on the evidence drive.
/// </summary>
public sealed class ImageHasherTests
{
    [Fact]
    public async Task HashFileAsync_computes_sha256_and_md5_matching_independently_computed_digests()
    {
        var bytes = new byte[3 * 1024 * 1024 + 777]; // spans multiple 1 MiB internal buffers
        RandomNumberGenerator.Fill(bytes);
        using var file = new TempFile(bytes);

        var result = await ImageHasher.HashFileAsync(file.Path, CancellationToken.None);

        Assert.Equal(bytes.LongLength, result.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), result.Sha256Hex);
        Assert.Equal(Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant(), result.Md5Hex);
    }

    [Fact]
    public async Task HashFileAsync_handles_an_empty_file_and_matches_the_known_empty_digests()
    {
        using var file = new TempFile(Array.Empty<byte>());

        var result = await ImageHasher.HashFileAsync(file.Path, CancellationToken.None);

        Assert.Equal(0, result.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Array.Empty<byte>())).ToLowerInvariant(), result.Sha256Hex);
        Assert.Equal(Convert.ToHexString(MD5.HashData(Array.Empty<byte>())).ToLowerInvariant(), result.Md5Hex);
    }

    [Fact]
    public async Task HashFileAsync_throws_on_a_missing_file_so_the_caller_degrades_never_a_bogus_success()
    {
        await Assert.ThrowsAnyAsync<IOException>(() =>
            ImageHasher.HashFileAsync(Path.Combine(Path.GetTempPath(), "forensight-does-not-exist-" + Guid.NewGuid().ToString("N")), CancellationToken.None));
    }

    [Fact]
    public async Task WriteSidecarsAsync_writes_two_independently_dash_c_parseable_files()
    {
        using var dir = new TempDirectory();
        var imagePath = Path.Combine(dir.Path, "memory-20260724.raw");
        var hash = new ImageHashResult(1234, "abc123", "def456");

        await ImageHasher.WriteSidecarsAsync(imagePath, hash, CancellationToken.None);

        // Two SEPARATE files, each a single GNU-coreutils "<hex>  <filename>" line — a combined
        // file would mix a 64-hex and 32-hex line and `sha256sum -c`/`md5sum -c` would each reject
        // the other's line (non-zero exit). Split keeps each independently -c-clean.
        Assert.Equal("abc123  memory-20260724.raw\n", await File.ReadAllTextAsync(imagePath + ".sha256"));
        Assert.Equal("def456  memory-20260724.raw\n", await File.ReadAllTextAsync(imagePath + ".md5"));
    }

    private sealed class TempFile : IDisposable
    {
        public string Path { get; }
        public TempFile(byte[] bytes)
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "forensight-imagehasher-" + Guid.NewGuid().ToString("N"));
            File.WriteAllBytes(Path, bytes);
        }
        public void Dispose()
        {
            try { File.Delete(Path); } catch { /* best-effort */ }
        }
    }
}
