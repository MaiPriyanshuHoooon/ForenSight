using System.Security.Cryptography;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Checks for <see cref="StreamingHashWriter"/> — the hash-on-write copy that computes SHA-256 +
/// MD5 in the SAME pass the bytes are written to the destination (docs/gateways/ram-acquisition.md
/// §6 Q4, LOCKED): no second read of the finished artifact. <see cref="OneShotForwardStream"/>
/// proves that claim structurally — it throws if anything ever tries to seek or re-read.
/// </summary>
public sealed class StreamingHashWriterTests
{
    [Fact]
    public async Task CopyAsync_computes_sha256_and_md5_matching_independently_computed_digests()
    {
        var bytes = new byte[3 * 1024 * 1024 + 777]; // spans multiple 1 MiB internal copy buffers
        RandomNumberGenerator.Fill(bytes);

        using var source = new OneShotForwardStream(bytes);
        using var destination = new MemoryStream();

        var result = await StreamingHashWriter.CopyAsync(source, destination, CancellationToken.None);

        Assert.Equal(bytes.LongLength, result.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), result.Sha256Hex);
        Assert.Equal(Convert.ToHexString(MD5.HashData(bytes)).ToLowerInvariant(), result.Md5Hex);
        Assert.Equal(bytes, destination.ToArray()); // the copy is byte-identical, not just same length
    }

    [Fact]
    public async Task CopyAsync_never_seeks_or_rereads_the_source_one_read_one_write_one_pass()
    {
        // OneShotForwardStream throws on Seek/Position-set/re-read-past-EOF — if CopyAsync ever
        // needed a second pass over the source (e.g. to hash AFTER writing, rather than while),
        // this test would throw instead of asserting a wrong value.
        var bytes = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
        using var source = new OneShotForwardStream(bytes);
        using var destination = new MemoryStream();

        var result = await StreamingHashWriter.CopyAsync(source, destination, CancellationToken.None);

        Assert.Equal(10, result.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant(), result.Sha256Hex);
    }

    [Fact]
    public async Task CopyAsync_handles_an_empty_source_and_matches_the_known_empty_digests()
    {
        using var source = new OneShotForwardStream(Array.Empty<byte>());
        using var destination = new MemoryStream();

        var result = await StreamingHashWriter.CopyAsync(source, destination, CancellationToken.None);

        Assert.Equal(0, result.ByteCount);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(Array.Empty<byte>())).ToLowerInvariant(), result.Sha256Hex);
        Assert.Equal(Convert.ToHexString(MD5.HashData(Array.Empty<byte>())).ToLowerInvariant(), result.Md5Hex);
    }

    [Fact]
    public void SidecarText_writes_the_two_line_shasum_style_convention_with_both_digests()
    {
        var hash = new StreamingHashResult(1234, "abc123", "def456");
        var text = StreamingHashWriter.SidecarText("memory-20260724.raw", hash);

        Assert.Equal("abc123  memory-20260724.raw\ndef456  memory-20260724.raw\n", text);
    }

    /// <summary>A minimal forward-only stream: reads sequentially through <paramref name="data"/>
    /// once and throws if anything attempts to seek, set Position, or read past the data it was
    /// constructed with re-wound. Test infrastructure only — models a live acquirer's stdout pipe,
    /// which genuinely cannot be seeked or re-read.</summary>
    private sealed class OneShotForwardStream(byte[] data) : Stream
    {
        private int _pos;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException("one-shot stream: length unknown, as a real pipe would be");
        public override long Position
        {
            get => _pos;
            set => throw new NotSupportedException("one-shot stream: no seeking");
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException("one-shot stream: no seeking");
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count)
        {
            var remaining = data.Length - _pos;
            if (remaining <= 0)
                return 0;
            var toCopy = Math.Min(remaining, count);
            Array.Copy(data, _pos, buffer, offset, toCopy);
            _pos += toCopy;
            return toCopy;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            Task.FromResult(Read(buffer, offset, count));
    }
}
