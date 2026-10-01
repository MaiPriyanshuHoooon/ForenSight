using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Many tiny free extents must cost about their own length in reads, not one 8 MB window each.</summary>
public sealed class CarveFragmentedExtentReadTests
{
    private sealed class CountingStream(Stream inner) : Stream
    {
        public long BytesRead;
        public override int Read(byte[] b, int o, int c) { var n = inner.Read(b, o, c); BytesRead += n; return n; }
        public override int Read(Span<byte> d) { var n = inner.Read(d); BytesRead += n; return n; }
        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override long Seek(long o, SeekOrigin s) => inner.Seek(o, s);
        public override void Flush() { }
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    }

    [Fact]
    public void Two_thousand_small_extents_read_about_their_total_length_and_still_carve_the_seeded_object()
    {
        const int ext = 64 * 1024, gap = 64 * 1024, n = 2000, seeded = 1234;
        var surface = new byte[(long)n * (ext + gap)];
        var jpeg = CarveFixtures.Jpeg(48);
        Assert.True(jpeg.Length < ext);
        var extents = Enumerable.Range(0, n).Select(i => ((long)i * (ext + gap), (long)ext)).ToList();
        jpeg.CopyTo(surface, extents[seeded].Item1);

        var counting = new CountingStream(new MemoryStream(surface, writable: false));
        var hits = SignatureCarver.Carve(counting, extents, SignatureCarver.DefaultSignatures(), 100, long.MaxValue, strideBytes: 4096).ToList();

        var hit = Assert.Single(hits);
        Assert.Equal(extents[seeded].Item1, hit.Offset);
        Assert.Equal(jpeg.Length, hit.Length);
        long sum = (long)n * ext;
        Assert.InRange(counting.BytesRead, sum, sum + n * 4096L);   // small bounded overlap per extent (header look-ahead + validator)
    }
}
