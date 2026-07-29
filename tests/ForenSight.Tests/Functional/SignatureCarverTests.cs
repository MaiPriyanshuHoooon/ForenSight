using System.Buffers.Binary;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Signature-carving engine (Gateway #12, docs/gateways/unallocated-carving.md). Carves embedded file
/// signatures out of a synthetic byte surface — the tested core of the Lab carver. Verifies header/footer
/// extraction, size-from-header, validators, non-overlapping resumption, and the bound caps.
/// </summary>
public sealed class SignatureCarverTests
{
    private static readonly byte[] JpegHeader = { 0xFF, 0xD8, 0xFF };
    private static readonly byte[] JpegFooter = { 0xFF, 0xD9 };
    private static readonly byte[] PngHeader = { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
    private static readonly byte[] PngFooter = { 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82 };

    [Fact]
    public void Carves_jpeg_by_header_and_footer_out_of_surrounding_noise()
    {
        var jpeg = MakeBlob(JpegHeader, 200, JpegFooter);
        var data = Concat(Noise(64), jpeg, Noise(128));

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();
        var jhit = Assert.Single(hits, h => h.Signature.Extension == "jpg");
        Assert.Equal(64, jhit.Offset);
        Assert.Equal(jpeg.Length, jhit.Length);
        // The carved slice starts with SOI and ends with EOI.
        Assert.True(data.AsSpan((int)jhit.Offset, jhit.Length).StartsWith(JpegHeader));
        Assert.True(data.AsSpan((int)jhit.Offset, jhit.Length).EndsWith(JpegFooter));
    }

    [Fact]
    public void Carves_two_adjacent_objects_without_overlap()
    {
        var png = MakeBlob(PngHeader, 100, PngFooter);
        var jpeg = MakeBlob(JpegHeader, 100, JpegFooter);
        var data = Concat(png, jpeg);

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();
        Assert.Contains(hits, h => h.Signature.Extension == "png" && h.Offset == 0);
        Assert.Contains(hits, h => h.Signature.Extension == "jpg" && h.Offset == png.Length);
    }

    [Fact]
    public void Uses_size_from_header_for_bmp()
    {
        // "BM" + u32 total size (54) + padding to that size.
        var bmp = new byte[54];
        bmp[0] = (byte)'B'; bmp[1] = (byte)'M';
        BinaryPrimitives.WriteUInt32LittleEndian(bmp.AsSpan(2), 54);
        var data = Concat(Noise(16), bmp, Noise(16));

        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), 100, long.MaxValue).ToList();
        var hit = Assert.Single(hits, h => h.Signature.Extension == "bmp");
        Assert.Equal(54, hit.Length); // length taken from the header field, not a footer
    }

    [Fact]
    public void MaxFiles_cap_bounds_the_run()
    {
        // Three JPEGs back-to-back; cap at 2 → only 2 emitted.
        var jpeg = MakeBlob(JpegHeader, 50, JpegFooter);
        var data = Concat(jpeg, jpeg, jpeg);
        var hits = SignatureCarver.Carve(data, SignatureCarver.DefaultSignatures(), maxFiles: 2, long.MaxValue).ToList();
        Assert.Equal(2, hits.Count);
    }

    [Fact]
    public void Header_without_footer_within_maxbytes_is_not_carved()
    {
        // A JPEG SOI with no EOI anywhere → no footer found → not carved (avoids runaway).
        var data = Concat(JpegHeader, Noise(500)); // no FF D9
        Assert.Empty(SignatureCarver.Carve(data, new[] { SignatureCarver.DefaultSignatures()[0] }, 100, long.MaxValue));
    }

    [Fact]
    public void Headerless_footerless_format_is_clamped_to_signature_maxbytes_not_over_carved()
    {
        // A signature family with neither a footer nor a LengthFromHeader (e.g. the real GZIP/RAR/7z
        // defaults) falls to DetermineLength's last branch: "headerless format — bounded chunk
        // (round-1 over-carve, disclosed)". Pin that clamp with a small MaxBytes so the test doesn't
        // need a multi-MB buffer: with plenty of trailing bytes available, the carved length must be
        // exactly MaxBytes, never "everything to end of buffer".
        var sig = new SignatureCarver.CarveSignature("Test Headerless", "bin",
            new byte[] { 0xAB, 0xCD }, Footer: null, MaxBytes: 20);
        var data = Concat(new byte[] { 0xAB, 0xCD }, Noise(500)); // header + far more than MaxBytes trailing

        var hit = Assert.Single(SignatureCarver.Carve(data, new[] { sig }, 100, long.MaxValue));
        Assert.Equal(20, hit.Length); // clamped to MaxBytes, not the full 502-byte buffer
    }

    [Fact]
    public void Headerless_footerless_format_clamps_to_remaining_buffer_when_shorter_than_maxbytes()
    {
        // Same headerless/footerless family, but the buffer ends before MaxBytes is reached — the
        // clamp must fall back to "rest of the buffer", never read/report past the end of the data.
        var sig = new SignatureCarver.CarveSignature("Test Headerless", "bin",
            new byte[] { 0xAB, 0xCD }, Footer: null, MaxBytes: 1000);
        var data = Concat(new byte[] { 0xAB, 0xCD }, Noise(10)); // only 10 trailing bytes, far under MaxBytes

        var hit = Assert.Single(SignatureCarver.Carve(data, new[] { sig }, 100, long.MaxValue));
        Assert.Equal(12, hit.Length); // header(2) + remaining 10 bytes, not MaxBytes
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static byte[] MakeBlob(byte[] header, int bodyLen, byte[] footer)
    {
        var blob = new byte[header.Length + bodyLen + footer.Length];
        header.CopyTo(blob, 0);
        for (int i = 0; i < bodyLen; i++) blob[header.Length + i] = (byte)(i % 251 + 1); // non-zero body
        footer.CopyTo(blob, header.Length + bodyLen);
        return blob;
    }

    private static byte[] Noise(int n)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++) b[i] = 0x2A; // '*', not a first-byte of any default signature
        return b;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var result = new byte[total];
        int o = 0;
        foreach (var p in parts) { p.CopyTo(result, o); o += p.Length; }
        return result;
    }
}
