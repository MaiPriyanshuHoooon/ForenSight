using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

public class JpegHuffmanRunTests
{
    // Synthetic seed image DSC_0041.jpg (160x120, 4:2:0): MCU 66 has an AC run past coefficient 63, which libjpeg accepts.
    private const string Seed = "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";

    [Fact]
    public void Ac_run_overshooting_the_block_is_tolerated_like_libjpeg()
    {
        var b = Convert.FromBase64String(Seed);
        var v = FormatStructure.Jpeg(new MemoryStream(b), 0, b.Length);
        Assert.True(v.Complete, v.Note);
        Assert.Equal((160, 120), (v.Width, v.Height));
        Assert.Equal(b.Length, v.TotalBytes);
    }

    [Fact]
    public void Soi_then_eoi_stub_is_not_a_jpeg()
    {
        var v = FormatStructure.Jpeg(new MemoryStream(new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 }), 0, 4);
        Assert.False(v.Complete);
        Assert.Equal(FormatStructure.DropReason.NotThisFormat, v.Reason);
    }

    [Fact]
    public void Genuinely_invalid_huffman_code_is_still_corrupt()
    {
        var j = CarveFixtures.Jpeg(48);
        int sos = 2;
        while (!(j[sos] == 0xFF && j[sos + 1] == 0xDA)) sos++;
        int data = sos + 2 + (j[sos + 2] << 8 | j[sos + 3]);
        var bad = j[..data].Concat(Enumerable.Repeat(new byte[] { 0xFF, 0x00 }, 200).SelectMany(x => x)).Concat(new byte[] { 0xFF, 0xD9 }).ToArray();
        var v = FormatStructure.Jpeg(new MemoryStream(bad), 0, bad.Length);
        Assert.Equal(FormatStructure.DropReason.Corrupt, v.Reason);
    }
}
