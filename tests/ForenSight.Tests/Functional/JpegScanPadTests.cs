using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

public class JpegScanPadTests
{
    // Stray bytes between the last MCU and EOI (seen in a Pillow 3000x2000 file) must not make a valid JPEG corrupt.
    [Theory]
    [InlineData(7)]
    [InlineData(300)]
    public void Stray_pad_bytes_before_EOI_are_tolerated(int pad)
    {
        var j = CarveFixtures.Jpeg(48);
        var padded = j[..^2].Concat(Enumerable.Repeat((byte)0x01, pad)).Concat(new byte[] { 0xFF, 0xD9 }).ToArray();
        var v = FormatStructure.Jpeg(new MemoryStream(padded), 0, padded.Length);
        Assert.True(v.Complete, v.Note);
        Assert.Equal(padded.Length, v.TotalBytes);
    }

    [Fact]
    public void Endless_pad_is_still_rejected()
    {
        var j = CarveFixtures.Jpeg(48);
        var bad = j[..^2].Concat(Enumerable.Repeat((byte)0x01, 70_000)).ToArray();
        Assert.False(FormatStructure.Jpeg(new MemoryStream(bad), 0, bad.Length).Complete);
    }
}
