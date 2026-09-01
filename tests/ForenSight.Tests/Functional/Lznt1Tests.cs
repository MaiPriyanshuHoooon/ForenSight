using System.Text;
using ForenSight.Modules.Windows;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// LZNT1 vectors hand-encoded from the format definition, byte by byte, so a decoder that merely
/// "looks like it works" fails here. CLAUDE.md's Gateway #22 lesson is the reason these are built by
/// hand rather than captured from the implementation: a compression parser derived from a plausible
/// reading of the literature decoded nothing while looking like an empty result.
/// </summary>
public sealed class Lznt1Tests
{
    [Fact]
    public void Uncompressed_chunk_is_copied_verbatim()
    {
        // header 0x3004 = signature 0b011, bit15 clear (stored), body length 4+1 = 5.
        var input = new byte[] { 0x04, 0x30, (byte)'H', (byte)'E', (byte)'L', (byte)'L', (byte)'O' };
        var outBytes = Lznt1.Decompress(input, 5);
        Assert.Equal("HELLO", Encoding.ASCII.GetString(outBytes!));
    }

    [Fact]
    public void Compressed_chunk_resolves_an_overlapping_back_reference()
    {
        // Body: flag byte 0x08 = items 0,1,2 literal and item 3 a back-reference.
        //   'A','B','C' literals, then token for length 6 / displacement 3.
        //   At the token, 3 bytes are out, so position = 2 (< 0x10) => lengthMask 0xFFF, shift 12.
        //   length 6      => (token & 0xFFF) = 3
        //   displacement 3 => (token >> 12)  = 2      => token = 0x2003, little-endian 03 20.
        // Header 0xB005 = signature 0b011 | bit15 set (compressed), body length 5+1 = 6.
        var input = new byte[] { 0x05, 0xB0, 0x08, (byte)'A', (byte)'B', (byte)'C', 0x03, 0x20 };

        // The copy source and destination OVERLAP: only a byte-at-a-time copy yields ABCABCABC.
        var outBytes = Lznt1.Decompress(input, 9);
        Assert.Equal("ABCABCABC", Encoding.ASCII.GetString(outBytes!));
    }

    [Fact]
    public void A_run_of_one_repeated_byte_uses_displacement_one()
    {
        // 'X' literal, then length 10 / displacement 1 — the pathological overlap a block copy breaks.
        // length 10 => (token & 0xFFF) = 7 ; displacement 1 => (token >> 12) = 0 => token = 0x0007.
        var input = new byte[] { 0x03, 0xB0, 0x02, (byte)'X', 0x07, 0x00 };
        var outBytes = Lznt1.Decompress(input, 11);
        Assert.Equal(new string('X', 11), Encoding.ASCII.GetString(outBytes!));
    }

    [Fact]
    public void A_short_stream_is_zero_padded_to_the_compression_unit_length()
    {
        // NTFS stores only what it needs; the unit's tail is implicitly zeros.
        var input = new byte[] { 0x04, 0x30, (byte)'H', (byte)'E', (byte)'L', (byte)'L', (byte)'O' };
        var outBytes = Lznt1.Decompress(input, 16);
        Assert.Equal(16, outBytes!.Length);
        Assert.Equal("HELLO", Encoding.ASCII.GetString(outBytes, 0, 5));
        Assert.All(outBytes.Skip(5), b => Assert.Equal(0, b));
    }

    [Fact]
    public void A_zero_header_ends_the_stream()
    {
        var input = new byte[] { 0x04, 0x30, (byte)'H', (byte)'E', (byte)'L', (byte)'L', (byte)'O', 0x00, 0x00,
                                 0xFF, 0xFF, 0xFF }; // trailing garbage after the terminator is ignored
        Assert.Equal("HELLO", Encoding.ASCII.GetString(Lznt1.Decompress(input, 5)!));
    }

    [Theory]
    // A header claiming more body than exists, and a back-reference pointing before the output start,
    // must both be refused outright — a partial buffer would be silently wrong bytes, which is the
    // exact failure the raw reader's Compressed refusal existed to prevent.
    [InlineData(new byte[] { 0xFF, 0xBF, 0x00 })]                       // body length 4096, 1 byte present
    [InlineData(new byte[] { 0x02, 0xB0, 0x01, 0xFF, 0xFF })]           // back-reference with nothing decoded yet
    public void Malformed_input_returns_null_rather_than_partial_bytes(byte[] input) =>
        Assert.Null(Lznt1.Decompress(input, 4096));
}
