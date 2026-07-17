using System.Text;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// MozLz4 is a from-scratch LZ4 block decoder (Firefox sessionstore.jsonlz4) — the kind of
/// hand-rolled binary parser that silently corrupts data instead of throwing when wrong.
/// Round-trips a hand-built mozLz40 container through a minimal LZ4 block *encoder* (test-only,
/// literals-only — no match-copy needed to prove the decoder's literal/length-extension paths)
/// against the real decoder.
/// </summary>
public sealed class MozLz4Tests
{
    private static byte[] BuildMozLz4Container(string json)
    {
        var payload = Encoding.UTF8.GetBytes(json);
        var block = EncodeLiteralOnlyBlock(payload);

        var container = new List<byte>();
        container.AddRange("mozLz40\0"u8.ToArray());
        container.AddRange(BitConverter.GetBytes(payload.Length)); // little-endian uncompressed size
        container.AddRange(block);
        return container.ToArray();
    }

    /// <summary>A minimal, valid LZ4 block containing only a literal run (no matches) — the
    /// legal "final sequence" shape every real LZ4 block ends with. Exercises the decoder's
    /// token-nibble length AND the 255-continuation-byte extension path for runs >= 15 bytes.</summary>
    private static byte[] EncodeLiteralOnlyBlock(byte[] literal)
    {
        var output = new List<byte>();
        var length = literal.Length;
        if (length < 15)
        {
            output.Add((byte)(length << 4));
        }
        else
        {
            output.Add(0xF0);
            var remaining = length - 15;
            while (remaining >= 255)
            {
                output.Add(255);
                remaining -= 255;
            }
            output.Add((byte)remaining);
        }
        output.AddRange(literal);
        return output.ToArray();
    }

    [Fact]
    public void Decompresses_a_short_literal_only_block()
    {
        const string json = """{"windows":[]}""";
        var container = BuildMozLz4Container(json);

        var result = MozLz4.Decompress(container);

        Assert.Equal(json, Encoding.UTF8.GetString(result));
    }

    [Fact]
    public void Decompresses_a_long_block_exercising_the_length_extension_bytes()
    {
        // > 15 + 255 bytes so the continuation-byte loop runs more than once.
        var json = "{\"tabs\":[" + string.Concat(Enumerable.Repeat("\"x\",", 100)) + "\"end\"]}";
        var container = BuildMozLz4Container(json);

        var result = MozLz4.Decompress(container);

        Assert.Equal(json, Encoding.UTF8.GetString(result));
    }

    [Fact]
    public void Rejects_a_bad_magic_without_throwing_an_unrelated_exception_type()
    {
        var bad = Encoding.ASCII.GetBytes("notmozlz4-container-bytes-000000");
        Assert.Throws<InvalidDataException>(() => MozLz4.Decompress(bad));
    }

    [Fact]
    public void Rejects_a_truncated_container_without_reading_out_of_bounds()
    {
        // Untrusted-input defense (§0.2): a truncated/adversarial file must throw a contained
        // exception, never an unhandled IndexOutOfRangeException from a raw array read.
        var truncated = "mozLz40\0"u8.ToArray().Concat(new byte[] { 0x05, 0x00, 0x00, 0x00 }).ToArray();
        var ex = Record.Exception(() => MozLz4.Decompress(truncated));
        Assert.IsType<InvalidDataException>(ex);
    }
}
