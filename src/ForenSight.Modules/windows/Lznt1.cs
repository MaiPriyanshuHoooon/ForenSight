using System.Buffers.Binary;

namespace ForenSight.Modules.Windows;

/// <summary>
/// LZNT1 decompression — the algorithm NTFS uses for compressed $DATA (MS-XCA §2.5).
///
/// WHY THIS EXISTS. <see cref="WindowsRawVolumeReader"/> refused any $DATA carrying the Compressed
/// flag, because handing back raw clusters would be plausible-looking WRONG bytes. That refusal was
/// correct but left the caller falling back to the standard file API — which cannot open a file the
/// OS has locked. Measured on the 2026-09-01 Windows sweep: 180 *.evtx were refused as Compressed and
/// 135 of those then failed the API fallback as "used by another process", including Security.evtx,
/// System.evtx and Application.evtx. The event-log capability collected 3,493 records, none of them
/// from a channel an investigator reads. Decompressing here fixes it at the layer that ignores file
/// locks entirely, and repairs every other compressed artifact the reader meets, not just event logs.
///
/// FORMAT. A stream of chunks. Each chunk starts with a 16-bit little-endian header:
/// bits 0-11 are (compressed size - 1), bits 12-14 are a signature, bit 15 set means the chunk body is
/// compressed. A header of 0 ends the stream. An uncompressed body is copied verbatim. A compressed
/// body is a sequence of groups: one flag byte, then 8 items read LSB-first — a clear bit is a literal
/// byte, a set bit is a 16-bit little-endian back-reference. The split between the reference's length
/// and displacement bits WIDENS as the chunk's output grows, which is the part every naive
/// implementation gets wrong: it is recomputed per token from the current output position.
/// </summary>
internal static class Lznt1
{
    /// <summary>A chunk never decompresses to more than 4 KiB — the format's fixed window.</summary>
    private const int MaxChunkOutput = 4096;

    /// <summary>
    /// Decompress <paramref name="source"/>. <paramref name="expectedLength"/> is what the caller
    /// knows the plaintext must be (an NTFS compression unit's uncompressed byte length); the result
    /// is zero-padded up to it, because a unit whose tail is all zeros is stored short. Returns null
    /// if the stream is malformed — never a partial buffer the caller could mistake for real content.
    /// </summary>
    public static byte[]? Decompress(ReadOnlySpan<byte> source, int expectedLength)
    {
        if (expectedLength <= 0)
            return null;

        var output = new byte[expectedLength];
        var written = 0;
        var offset = 0;

        while (offset + 2 <= source.Length)
        {
            var header = BinaryPrimitives.ReadUInt16LittleEndian(source[offset..]);
            if (header == 0)
                break; // explicit end-of-stream

            offset += 2;
            var bodyLength = (header & 0x0FFF) + 1;
            if (offset + bodyLength > source.Length)
                return null; // header claims more body than exists

            var body = source.Slice(offset, bodyLength);
            offset += bodyLength;

            if ((header & 0x8000) == 0)
            {
                // Stored verbatim.
                if (written + body.Length > output.Length)
                    return null;
                body.CopyTo(output.AsSpan(written));
                written += body.Length;
                continue;
            }

            var produced = DecompressChunk(body, output.AsSpan(written));
            if (produced < 0)
                return null;
            written += produced;
        }

        // Short is legal and expected: NTFS stores only as much as it needs and the unit's tail is
        // zeros, which `output` already is. Longer than the unit is not legal.
        return written > expectedLength ? null : output;
    }

    /// <summary>Decompress one compressed chunk body into <paramref name="destination"/>.
    /// Returns bytes written, or -1 on a malformed chunk.</summary>
    private static int DecompressChunk(ReadOnlySpan<byte> body, Span<byte> destination)
    {
        var written = 0;
        var offset = 0;

        while (offset < body.Length)
        {
            var flags = body[offset++];

            for (var bit = 0; bit < 8 && offset < body.Length; bit++)
            {
                if ((flags >> bit & 1) == 0)
                {
                    if (written >= destination.Length)
                        return -1;
                    destination[written++] = body[offset++];
                    continue;
                }

                if (offset + 2 > body.Length)
                    return -1;
                var token = BinaryPrimitives.ReadUInt16LittleEndian(body[offset..]);
                offset += 2;

                // The length/displacement split depends on how much of THIS chunk is already decoded:
                // the further in, the more bits the displacement needs and the fewer length gets.
                var position = written - 1;
                var lengthMask = 0x0FFF;
                var displacementShift = 12;
                while (position >= 0x10)
                {
                    lengthMask >>= 1;
                    displacementShift--;
                    position >>= 1;
                }

                var length = (token & lengthMask) + 3;
                var displacement = (token >> displacementShift) + 1;

                if (displacement > written || written + length > destination.Length || written + length > MaxChunkOutput)
                    return -1;

                // Byte-at-a-time on purpose: the ranges legitimately OVERLAP (a run of one repeated
                // byte is encoded as displacement 1, length n), so a block copy would be wrong.
                for (var i = 0; i < length; i++, written++)
                    destination[written] = destination[written - displacement];
            }
        }

        return written;
    }
}
