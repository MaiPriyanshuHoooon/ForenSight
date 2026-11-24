namespace ForenSight.Modules.Common;

/// <summary>
/// Decoder for Mozilla's "mozLz40" container (Firefox <c>sessionstore.jsonlz4</c> and other
/// <c>*.jsonlz4</c> files): an 8-byte magic <c>"mozLz40\0"</c>, a 4-byte little-endian
/// uncompressed size, then exactly one raw LZ4 **block** (not the framed/streaming format).
/// Implemented in-process per docs/decisions/browser-artifacts.md §"Firefox" — no new NuGet
/// dependency for one small, well-documented block format.
///
/// The input is untrusted target data (§0.2): every offset is bounds-checked before use and a
/// malformed block throws a contained <see cref="InvalidDataException"/> rather than reading
/// or writing out of bounds.
/// </summary>
internal static class MozLz4
{
    private static readonly byte[] Magic = "mozLz40\0"u8.ToArray();

    /// <summary>Returns the decompressed JSON bytes, or throws <see cref="InvalidDataException"/>
    /// if the magic/header/block is malformed.</summary>
    public static byte[] Decompress(byte[] container)
    {
        if (container.Length < 12 || !container.AsSpan(0, 8).SequenceEqual(Magic))
            throw new InvalidDataException("Not a mozLz40 container (bad magic).");

        var uncompressedSize = BitConverter.ToInt32(container, 8);
        if (uncompressedSize < 0 || uncompressedSize > 512 * 1024 * 1024) // sanity cap — untrusted input
            throw new InvalidDataException($"Implausible mozLz40 uncompressed size: {uncompressedSize}.");

        return DecompressBlock(container, 12, uncompressedSize);
    }

    /// <summary>Minimal LZ4 block-format decompressor (no frame headers/checksums — those
    /// belong to the LZ4 *frame* format, which mozLz40 does not use).</summary>
    private static byte[] DecompressBlock(byte[] input, int inputOffset, int outputLength)
    {
        var output = new byte[outputLength];
        int ip = inputOffset;
        int op = 0;

        while (ip < input.Length)
        {
            byte token = input[ip++];

            int literalLength = token >> 4;
            if (literalLength == 15)
            {
                byte b;
                do { b = ReadByte(input, ref ip); literalLength += b; } while (b == 255);
            }
            if (literalLength > 0)
            {
                RequireRange(ip, literalLength, input.Length, "literal run");
                RequireRange(op, literalLength, output.Length, "literal write");
                Array.Copy(input, ip, output, op, literalLength);
                ip += literalLength;
                op += literalLength;
            }

            // The final sequence of a block is literals-only (no trailing match).
            if (ip >= input.Length || op >= outputLength)
                break;

            RequireRange(ip, 2, input.Length, "match offset");
            int matchOffset = input[ip] | (input[ip + 1] << 8);
            ip += 2;
            if (matchOffset == 0 || matchOffset > op)
                throw new InvalidDataException("Invalid LZ4 match offset.");

            int matchLength = token & 0x0F;
            if (matchLength == 15)
            {
                byte b;
                do { b = ReadByte(input, ref ip); matchLength += b; } while (b == 255);
            }
            matchLength += 4; // LZ4 minimum match length

            RequireRange(op, matchLength, output.Length, "match write");
            int matchStart = op - matchOffset;
            for (var i = 0; i < matchLength; i++)
                output[op + i] = output[matchStart + i];
            op += matchLength;
        }

        // A well-formed block always fills exactly `outputLength` bytes. Falling out of the
        // loop early (truncated/adversarial input) would otherwise silently return a
        // zero-padded buffer instead of failing — a truncated container must be a loud error,
        // not quietly-wrong JSON handed to the parser downstream.
        if (op != outputLength)
            throw new InvalidDataException($"Truncated LZ4 block: produced {op} of {outputLength} declared bytes.");

        return output;
    }

    private static byte ReadByte(byte[] input, ref int ip)
    {
        if (ip >= input.Length)
            throw new InvalidDataException("Truncated LZ4 length sequence.");
        return input[ip++];
    }

    private static void RequireRange(int offset, int length, int bufferLength, string what)
    {
        if (offset < 0 || length < 0 || offset + (long)length > bufferLength)
            throw new InvalidDataException($"LZ4 {what} out of range.");
    }
}
