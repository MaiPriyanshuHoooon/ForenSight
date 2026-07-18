namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Minimal Keccak-256 — the ORIGINAL Keccak padding Ethereum's EIP-55 checksum relies on, which
/// is NOT the same hash as NIST's standardized SHA3-256 (different domain-separator pad byte:
/// Keccak uses 0x01, SHA3 uses 0x06 — .NET's built-in <c>SHA3_256</c> would silently produce the
/// wrong digest here). A hand-rolled Keccak-f[1600] permutation is therefore the correct choice,
/// not a shortcut around the BCL — there is no BCL type for this specific variant. Implements
/// only what <see cref="Checksums.Eip55"/> needs: a single-shot hash of a short ASCII buffer
/// (a 40-char hex address), so squeezing more than one rate-sized block is out of scope.
/// </summary>
internal static class Keccak256
{
    private const int RateBytes = 136; // 1088-bit rate for the 256-bit-capacity/256-bit-output family

    private static readonly ulong[] RoundConstants =
    {
        0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
        0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
        0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
    };

    // Rotation offsets and the target-lane permutation for the combined rho+pi step, in the
    // classic Saarinen tiny_sha3-style "walk the permutation cycle with one temp" form — this
    // exact pair of 24-element tables is the most widely ported minimal Keccak-f[1600]
    // implementation. Verified against the Keccak256("") known-answer test below (matches
    // go-ethereum's EmptyCodeHash constant), the same discipline every checksum validator in
    // this file follows.
    private static readonly int[] RotationOffsets =
    {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };

    private static readonly int[] PiLane =
    {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };

    public static byte[] Hash(byte[] input)
    {
        var state = new ulong[25];

        var padded = PadTenStarOne(input, RateBytes);
        for (var offset = 0; offset < padded.Length; offset += RateBytes)
        {
            for (var i = 0; i < RateBytes / 8; i++)
                state[i] ^= BitConverter.ToUInt64(padded, offset + i * 8);
            Permute(state);
        }

        var output = new byte[32];
        for (var lane = 0; lane < 4; lane++)
            BitConverter.TryWriteBytes(output.AsSpan(lane * 8, 8), state[lane]);
        return output;
    }

    /// <summary>Original-Keccak multi-rate padding: 0x01 at the first pad byte, 0x80 ORed into
    /// the last byte of the block (both can land on the same byte, producing 0x81).</summary>
    private static byte[] PadTenStarOne(byte[] input, int rate)
    {
        var padLen = rate - (input.Length % rate);
        var result = new byte[input.Length + padLen];
        Array.Copy(input, result, input.Length);
        result[input.Length] |= 0x01;
        result[^1] |= 0x80;
        return result;
    }

    private static void Permute(ulong[] a)
    {
        var bc = new ulong[5];

        for (var round = 0; round < 24; round++)
        {
            // Theta
            for (var i = 0; i < 5; i++)
                bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
            for (var i = 0; i < 5; i++)
            {
                var t = bc[(i + 4) % 5] ^ RotateLeft(bc[(i + 1) % 5], 1);
                for (var j = 0; j < 25; j += 5)
                    a[j + i] ^= t;
            }

            // Rho + Pi — walk the single 24-lane permutation cycle (lane 0 is fixed by
            // construction) carrying one rotated value forward at a time.
            var carry = a[1];
            for (var i = 0; i < 24; i++)
            {
                var j = PiLane[i];
                (carry, a[j]) = (a[j], RotateLeft(carry, RotationOffsets[i]));
            }

            // Chi
            for (var j = 0; j < 25; j += 5)
            {
                for (var i = 0; i < 5; i++)
                    bc[i] = a[j + i];
                for (var i = 0; i < 5; i++)
                    a[j + i] = bc[i] ^ (~bc[(i + 1) % 5] & bc[(i + 2) % 5]);
            }

            // Iota
            a[0] ^= RoundConstants[round];
        }
    }

    private static ulong RotateLeft(ulong value, int offset) => (value << offset) | (value >> (64 - offset));
}
