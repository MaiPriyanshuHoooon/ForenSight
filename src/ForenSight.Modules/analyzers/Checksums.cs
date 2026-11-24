using System.Numerics;
using System.Security.Cryptography;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Step-2 checksum validators for the PII engine's two-step rule (Planning.md §10.1,
/// docs/decisions/keyword-hash.md §4 "PII engine -> Medium, promoted to High only after Step-2
/// checksum validation passes"). Each validator is a pure function over an already-regex-matched,
/// untrusted string — no target/network access, bounded work, never throws on malformed input.
/// </summary>
internal static class Checksums
{
    /// <summary>Luhn (mod-10) check for credit-card-shaped digit strings. Strips spaces/dashes
    /// first (matched values keep their original separators).</summary>
    public static bool Luhn(string digitsWithSeparators)
    {
        Span<char> digits = stackalloc char[32];
        var n = 0;
        foreach (var c in digitsWithSeparators)
        {
            if (char.IsAsciiDigit(c))
            {
                if (n >= digits.Length)
                    return false; // absurdly long "card number" — not a real one, fail closed
                digits[n++] = c;
            }
        }
        if (n is < 13 or > 19)
            return false;

        var sum = 0;
        var doubleDigit = false;
        for (var i = n - 1; i >= 0; i--)
        {
            var d = digits[i] - '0';
            if (doubleDigit)
            {
                d *= 2;
                if (d > 9)
                    d -= 9;
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return sum % 10 == 0;
    }

    private const string Base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    /// <summary>Base58Check verification for legacy Bitcoin addresses (BIP-0013-style: version
    /// byte + payload + 4-byte double-SHA256 checksum, all base58-encoded). Returns false for
    /// anything that fails to decode or whose checksum doesn't match — never throws on hostile
    /// input.</summary>
    // Verhoeff multiplication (d), permutation (p) and inverse tables — the standard published
    // tables for the algorithm, not tuned constants. UIDAI specifies Verhoeff as the Aadhaar check
    // digit, and unlike Luhn it catches transposition errors, which is exactly the error class OCR
    // produces when it misreads a digit pair off a scanned card.
    private static readonly int[,] VerhoeffD =
    {
        {0,1,2,3,4,5,6,7,8,9},{1,2,3,4,0,6,7,8,9,5},{2,3,4,0,1,7,8,9,5,6},{3,4,0,1,2,8,9,5,6,7},
        {4,0,1,2,3,9,5,6,7,8},{5,9,8,7,6,0,4,3,2,1},{6,5,9,8,7,1,0,4,3,2},{7,6,5,9,8,2,1,0,4,3},
        {8,7,6,5,9,3,2,1,0,4},{9,8,7,6,5,4,3,2,1,0},
    };

    private static readonly int[,] VerhoeffP =
    {
        {0,1,2,3,4,5,6,7,8,9},{1,5,7,6,2,8,3,0,9,4},{5,8,0,3,7,9,6,1,4,2},{8,9,1,6,0,4,3,5,2,7},
        {9,4,5,3,1,2,6,8,7,0},{4,2,8,6,5,7,3,9,0,1},{2,7,9,3,8,0,6,4,1,5},{7,0,4,6,9,1,3,2,5,8},
    };

    /// <summary>
    /// Verhoeff check-digit validation for a 12-digit Aadhaar number (separators ignored).
    ///
    /// This is the false-positive filter for the single highest-volume Indian identifier. A bare
    /// "12 digits starting 2-9" pattern matches an enormous amount of ordinary evidence — order
    /// numbers, timestamps, serials — and a real scan produced over a thousand mostly-worthless
    /// Medium PII hits. Verhoeff rejects ~90% of random 12-digit runs, so a validated hit means
    /// something and an unvalidated one can be scored lower instead of being dropped (never dropped:
    /// OCR misreads a digit often enough that discarding failures would lose real cards).
    /// </summary>
    public static bool Verhoeff(string digitsWithSeparators)
    {
        var c = 0;
        var position = 0;
        // Verhoeff processes right-to-left, position 0 being the check digit itself.
        for (var i = digitsWithSeparators.Length - 1; i >= 0; i--)
        {
            var ch = digitsWithSeparators[i];
            if (ch is ' ' or '-')
                continue;
            if (ch is < '0' or > '9')
                return false;
            c = VerhoeffD[c, VerhoeffP[position % 8, ch - '0']];
            position++;
        }
        return position == 12 && c == 0;
    }

    public static bool Base58CheckBitcoin(string address)
    {
        if (string.IsNullOrEmpty(address) || address.Length is < 25 or > 35)
            return false;

        var decoded = Base58Decode(address);
        if (decoded is null || decoded.Length < 5) // version(1) + payload + checksum(4), minimum sane size
            return false;

        var payloadAndVersion = decoded.AsSpan(0, decoded.Length - 4);
        var checksum = decoded.AsSpan(decoded.Length - 4, 4);

        var hash1 = SHA256.HashData(payloadAndVersion);
        var hash2 = SHA256.HashData(hash1);
        return hash2.AsSpan(0, 4).SequenceEqual(checksum);
    }

    /// <summary>Raw base58 decode (no checksum step). Returns null on any character outside the
    /// alphabet — fails closed, never throws, same posture as every other validator here.</summary>
    private static byte[]? Base58Decode(string value)
    {
        // Decode base58 into a little-endian byte buffer, then reverse. Base58 never expands
        // beyond the input length in bytes, so the input length is a safe upper bound.
        var bytes = new byte[value.Length];
        var length = 0;
        foreach (var c in value)
        {
            var digit = Base58Alphabet.IndexOf(c);
            if (digit < 0)
                return null;

            var carry = digit;
            for (var i = 0; i < length; i++)
            {
                carry += bytes[i] * 58;
                bytes[i] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
            while (carry > 0)
            {
                if (length >= bytes.Length)
                    return null;
                bytes[length++] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
        }

        // Leading '1' characters encode leading zero bytes.
        var leadingZeros = 0;
        foreach (var c in value)
        {
            if (c != '1')
                break;
            leadingZeros++;
        }

        var decoded = new byte[leadingZeros + length];
        for (var i = 0; i < length; i++)
            decoded[leadingZeros + i] = bytes[length - 1 - i];
        return decoded;
    }

    /// <summary>A Solana account address is a raw ed25519 public key in base58 — no version byte and
    /// no checksum. The decode-to-32-bytes test is an ADMISSION filter only: it is a length test in
    /// other units, not a validator. Measured on the real macOS sweep (M0-R, 2026-09-22),
    /// <b>95.06% of RANDOM 43-character base58 strings decode to exactly 32 bytes</b> — 43 ×
    /// log(58)/log(256) ≈ 31.5 — so it has essentially no discriminating power at the length the
    /// pattern matches. Use <see cref="Ed25519IsOnCurve"/> to decide whether a hit is real.</summary>
    public static bool Base58Is32Bytes(string address) =>
        Base58Decode(address) is { Length: 32 };

    /// <summary>
    /// True when <paramref name="address"/> decodes to 32 bytes that decompress to a point actually
    /// ON the ed25519 curve — the real, deterministic property every Solana account address has and
    /// base58-shaped junk does not. Solana carries no checksum, so this stands in for one: an
    /// ed25519 public key IS a compressed curve point, and roughly half of all 32-byte values are
    /// not on the curve at all.
    ///
    /// WHY THIS EXISTS (M-FINDING-4). The 32-byte length test was wired into the pattern table's
    /// <c>Checksum:</c> slot, so it promoted EVERY Solana-shaped match to HIGH. Measured on the real
    /// macOS sweep: <b>314 Solana-kind hits, all 314 at High</b>, and most were Google <c>ved=</c>
    /// and OAuth consent parameters read out of document text. This check takes 314 → 229; the
    /// URL-context guard at the pattern's call site takes the last 5. <b>224 survive, and they are
    /// real</b> — 55 distinct addresses including USDC (<c>EPjFWdd5…</c>), USDT (<c>Es9vMFrz…</c>),
    /// Wrapped SOL, Jupiter and Jito, found in a wallet's token map. Net: <b>90 removed</b>, and
    /// High-severity PII 2,584 → 2,494.
    ///
    /// Bitcoin, Ethereum and Tron are NOT affected — they have real checksums and their detectors
    /// claim those spans before this pattern runs. (They share the <c>CRYPTO</c> entity label in the
    /// report, which is why the first reading of this finding overstated it: filtering the exhibit
    /// on that label counts all four chains.)
    ///
    /// Decompression per RFC 8032 §5.1.3: the low 255 bits are y, and x² = (y²−1)/(dy²+1) mod p must
    /// be a quadratic residue. Euler's criterion decides that without extracting a root, so no
    /// square-root implementation is needed and the work is one modular exponentiation.
    ///
    /// CEILING, disclosed rather than hidden: a Program Derived Address is deliberately OFF-curve and
    /// is therefore NOT recognised here. A PDA is a program-owned account, not a person's wallet, so
    /// missing it costs no user-attributable evidence — but it is a real limit, not a claim of
    /// completeness.
    /// </summary>
    public static bool Ed25519IsOnCurve(string address)
    {
        if (Base58Decode(address) is not { Length: 32 } bytes)
            return false;

        // y is the low 255 bits, little-endian; the top bit is x's sign and plays no part here.
        var y = new BigInteger(bytes, isUnsigned: true, isBigEndian: false) & ((BigInteger.One << 255) - 1);
        if (y >= Ed25519P)
            return false;

        var y2 = y * y % Ed25519P;
        var u = Mod(y2 - 1);                       // numerator   y² − 1
        var v = Mod(Ed25519D * y2 + 1);            // denominator d·y² + 1
        if (v.IsZero)
            return false;

        var x2 = Mod(u * BigInteger.ModPow(v, Ed25519P - 2, Ed25519P));
        // x² == 0 is the valid point (0, ±1); otherwise x² must be a quadratic residue mod p.
        return x2.IsZero || BigInteger.ModPow(x2, (Ed25519P - 1) / 2, Ed25519P).IsOne;
    }

    /// <summary>The ed25519 field prime, 2^255 − 19.</summary>
    private static readonly BigInteger Ed25519P = (BigInteger.One << 255) - 19;

    /// <summary>The ed25519 curve constant d = −121665/121666 mod p.</summary>
    private static readonly BigInteger Ed25519D =
        Mod(-121665 * BigInteger.ModPow(121666, Ed25519P - 2, Ed25519P));

    /// <summary>Non-negative remainder mod p — BigInteger's % keeps the sign of the dividend.</summary>
    private static BigInteger Mod(BigInteger value)
    {
        var r = value % Ed25519P;
        return r.Sign < 0 ? r + Ed25519P : r;
    }

    /// <summary>ISO 13616 IBAN mod-97 check: move the first four characters to the end, map every
    /// letter to its two-digit ordinal (A=10 … Z=35), and the resulting integer mod 97 must be 1.
    /// Computed digit-by-digit so a 34-character IBAN never needs a big-integer type.</summary>
    public static bool IbanMod97(string ibanWithSeparators)
    {
        Span<char> compact = stackalloc char[34];
        var n = 0;
        foreach (var c in ibanWithSeparators)
        {
            if (c is ' ' or '-')
                continue;
            if (n >= compact.Length || !char.IsAsciiLetterOrDigit(c))
                return false;
            compact[n++] = char.ToUpperInvariant(c);
        }
        if (n is < 15 or > 34)
            return false;

        var remainder = 0;
        for (var i = 0; i < n; i++)
        {
            var c = compact[(i + 4) % n]; // the first four characters rotate to the end
            if (char.IsAsciiDigit(c))
            {
                remainder = (remainder * 10 + (c - '0')) % 97;
            }
            else
            {
                var ordinal = c - 'A' + 10;
                remainder = (remainder * 100 + ordinal) % 97;
            }
        }
        return remainder == 1;
    }

    /// <summary>GSTIN (India, GST Network specification) 15th-character check: base-36 value of
    /// each of the first 14 characters, alternately weighted 1 and 2, each product folded
    /// (quotient + remainder over 36), summed, and the check character is the base-36 digit that
    /// brings the total to a multiple of 36.</summary>
    public static bool Gstin(string value)
    {
        const string Base36 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        if (value.Length != 15)
            return false;

        var sum = 0;
        for (var i = 0; i < 14; i++)
        {
            var digit = Base36.IndexOf(char.ToUpperInvariant(value[i]));
            if (digit < 0)
                return false;
            var product = digit * (i % 2 == 0 ? 1 : 2);
            sum += (product / 36) + (product % 36);
        }
        var expected = Base36[(36 - (sum % 36)) % 36];
        return char.ToUpperInvariant(value[14]) == expected;
    }

    private const string Bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    /// <summary>SegWit address checksum: BIP-0173 bech32 for witness v0 ("bc1q…"), BIP-0350 bech32m for
    /// v1+ ("bc1p…" Taproot). Only checks the polymod checksum (address validity), not that it is
    /// specifically a "bc" mainnet address beyond the caller's own regex prefix match.</summary>
    public static bool Bech32Checksum(string address)
    {
        var lower = address.ToLowerInvariant();
        if (lower != address && address.ToUpperInvariant() != address)
            return false; // bech32 forbids mixed case

        var sepIndex = lower.LastIndexOf('1');
        if (sepIndex < 1 || sepIndex + 7 > lower.Length)
            return false;

        var hrp = lower[..sepIndex];
        var dataPart = lower[(sepIndex + 1)..];

        var values = new int[dataPart.Length];
        for (var i = 0; i < dataPart.Length; i++)
        {
            var idx = Bech32Alphabet.IndexOf(dataPart[i]);
            if (idx < 0)
                return false;
            values[i] = idx;
        }

        // Witness v0 uses the bech32 constant 1; v1-v16 must use bech32m (BIP-350), never bech32.
        var expectedConstant = values[0] == 0 ? 1 : Bech32mConstant;
        return HrpPolymod(hrp, values) == expectedConstant;
    }

    private const int Bech32mConstant = 0x2bc830a3;

    private static int HrpPolymod(string hrp, int[] data)
    {
        var expanded = new List<int>();
        foreach (var c in hrp)
            expanded.Add(c >> 5);
        expanded.Add(0);
        foreach (var c in hrp)
            expanded.Add(c & 31);
        expanded.AddRange(data);

        return Polymod(expanded);
    }

    private static readonly int[] Generator = { 0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3 };

    private static int Polymod(List<int> values)
    {
        var chk = 1;
        foreach (var v in values)
        {
            var top = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ v;
            for (var i = 0; i < 5; i++)
            {
                if (((top >> i) & 1) != 0)
                    chk ^= Generator[i];
            }
        }
        return chk;
    }

    /// <summary>EIP-55 mixed-case checksum for Ethereum addresses. Per spec, an address that is
    /// entirely lowercase or entirely uppercase carries no checksum information (either could be
    /// valid or a typo) — the caller keeps those at Medium rather than promoting; only a
    /// correctly-cased mixed address promotes to High.</summary>
    public static bool Eip55(string address)
    {
        if (address.Length != 42 || !address.StartsWith("0x", StringComparison.Ordinal))
            return false;

        var hex = address[2..];
        if (hex == hex.ToLowerInvariant() || hex == hex.ToUpperInvariant())
            return false; // no checksum info present — not eligible for promotion

        var hashHex = Convert.ToHexString(Keccak256.Hash(System.Text.Encoding.ASCII.GetBytes(hex.ToLowerInvariant()))).ToLowerInvariant();

        for (var i = 0; i < hex.Length; i++)
        {
            var c = hex[i];
            if (!char.IsAsciiLetter(c))
                continue;
            var nibble = Convert.ToInt32(hashHex[i].ToString(), 16);
            var shouldBeUpper = nibble >= 8;
            if (shouldBeUpper != char.IsUpper(c))
                return false;
        }
        return true;
    }
}
