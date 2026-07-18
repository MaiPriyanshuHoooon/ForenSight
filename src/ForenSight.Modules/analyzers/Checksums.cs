using System.Security.Cryptography;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Step-2 checksum validators for the PII engine's two-step rule (Planning.md §10.1,
/// docs/gateways/keyword-hash.md §4 "PII engine -> Medium, promoted to High only after Step-2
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
    public static bool Base58CheckBitcoin(string address)
    {
        if (string.IsNullOrEmpty(address) || address.Length is < 25 or > 35)
            return false;

        // Decode base58 into a big-endian byte buffer.
        var bytes = new byte[address.Length]; // upper bound; base58 never expands beyond input length in bytes
        var length = 0;
        foreach (var c in address)
        {
            var digit = Base58Alphabet.IndexOf(c);
            if (digit < 0)
                return false; // not valid base58 — fails closed, no exception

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
                    return false;
                bytes[length++] = (byte)(carry & 0xFF);
                carry >>= 8;
            }
        }

        // Leading '1' characters encode leading zero bytes.
        var leadingZeros = 0;
        foreach (var c in address)
        {
            if (c != '1')
                break;
            leadingZeros++;
        }

        var decoded = new byte[leadingZeros + length];
        for (var i = 0; i < length; i++)
            decoded[leadingZeros + i] = bytes[length - 1 - i];

        if (decoded.Length < 5) // version(1) + payload + checksum(4), minimum sane size
            return false;

        var payloadAndVersion = decoded.AsSpan(0, decoded.Length - 4);
        var checksum = decoded.AsSpan(decoded.Length - 4, 4);

        var hash1 = SHA256.HashData(payloadAndVersion);
        var hash2 = SHA256.HashData(hash1);
        return hash2.AsSpan(0, 4).SequenceEqual(checksum);
    }

    private const string Bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    /// <summary>BIP-0173 bech32 checksum verification for native SegWit Bitcoin addresses
    /// ("bc1..."). Only checks the polymod checksum (address validity), not that it is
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

        return VerifyPolymod(hrp, values);
    }

    private static bool VerifyPolymod(string hrp, int[] data)
    {
        var expanded = new List<int>();
        foreach (var c in hrp)
            expanded.Add(c >> 5);
        expanded.Add(0);
        foreach (var c in hrp)
            expanded.Add(c & 31);
        expanded.AddRange(data);

        return Polymod(expanded) == 1;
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
