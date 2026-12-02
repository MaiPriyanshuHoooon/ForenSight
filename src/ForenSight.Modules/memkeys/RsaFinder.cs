using System.Numerics;
using System.Security.Cryptography;

namespace ForenSight.Modules.MemKeys;

internal sealed record RsaKey(int Bits, byte[] Der, string PublicFingerprint);

/// <summary>Finds RSA private keys in memory: PKCS#1 DER (also what PKCS#8 wraps) and CNG RSA2/RSA3 blobs. A key counts only when p*q equals the modulus exactly.</summary>
internal static class RsaFinder
{
    public const int MaxKeyBytes = 2600;   // a 4096-bit CRT key is about 2350 bytes

    public static void Scan(ReadOnlySpan<byte> buf, int start, Action<int, RsaKey> hit)
    {
        // DER: SEQUENCE { INTEGER 0, ... } begins ... 02 01 00 02 (version 0, then the modulus INTEGER).
        ReadOnlySpan<byte> der = stackalloc byte[] { 0x02, 0x01, 0x00, 0x02 };
        var from = Math.Max(start, 0);
        while (from < buf.Length)
        {
            var at = buf[from..].IndexOf(der);
            if (at < 0) break;
            var pos = from + at;
            from = pos + 1;
            foreach (var hdr in new[] { 4, 3 })   // header is 30 82 hh ll or 30 81 ll
            {
                var s = pos - hdr;
                if (s < 0) continue;
                if (TryDer(buf, s, out var key, out _)) { hit(s, key!); break; }
            }
        }
        ScanCng(buf, start, "RSA2"u8, hit);
        ScanCng(buf, start, "RSA3"u8, hit);
    }

    private static void ScanCng(ReadOnlySpan<byte> buf, int start, ReadOnlySpan<byte> magic, Action<int, RsaKey> hit)
    {
        var f = Math.Max(start, 0);
        while (f < buf.Length)
        {
            var at = buf[f..].IndexOf(magic);
            if (at < 0) break;
            var pos = f + at;
            f = pos + 1;
            if (TryCng(buf, pos, out var key)) hit(pos, key!);
        }
    }

    private static bool TryDer(ReadOnlySpan<byte> b, int s, out RsaKey? key, out int total)
    {
        key = null; total = 0;
        if (s < 0 || s + 4 > b.Length || b[s] != 0x30) return false;
        int bodyLen, hdr;
        if (b[s + 1] == 0x82) { bodyLen = (b[s + 2] << 8) | b[s + 3]; hdr = 4; }
        else if (b[s + 1] == 0x81) { bodyLen = b[s + 2]; hdr = 3; }
        else return false;
        total = hdr + bodyLen;
        if (bodyLen < 200 || total > MaxKeyBytes || s + total > b.Length) return false;
        var p = s + hdr;
        var end = s + total;
        if (!Hdr(b, ref p, end, out var vl, out _) || p + vl > end) return false;   // version
        p += vl;
        var ints = new BigInteger[8];
        for (var k = 0; k < 8; k++)
            if (!IntBig(b, ref p, end, out ints[k])) return false;
        var (n, e, d, pr, q) = (ints[0], ints[1], ints[2], ints[3], ints[4]);
        if (p != end || !Valid(n, e, d, pr, q)) return false;
        var bits = (int)n.GetBitLength();
        key = new RsaKey(bits, b.Slice(s, total).ToArray(), Fingerprint(n, e));
        return true;
    }

    private static bool TryCng(ReadOnlySpan<byte> b, int s, out RsaKey? key)
    {
        key = null;
        if (s + 24 > b.Length) return false;
        var full = b[s + 3] == '3';
        var bits = BitConverter.ToInt32(b.Slice(s + 4, 4));
        var cbExp = BitConverter.ToInt32(b.Slice(s + 8, 4));
        var cbMod = BitConverter.ToInt32(b.Slice(s + 12, 4));
        var cbP = BitConverter.ToInt32(b.Slice(s + 16, 4));
        var cbQ = BitConverter.ToInt32(b.Slice(s + 20, 4));
        if (bits is < 1024 or > 4096 || bits % 8 != 0 || cbMod != bits / 8 || cbP != cbMod / 2 || cbQ != cbP || cbExp is < 1 or > 8) return false;
        var need = 24 + cbExp + cbMod + cbP + cbQ + (full ? 3 * cbP + cbMod : 0);
        if (s + need > b.Length) return false;
        var e = Be(b, s + 24, cbExp);
        var n = Be(b, s + 24 + cbExp, cbMod);
        var p = Be(b, s + 24 + cbExp + cbMod, cbP);
        var q = Be(b, s + 24 + cbExp + cbMod + cbP, cbQ);
        if (BigInteger.Remainder(n, 2) == 0 || p <= 1 || q <= 1 || p * q != n || e < 3 || e.IsEven) return false;
        // The blob carries p and q; the private exponent is rebuilt so the key can be exported as PEM.
        var d = ModInverse(e, (p - 1) * (q - 1));
        if (d.IsZero) return false;
        var dp = d % (p - 1); var dq = d % (q - 1); var qi = ModInverse(q, p);
        key = new RsaKey(bits, EncodePkcs1(n, e, d, p, q, dp, dq, qi), Fingerprint(n, e));
        return true;
    }

    private static BigInteger Be(ReadOnlySpan<byte> b, int off, int len) => new(b.Slice(off, len), isUnsigned: true, isBigEndian: true);

    private static bool Valid(BigInteger n, BigInteger e, BigInteger d, BigInteger p, BigInteger q)
    {
        var bits = n.GetBitLength();
        if (bits is < 1024 or > 4096 || n.IsEven || p <= 1 || q <= 1 || p * q != n || e < 3 || e.IsEven || d <= 1) return false;
        return BigInteger.Remainder(e * d, ((p - 1) * (q - 1) / BigInteger.GreatestCommonDivisor(p - 1, q - 1))) == 1;
    }

    private static bool IntBig(ReadOnlySpan<byte> b, ref int p, int end, out BigInteger v)
    {
        v = default;
        if (!Hdr(b, ref p, end, out var len, out _) || len <= 0 || p + len > end) return false;
        v = new BigInteger(b.Slice(p, len), isUnsigned: true, isBigEndian: true);
        p += len;
        return true;
    }

    // Reads `02 len` and leaves p on the first content byte.
    private static bool Hdr(ReadOnlySpan<byte> b, ref int p, int end, out int len, out int hdr)
    {
        len = 0; hdr = 0;
        if (p + 2 > end || b[p] != 0x02) return false;
        var l = b[p + 1];
        if (l < 0x80) { len = l; hdr = 2; }
        else if (l == 0x81 && p + 3 <= end) { len = b[p + 2]; hdr = 3; }
        else if (l == 0x82 && p + 4 <= end) { len = (b[p + 2] << 8) | b[p + 3]; hdr = 4; }
        else return false;
        p += hdr;
        return true;
    }

    private static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        if (m <= 1) return BigInteger.Zero;
        BigInteger m0 = m, x0 = 0, x1 = 1;
        a %= m;
        while (a > 1)
        {
            if (m.IsZero) return BigInteger.Zero;
            var q = a / m;
            (a, m) = (m, a % m);
            (x0, x1) = (x1 - q * x0, x0);
        }
        if (a != 1) return BigInteger.Zero;
        return x1 < 0 ? x1 + m0 : x1;
    }

    private static byte[] Len(int n) => n < 128 ? new[] { (byte)n } : n < 256 ? new byte[] { 0x81, (byte)n } : new byte[] { 0x82, (byte)(n >> 8), (byte)n };

    private static byte[] Tlv(byte tag, byte[] body) => new[] { tag }.Concat(Len(body.Length)).Concat(body).ToArray();

    private static byte[] DerInt(BigInteger v)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length == 0) raw = new byte[] { 0 };
        if ((raw[0] & 0x80) != 0) raw = new byte[] { 0 }.Concat(raw).ToArray();
        return Tlv(0x02, raw);
    }

    internal static byte[] EncodePkcs1(params BigInteger[] parts) =>
        Tlv(0x30, DerInt(0).Concat(parts.SelectMany(DerInt)).ToArray());

    internal static string Fingerprint(BigInteger n, BigInteger e)
    {
        var pub = Tlv(0x30, DerInt(n).Concat(DerInt(e)).ToArray());
        var algo = new byte[] { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
        var bits = new byte[] { 0 }.Concat(pub).ToArray();
        var spki = Tlv(0x30, algo.Concat(Tlv(0x03, bits)).ToArray());
        return "sha256:" + Convert.ToHexString(SHA256.HashData(spki)).ToLowerInvariant();
    }

    public static string ToPem(byte[] pkcs1) =>
        "-----BEGIN RSA PRIVATE KEY-----\n" + Convert.ToBase64String(pkcs1, Base64FormattingOptions.InsertLineBreaks).Replace("\r", "") + "\n-----END RSA PRIVATE KEY-----\n";
}
