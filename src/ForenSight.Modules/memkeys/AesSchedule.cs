using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace ForenSight.Modules.MemKeys;

/// <summary>AES key-schedule search (aeskeyfind-style, exact match: a live dump has no bit decay) and the schedule expansion itself.</summary>
internal static class AesSchedule
{
    internal static readonly byte[] Sbox = MakeSbox();

    // Standard generation of the Rijndael S-box from GF(2^8) inverses (checked in tests against S[0]=0x63, S[0x53]=0xED).
    private static byte[] MakeSbox()
    {
        var s = new byte[256];
        byte p = 1, q = 1;
        do
        {
            p = (byte)(p ^ (p << 1) ^ ((p & 0x80) != 0 ? 0x1B : 0));
            q ^= (byte)(q << 1); q ^= (byte)(q << 2); q ^= (byte)(q << 4);
            if ((q & 0x80) != 0) q ^= 0x09;
            static byte Rot(byte v, int n) => (byte)((v << n) | (v >> (8 - n)));
            s[p] = (byte)(q ^ Rot(q, 1) ^ Rot(q, 2) ^ Rot(q, 3) ^ Rot(q, 4) ^ 0x63);
        } while (p != 1);
        s[0] = 0x63;
        return s;
    }

    public static int ScheduleLength(int keyLength) => 16 * (keyLength / 4 + 7);

    /// <summary>The full encryption key schedule for a 16, 24 or 32 byte key, in FIPS-197 byte order.</summary>
    public static byte[] Expand(ReadOnlySpan<byte> key)
    {
        var nk = key.Length / 4;
        var words = 4 * (nk + 7);
        var w = new byte[words * 4];
        key.CopyTo(w);
        byte rcon = 1;
        Span<byte> t = stackalloc byte[4];
        for (var i = nk; i < words; i++)
        {
            w.AsSpan((i - 1) * 4, 4).CopyTo(t);
            if (i % nk == 0)
            {
                var t0 = t[0];
                t[0] = (byte)(Sbox[t[1]] ^ rcon); t[1] = Sbox[t[2]]; t[2] = Sbox[t[3]]; t[3] = Sbox[t0];
                rcon = (byte)((rcon << 1) ^ ((rcon & 0x80) != 0 ? 0x1B : 0));
            }
            else if (nk > 6 && i % nk == 4)
                for (var j = 0; j < 4; j++) t[j] = Sbox[t[j]];
            for (var j = 0; j < 4; j++) w[i * 4 + j] = (byte)(w[(i - nk) * 4 + j] ^ t[j]);
        }
        return w;
    }

    /// <summary>Finds schedules starting at 4-byte aligned offsets in [start, buf.Length). Calls <paramref name="hit"/> with the offset and the key. Returns the zero bytes skipped.</summary>
    public static long Scan(ReadOnlySpan<byte> buf, int start, Action<int, byte[]> hit)
    {
        long zeroSkipped = 0;
        start = (start + 3) & ~3;
        var sbox = Sbox;
        ref var r = ref MemoryMarshal.GetReference(buf);
        var limit = buf.Length - 36;   // the longest prefilter reads 36 bytes ahead
        for (var i = start; i <= limit;)
        {
            if ((i & 4095) == 0 && i + 4096 <= buf.Length && buf.Slice(i, 4096).IndexOfAnyExcept((byte)0) < 0)
            {
                zeroSkipped += 4096; i += 4096; continue;
            }
            var b0 = Unsafe.Add(ref r, i);
            // The first byte of word nk is w0 ^ S[b1 of word nk-1] ^ 0x01; one lookup rejects 255 of 256 offsets per key size.
            if ((byte)(b0 ^ sbox[Unsafe.Add(ref r, i + 29)] ^ 1) == Unsafe.Add(ref r, i + 32)) Try(buf, i, 32, hit);
            if ((byte)(b0 ^ sbox[Unsafe.Add(ref r, i + 21)] ^ 1) == Unsafe.Add(ref r, i + 24)) Try(buf, i, 24, hit);
            if ((byte)(b0 ^ sbox[Unsafe.Add(ref r, i + 13)] ^ 1) == Unsafe.Add(ref r, i + 16)) Try(buf, i, 16, hit);
            i += 4;
        }
        return zeroSkipped;
    }

    private static void Try(ReadOnlySpan<byte> buf, int i, int keyLen, Action<int, byte[]> hit)
    {
        var total = ScheduleLength(keyLen);
        if (i + total > buf.Length) return;
        var key = buf.Slice(i, keyLen);
        if (!PlausibleKey(key)) return;
        if (Expand(key).AsSpan().SequenceEqual(buf.Slice(i, total))) hit(i, key.ToArray());
    }

    // Zeroed or patterned memory expands to a valid-looking schedule; a real key has spread-out bytes.
    internal static bool PlausibleKey(ReadOnlySpan<byte> key)
    {
        Span<int> seen = stackalloc int[256];
        var distinct = 0;
        foreach (var b in key) if (seen[b]++ == 0) distinct++;
        if (distinct < 8) return false;
        double h = 0;
        foreach (var c in seen) if (c > 0) { var p = (double)c / key.Length; h -= p * Math.Log2(p); }
        return h >= 0.7 * Math.Log2(key.Length);
    }
}

/// <summary>AES-XTS over 512-byte sectors, for in-memory trial decryption only (nothing is mounted or written).</summary>
internal static class Xts
{
    public static byte[] Decrypt(ReadOnlySpan<byte> dataKey, ReadOnlySpan<byte> tweakKey, ReadOnlySpan<byte> cipher, long sector) => Run(dataKey, tweakKey, cipher, sector, false);
    public static byte[] Encrypt(ReadOnlySpan<byte> dataKey, ReadOnlySpan<byte> tweakKey, ReadOnlySpan<byte> plain, long sector) => Run(dataKey, tweakKey, plain, sector, true);

    private static byte[] Run(ReadOnlySpan<byte> k1, ReadOnlySpan<byte> k2, ReadOnlySpan<byte> input, long sector, bool encrypt)
    {
        using var data = Aes.Create();
        using var tweakAes = Aes.Create();
        data.Key = k1.ToArray();
        tweakAes.Key = k2.ToArray();
        var t = new byte[16];
        BitConverter.GetBytes(sector).CopyTo(t, 0);
        t = tweakAes.EncryptEcb(t, PaddingMode.None);
        var tweaks = new byte[input.Length];
        for (var off = 0; off < input.Length; off += 16)
        {
            t.CopyTo(tweaks, off);
            var carry = 0;
            for (var j = 0; j < 16; j++) { var c = (t[j] >> 7) & 1; t[j] = (byte)((t[j] << 1) | carry); carry = c; }
            if (carry != 0) t[0] ^= 0x87;
        }
        var buf = new byte[input.Length];
        for (var i = 0; i < buf.Length; i++) buf[i] = (byte)(input[i] ^ tweaks[i]);
        var mid = encrypt ? data.EncryptEcb(buf, PaddingMode.None) : data.DecryptEcb(buf, PaddingMode.None);
        for (var i = 0; i < mid.Length; i++) mid[i] ^= tweaks[i];
        return mid;
    }
}
