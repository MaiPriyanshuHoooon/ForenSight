using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MemKeys;

/// <summary>Read-only header readers and in-memory trial decryption. Nothing is mounted and nothing is written; decrypted bytes are discarded after one signature check.</summary>
internal static class VolumeProbes
{
    internal sealed record LuksInfo(int Version, string Uuid, int KeyBytes, Func<byte[], bool> Verify);
    internal sealed record FveInfo(string VolumeGuid, ushort Method, long HeaderOffset);

    private static byte[]? Read(Stream s, long off, int n)
    {
        var b = RawVolume.ReadAt(s, off, n);
        return b is { Length: var l } && l == n ? b : null;
    }

    private static uint BeU32(byte[] b, int o) => (uint)(b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3]);

    private static string Cstr(byte[] b, int o, int n) { var s = Encoding.ASCII.GetString(b, o, n); var z = s.IndexOf('\0'); return z < 0 ? s : s[..z]; }

    private static HashAlgorithmName Hash(string name) => name.ToLowerInvariant() switch
    {
        "sha1" => HashAlgorithmName.SHA1, "sha256" => HashAlgorithmName.SHA256, "sha512" => HashAlgorithmName.SHA512, _ => default,
    };

    /// <summary>Reads a LUKS1 or LUKS2 header. Verify(masterKey) is the header's own master-key digest check, a mathematical proof when it passes.</summary>
    public static LuksInfo? ReadLuks(Stream s)
    {
        var h = Read(s, 0, 4096);
        if (h is null || h[0] != 'L' || h[1] != 'U' || h[2] != 'K' || h[3] != 'S' || h[4] != 0xBA || h[5] != 0xBE) return null;
        var version = (h[6] << 8) | h[7];
        if (version == 1)
        {
            var hash = Hash(Cstr(h, 72, 32));
            var keyBytes = (int)BeU32(h, 108);
            var iter = (int)BeU32(h, 164);
            if (hash.Name is null || keyBytes is < 16 or > 128 || iter is < 1 or > 50_000_000) return null;
            var digest = h[112..132];
            var salt = h[132..164];
            return new LuksInfo(1, Cstr(h, 168, 40), keyBytes, k => k.Length == keyBytes && CryptographicOperations.FixedTimeEquals(Rfc2898DeriveBytes.Pbkdf2(k, salt, iter, hash, 20), digest));
        }
        if (version != 2) return null;
        var size = (long)System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(h.AsSpan(8));
        if (size < 16384 || size > 4 * 1024 * 1024) return null;
        var json = Read(s, 4096, (int)size - 4096);
        if (json is null) return null;
        try
        {
            using var doc = JsonDocument.Parse(Cstr(json, 0, json.Length));
            var root = doc.RootElement;
            foreach (var d in root.GetProperty("digests").EnumerateObject())
            {
                var e = d.Value;
                if (e.GetProperty("type").GetString() != "pbkdf2") continue;
                var hash = Hash(e.GetProperty("hash").GetString() ?? "");
                var iter = e.GetProperty("iterations").GetInt32();
                var salt = Convert.FromBase64String(e.GetProperty("salt").GetString()!);
                var digest = Convert.FromBase64String(e.GetProperty("digest").GetString()!);
                var slot = e.GetProperty("keyslots")[0].GetString()!;
                var keyBytes = root.GetProperty("keyslots").GetProperty(slot).GetProperty("key_size").GetInt32();
                if (hash.Name is null || iter is < 1 or > 50_000_000) continue;
                return new LuksInfo(2, Cstr(h, 168, 40), keyBytes, k => k.Length == keyBytes && CryptographicOperations.FixedTimeEquals(Rfc2898DeriveBytes.Pbkdf2(k, salt, iter, hash, digest.Length), digest));
            }
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or FormatException or InvalidOperationException or ArgumentException) { }
        return null;
    }

    /// <summary>Reads the BitLocker (Windows 7 and later) volume header: volume GUID, encryption method and where the relocated original boot sector lives.</summary>
    public static FveInfo? ReadFve(Stream s)
    {
        var b = Read(s, 0, 512);
        if (b is null || Encoding.ASCII.GetString(b, 3, 8) != "-FVE-FS-") return null;
        var meta = (long)BitConverter.ToUInt64(b, 176);
        if (meta <= 0 || meta > (1L << 50)) return null;
        var m = Read(s, meta, 512);
        if (m is null || Encoding.ASCII.GetString(m, 0, 8) != "-FVE-FS-" || BitConverter.ToUInt16(m, 10) != 2) return null;
        var headerOffset = (long)BitConverter.ToUInt64(m, 56);
        return new FveInfo(new Guid(m.AsSpan(80, 16)).ToString("B"), BitConverter.ToUInt16(m, 100), headerOffset);
    }

    /// <summary>Names the filesystem a decrypted run of three sectors starts with, or null.</summary>
    public static string? FsSignature(ReadOnlySpan<byte> p)
    {
        if (p.Length < 1536) return null;
        var boot = p[510] == 0x55 && p[511] == 0xAA;
        if (boot && p.Slice(3, 8).SequenceEqual("NTFS    "u8)) return "NTFS";
        if (boot && p.Slice(3, 8).SequenceEqual("EXFAT   "u8)) return "exFAT";
        if (boot && p.Slice(82, 8).SequenceEqual("FAT32   "u8)) return "FAT32";
        if (boot && (p.Slice(54, 5).SequenceEqual("FAT16"u8) || p.Slice(54, 5).SequenceEqual("FAT12"u8))) return "FAT";
        if (BitConverter.ToUInt16(p.Slice(1080, 2)) == 0xEF53 && BitConverter.ToUInt32(p.Slice(1024 + 24, 4)) <= 6) return "ext";
        return null;
    }

    /// <summary>Decrypts three sectors at <paramref name="readAt"/> of the stream with the XTS pair and the given first tweak sector; the filesystem name when the plaintext looks like one.</summary>
    public static string? TrialXts(Stream s, long readAt, long tweakSector, byte[] k1, byte[] k2)
    {
        var c = Read(s, readAt, 1536);
        if (c is null) return null;
        var plain = new byte[1536];
        for (var i = 0; i < 3; i++)
            Xts.Decrypt(k1, k2, c.AsSpan(i * 512, 512), tweakSector + i).CopyTo(plain, i * 512);
        return FsSignature(plain);
    }

    /// <summary>Proof for BitLocker AES-XTS: the relocated boot sector region decrypts to a filesystem boot sector (both tweak conventions are tried).</summary>
    public static string? TrialBitLocker(Stream s, FveInfo fve, byte[] k1, byte[] k2) =>
        TrialXts(s, fve.HeaderOffset, 0, k1, k2) ?? TrialXts(s, fve.HeaderOffset, fve.HeaderOffset / 512, k1, k2);

    /// <summary>Proof for a VeraCrypt or TrueCrypt volume: data begins 131072 bytes in, tweaked by the absolute sector number.</summary>
    public static string? TrialVeraCrypt(Stream s, byte[] k1, byte[] k2) => TrialXts(s, 131072, 256, k1, k2);

    /// <summary>Proof for a dm-crypt plain aes-xts-plain64 mapping: sector 0, tweak 0.</summary>
    public static string? TrialPlain(Stream s, byte[] k1, byte[] k2) => TrialXts(s, 0, 0, k1, k2);
}
