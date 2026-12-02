using System.Buffers.Binary;
using System.Security.Cryptography;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Decrypts an encrypted iTunes/Finder-style iPhone backup (Gateway #27 Option A). A C# port of the
/// algorithm implemented by the MIT-licensed <c>iphone_backup_decrypt</c> (jsharkey13; attribution in
/// THIRD-PARTY-NOTICES.md), which follows Apple's iOS Security Guide:
///
/// 1. <c>Manifest.plist</c> → <c>BackupKeyBag</c>, a TLV keybag (4-byte tag, 4-byte big-endian length).
/// 2. The backup password is stretched twice: PBKDF2-HMAC-SHA256 with <c>DPSL</c>/<c>DPIC</c>, then
///    PBKDF2-HMAC-SHA1 with <c>SALT</c>/<c>ITER</c>, giving the passcode key.
/// 3. Every class key whose <c>WRAP</c> has the passcode bit is unwrapped (AES key wrap, RFC 3394).
/// 4. <c>ManifestKey</c> (4-byte little-endian protection class + wrapped key) opens <c>Manifest.db</c>.
/// 5. Each file's record in Manifest.db carries its own wrapped key and class; the file is AES-256-CBC
///    with a zero IV, cut to its recorded size.
///
/// Read-only toward the backup folder. Plaintext is written only where the caller says (the run's
/// scratch folder inside --output). A wrong password fails at step 3 with an integrity error, never
/// with garbage output.
/// </summary>
internal sealed class BackupDecryptor
{
    private const int WrapPasscode = 2;

    /// <summary>Upper bound on either PBKDF2 round count. iOS uses 10,000,000 (DPIC) and 10,000 (ITER); a keybag is
    /// read from the case folder and is never trusted to ask for a stretch that would run for days.</summary>
    internal const long MaxIterations = 50_000_000;

    private readonly Dictionary<uint, byte[]> _classKeys;

    private BackupDecryptor(Dictionary<uint, byte[]> classKeys) => _classKeys = classKeys;

    /// <summary>Parsed keybag: its attributes and one entry per protection class.</summary>
    public sealed class Keybag
    {
        public Dictionary<string, byte[]> Attributes { get; } = new(StringComparer.Ordinal);
        public Dictionary<uint, Dictionary<string, byte[]>> Classes { get; } = new();

        public static Keybag Parse(byte[] blob)
        {
            var bag = new Keybag();
            Dictionary<string, byte[]>? current = null;
            var pos = 0;
            while (pos + 8 <= blob.Length)
            {
                var tag = System.Text.Encoding.ASCII.GetString(blob, pos, 4);
                // long arithmetic: a length near 4 GiB must not wrap round to a small or negative int.
                long len = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(pos + 4, 4));
                if (pos + 8L + len > blob.Length)
                    throw new InvalidDataException("Malformed backup keybag (TLV runs past the end).");
                var value = blob.AsSpan(pos + 8, (int)len).ToArray();
                pos += 8 + (int)len;

                // The first UUID is the keybag's own; every later UUID opens a class-key entry.
                if (tag == "UUID" && bag.Attributes.ContainsKey("UUID"))
                {
                    current = new Dictionary<string, byte[]>(StringComparer.Ordinal) { ["UUID"] = value };
                    continue;
                }
                if (current is not null && tag is "CLAS" or "WRAP" or "WPKY" or "KTYP" or "PBKY")
                {
                    current[tag] = value;
                    if (tag == "CLAS")
                        bag.Classes[ToUInt(value)] = current;
                    continue;
                }
                bag.Attributes[tag] = value;
            }
            return bag;
        }

        public uint IntAttr(string tag) =>
            Attributes.TryGetValue(tag, out var v) ? ToUInt(v) : throw new InvalidDataException($"Backup keybag has no {tag}.");

        /// <summary>A PBKDF2 round count, 1 … <see cref="MaxIterations"/>; anything else is a malformed keybag.</summary>
        public int Iterations(string tag)
        {
            if (!Attributes.TryGetValue(tag, out var v))
                throw new InvalidDataException($"Backup keybag has no {tag}.");
            var n = v.Length is > 0 and <= 8 ? v.Aggregate(0UL, (acc, b) => (acc << 8) | b) : ulong.MaxValue;
            if (n is 0 or > MaxIterations)
                throw new InvalidDataException($"Backup keybag asks for {tag} = {n} PBKDF2 rounds (allowed 1 … {MaxIterations:N0}).");
            return (int)n;
        }
    }

    /// <summary>Unlocks the keybag with the backup password. Throws <see cref="CryptographicException"/>
    /// when the password is wrong (the RFC 3394 integrity check fails).</summary>
    public static BackupDecryptor Unlock(byte[] keybagBlob, string password)
    {
        var bag = Keybag.Parse(keybagBlob);
        var pw = System.Text.Encoding.UTF8.GetBytes(password);
        byte[] stage1 = pw;
        byte[] passcodeKey;
        try
        {
            if (bag.Attributes.TryGetValue("DPSL", out var dpsl))
                stage1 = Rfc2898DeriveBytes.Pbkdf2(pw, dpsl, bag.Iterations("DPIC"), HashAlgorithmName.SHA256, 32);
            passcodeKey = Rfc2898DeriveBytes.Pbkdf2(stage1, bag.Attributes.GetValueOrDefault("SALT")
                ?? throw new InvalidDataException("Backup keybag has no SALT."), bag.Iterations("ITER"), HashAlgorithmName.SHA1, 32);
        }
        catch (ArgumentException ex) // an empty or oversized salt: a malformed keybag, never a wrong password
        {
            throw new InvalidDataException("Malformed backup keybag: " + ex.Message, ex);
        }

        var keys = new Dictionary<uint, byte[]>();
        foreach (var (cls, entry) in bag.Classes)
        {
            if (!entry.TryGetValue("WPKY", out var wpky))
                continue;
            var wrap = entry.TryGetValue("WRAP", out var w) ? ToUInt(w) : 0;
            if ((wrap & WrapPasscode) == 0)
                continue;
            keys[cls] = AesKeyWrap.Unwrap(passcodeKey, wpky); // throws on a wrong password
        }
        if (keys.Count == 0)
            throw new InvalidDataException("Backup keybag holds no passcode-wrapped class keys.");
        return new BackupDecryptor(keys);
    }

    /// <summary>Unwraps a 4-byte-class-prefixed key blob (ManifestKey, or a file's EncryptionKey).</summary>
    public byte[] UnwrapKey(byte[] classPrefixedWrappedKey, uint? protectionClass = null)
    {
        if (classPrefixedWrappedKey.Length < 4 + 24)
            throw new InvalidDataException("Wrapped key too short.");
        var cls = protectionClass ?? BinaryPrimitives.ReadUInt32LittleEndian(classPrefixedWrappedKey.AsSpan(0, 4));
        if (!_classKeys.TryGetValue(cls, out var classKey))
            throw new InvalidDataException($"No class key for protection class {cls}.");
        RequireAesKey(classKey);
        return AesKeyWrap.Unwrap(classKey, classPrefixedWrappedKey.AsSpan(4).ToArray());
    }

    /// <summary>Unwraps a key (no class prefix) with the class key of <paramref name="protectionClass"/>; null when that class key is absent or does not open it (a ThisDeviceOnly class).</summary>
    public byte[]? TryUnwrapForClass(uint protectionClass, byte[] wrapped)
    {
        if (!_classKeys.TryGetValue(protectionClass, out var classKey) || classKey.Length is not (16 or 24 or 32))
            return null;
        try { return AesKeyWrap.Unwrap(classKey, wrapped); }
        catch (CryptographicException) { return null; }
    }

    private const int StreamChunk = 1 << 20; // a multiple of 16

    /// <summary>AES-256-CBC, zero IV, a chunk at a time, so a large database never sits whole in memory. Valid PKCS#7 padding
    /// on the last block fixes the plaintext length (the encrypted bytes ARE the file); the recorded <paramref name="size"/> is
    /// used only when the padding is not valid; a size disagreement, or invalid padding, is reported through <paramref name="note"/>. A recorded size equal to the whole ciphertext is trusted (padding always adds bytes, so the data is not padded).
    /// Every plaintext byte written is also fed to <paramref name="hash"/>. Returns the plaintext length.</summary>
    public static long DecryptCbcTo(byte[] key, Stream encrypted, Stream target, IncrementalHash? hash, long? size = null, Action<string>? note = null)
    {
        if (!encrypted.CanSeek) throw new InvalidDataException("Encrypted backup data must be seekable.");   // before Length, which a non-seekable stream throws on
        if ((encrypted.Length - encrypted.Position) % 16 != 0)
            throw new InvalidDataException("Encrypted backup data is not a whole number of AES blocks.");
        RequireAesKey(key);
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        var start = encrypted.Position;
        var total = encrypted.Length - start;
        long plainLength = total;
        var padded = false;
        if (total >= 16)
        {
            // the last plaintext block = ECB(last cipher block) XOR previous cipher block (zero IV when it is the only block)
            var tail = new byte[32];
            var tailLen = (int)Math.Min(32, total);
            encrypted.Seek(start + total - tailLen, SeekOrigin.Begin);
            encrypted.ReadExactly(tail, 32 - tailLen, tailLen);
            encrypted.Seek(start, SeekOrigin.Begin);
            var last = aes.DecryptEcb(tail.AsSpan(16, 16), PaddingMode.None);
            if (tailLen == 32)
                for (var i = 0; i < 16; i++) last[i] ^= tail[i];
            var pad = last[15];
            padded = size != total && pad is >= 1 and <= 16 && !last.AsSpan(16 - pad).ContainsAnyExcept(pad);
            if (padded) plainLength = total - pad;
        }
        if (size == total) { }   // recorded size is the whole ciphertext: unpadded, kept as stored
        else if (padded)
        {
            if (size is { } rec && rec != plainLength)
                note?.Invoke($"recorded size {rec:N0}, actual {plainLength:N0} — file changed during backup; full file kept");
        }
        else
        {
            if (total >= 16) note?.Invoke("padding invalid — the decrypted length is the recorded size where it fits, else the whole ciphertext");
            if (size is { } n && n >= 0 && n <= total) plainLength = n;
        }
        using var decryptor = aes.CreateDecryptor(key, new byte[16]);
        using var cs = new CryptoStream(encrypted, decryptor, CryptoStreamMode.Read, leaveOpen: true);
        var buf = new byte[StreamChunk];
        long written = 0;
        while (written < plainLength)
        {
            var want = (int)Math.Min(buf.Length, plainLength - written);
            var got = 0;
            int r;
            while (got < want && (r = cs.Read(buf, got, want - got)) > 0)
                got += r;
            if (got == 0) break;
            target.Write(buf, 0, got);
            hash?.AppendData(buf.AsSpan(0, got));
            written += got;
        }
        return written;
    }

    /// <summary>Streams one backup file decrypted given its Manifest.db record (a file with no key is copied as stored). Returns the plaintext length.</summary>
    public long DecryptFileTo(Stream encrypted, byte[] fileRecordBlob, Stream target, IncrementalHash? hash, Action<string>? note = null)
    {
        var (cls, wrapped, size) = ReadFileRecord(fileRecordBlob);
        if (wrapped is not null)
            return DecryptCbcTo(UnwrapKey(wrapped, cls), encrypted, target, hash, size, note);
        return CopyHashed(encrypted, target, hash);
    }

    /// <summary>A stored copy (no key), chunk by chunk, hashed as it goes. Returns the length.</summary>
    internal static long CopyHashed(Stream input, Stream output, IncrementalHash? hash)
    {
        var buf = new byte[StreamChunk];
        long total = 0;
        int r;
        while ((r = input.Read(buf, 0, buf.Length)) > 0)
        {
            output.Write(buf, 0, r);
            hash?.AppendData(buf.AsSpan(0, r));
            total += r;
        }
        return total;
    }

    private static (Dictionary<string, object?> File, List<object?> Objects) MbFile(byte[] fileBlob)
    {
        if (BinaryPlist.Parse(fileBlob, decodeUids: true) is not Dictionary<string, object?> root
            || root.GetValueOrDefault("$objects") is not List<object?> objects
            || root.GetValueOrDefault("$top") is not Dictionary<string, object?> top
            || top.GetValueOrDefault("root") is not BinaryPlist.Uid rootUid
            || rootUid.Value < 0 || rootUid.Value >= objects.Count
            || objects[(int)rootUid.Value] is not Dictionary<string, object?> file)
            throw new InvalidDataException("Manifest.db file record is not an MBFile keyed archive.");
        return (file, objects);
    }

    /// <summary>The recorded size, last-modified and birth instants (Unix seconds, null when absent) from a Manifest.db <c>Files.file</c> blob.</summary>
    public static (long? Size, long? Modified, long? Birth) ReadFileTimes(byte[] fileBlob)
    {
        var (file, _) = MbFile(fileBlob);
        long? L(string k) => file.GetValueOrDefault(k) is long v ? v : null;
        return (L("Size"), L("LastModified"), L("Birth"));
    }

    /// <summary>The protection class and wrapped key from a Manifest.db <c>Files.file</c> blob (an
    /// NSKeyedArchiver <c>MBFile</c>), plus the recorded size. Null key = the file is not encrypted.</summary>
    public static (uint ProtectionClass, byte[]? WrappedKey, long? Size) ReadFileRecord(byte[] fileBlob)
    {
        var (file, objects) = MbFile(fileBlob);
        var cls = file.GetValueOrDefault("ProtectionClass") is long pc ? (uint)pc : 0u;
        long? size = file.GetValueOrDefault("Size") is long sz ? sz : null;
        byte[]? wrapped = null;
        if (file.GetValueOrDefault("EncryptionKey") is BinaryPlist.Uid keyUid && keyUid.Value >= 0 && keyUid.Value < objects.Count)
            wrapped = objects[(int)keyUid.Value] switch
            {
                Dictionary<string, object?> d when d.GetValueOrDefault("NS.data") is byte[] b => b,
                byte[] b => b,
                _ => null,
            };
        return (cls, wrapped, size);
    }

    /// <summary>A key unwrapped from evidence can have any multiple-of-8 length; only an AES size may reach Aes.Key
    /// (anything else would surface as a CryptographicException and be misread as a wrong password).</summary>
    private static void RequireAesKey(byte[] key)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new InvalidDataException($"Backup key is {key.Length} bytes, not an AES key size.");
    }

    private static uint ToUInt(byte[] v) => v.Length switch
    {
        4 => BinaryPrimitives.ReadUInt32BigEndian(v),
        8 => (uint)BinaryPrimitives.ReadUInt64BigEndian(v),
        _ => v.Aggregate(0u, (acc, b) => (acc << 8) | b),
    };
}

/// <summary>AES key unwrap, RFC 3394 (default IV A6A6A6A6A6A6A6A6).</summary>
internal static class AesKeyWrap
{
    private const ulong DefaultIv = 0xA6A6A6A6A6A6A6A6;

    public static byte[] Unwrap(byte[] kek, byte[] wrapped)
    {
        if (wrapped.Length < 24 || wrapped.Length % 8 != 0)
            throw new CryptographicException("Wrapped key has an invalid length.");
        var n = wrapped.Length / 8 - 1;
        var a = BinaryPrimitives.ReadUInt64BigEndian(wrapped);
        var r = new ulong[n];
        for (var i = 0; i < n; i++)
            r[i] = BinaryPrimitives.ReadUInt64BigEndian(wrapped.AsSpan(8 + 8 * i));

        using var aes = Aes.Create();
        aes.Key = kek;
        var block = new byte[16];
        var outBlock = new byte[16];
        for (var j = 5; j >= 0; j--)
            for (var i = n; i >= 1; i--)
            {
                var t = (ulong)(n * j + i);
                BinaryPrimitives.WriteUInt64BigEndian(block, a ^ t);
                BinaryPrimitives.WriteUInt64BigEndian(block.AsSpan(8), r[i - 1]);
                aes.DecryptEcb(block, outBlock, PaddingMode.None);
                a = BinaryPrimitives.ReadUInt64BigEndian(outBlock);
                r[i - 1] = BinaryPrimitives.ReadUInt64BigEndian(outBlock.AsSpan(8));
            }
        if (a != DefaultIv)
            throw new CryptographicException("AES key unwrap integrity check failed (wrong backup password?).");
        var key = new byte[8 * n];
        for (var i = 0; i < n; i++)
            BinaryPrimitives.WriteUInt64BigEndian(key.AsSpan(8 * i), r[i]);
        return key;
    }
}
