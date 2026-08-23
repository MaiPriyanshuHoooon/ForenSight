using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// Decrypts generic-password items out of an Apple `.keychain` container in-process, without driving
/// `security` and without raising a single SecurityAgent dialog on the target machine. This is the
/// mechanism every tier-one tool uses (Elcomsoft, mac_apt) and mirrors the canonical open-source
/// reference (chainbreaker): the keychain is a file format, not a service to interrogate.
///
/// SCOPE (gateway guardrail 6): the caller filters to a named allowlist of services — AirPort Wi-Fi
/// PSKs and browser "Safe Storage" keys — this is NOT a general keychain dumper. Certificates,
/// private keys, internet passwords and arbitrary application passwords are parsed past but never
/// decrypted here.
///
/// FORMAT: big-endian throughout. Header(20) → schema → tables. The DbBlob (metadata table 0x80008000)
/// holds the salt+IV that unwrap the master key into the DBKey; each symmetric-key record (table 0x11)
/// carries a wrapped per-item key (RFC-3217 CMS 3DES unwrap); each generic-password record (table
/// 0x80000000) carries an SSGP blob (magic+label+IV+ciphertext) decrypted with the item key its label
/// selects. Struct offsets verified byte-for-byte against a real `security create-keychain` fixture.
///
/// CRYPTO: 3DES-EDE-CBC via BouncyCastle, NOT System.Security.Cryptography.TripleDES — the .NET
/// primitive rejects the weak/semi-weak keys these unwrap steps routinely produce; BouncyCastle's
/// engine with a raw KeyParameter does not weak-key-check and so decrypts them.
/// </summary>
internal static class MacKeychainDecryptor
{
    private const int HeaderSize = 20;      // APPL_DB_HEADER: 4s magic + 4 ints
    private const int Atom = 4;
    private const int KeyLen = 24;          // 3DES-EDE key / DBKey / item key length
    private const int Block = 8;
    private const uint TableGenericPassword = 0x80000000;
    private const uint TableMetadata = 0x80008000;   // DbBlob
    private const uint TableSymmetricKey = 0x00000011;
    private static readonly byte[] MagicCmsIv = Convert.FromHexString("4adda22c79e82105");
    private static readonly byte[] KeychainMagic = "kych"u8.ToArray();

    /// <summary>One decrypted generic-password item: its account/service metadata (cleartext in the
    /// container) and the recovered secret, or null when the item could not be decrypted.</summary>
    internal sealed record GenericPassword(string? Account, string? Service, string? Description, byte[]? Secret);

    /// <summary>Master key from a `/private/var/db/SystemKey` UNLOCK_BLOB: common(8) + MasterKey(24) +
    /// sig(16). This is how the System keychain unlocks at boot — there is no typeable password.</summary>
    public static byte[]? MasterKeyFromSystemKey(byte[] systemKeyFile)
    {
        if (systemKeyFile.Length < 8 + KeyLen)
            return null;
        return systemKeyFile[8..(8 + KeyLen)];
    }

    /// <summary>Master key from a keychain password (PBKDF2-HMAC-SHA1, 1000 iters, 24 bytes). Only the
    /// login keychain / test fixtures use this path; the System keychain uses <see
    /// cref="MasterKeyFromSystemKey"/>. Salt comes from the DbBlob.</summary>
    public static byte[] MasterKeyFromPassword(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(
            System.Text.Encoding.UTF8.GetBytes(password), salt, 1000, HashAlgorithmName.SHA1, KeyLen);

    /// <summary>Reads the DbBlob salt so a password-derived master can be computed. Returns null when
    /// the container is not a parseable keychain.</summary>
    public static byte[]? ReadSalt(byte[] buffer)
    {
        var db = FindDbBlob(buffer);
        return db is null ? null : buffer[(db.Value.Base + 44)..(db.Value.Base + 64)];
    }

    /// <summary>Decrypts every generic-password item the container holds, given the master key.
    /// Returns an empty list (never throws) on any structural problem — a malformed or wrong-keyed
    /// container is a legitimate "nothing recovered", indistinguishable by design from an empty one,
    /// so the caller discloses the attempt in the footprint rather than relying on an exception.</summary>
    public static IReadOnlyList<GenericPassword> DecryptGenericPasswords(byte[] buffer, byte[] masterKey)
    {
        try
        {
            var db = FindDbBlob(buffer);
            if (db is null)
                return Array.Empty<GenericPassword>();

            var dbKey = FindDbKey(buffer, db.Value, masterKey);
            if (dbKey is null)
                return Array.Empty<GenericPassword>();

            var tables = ReadTableIndex(buffer);
            var itemKeys = BuildItemKeyList(buffer, tables, dbKey);

            if (!tables.TryGetValue(TableGenericPassword, out var genOffset))
                return Array.Empty<GenericPassword>();

            var results = new List<GenericPassword>();
            foreach (var recordOffset in ReadRecordOffsets(buffer, genOffset))
                if (ReadGenericPassword(buffer, genOffset, recordOffset, itemKeys) is { } record)
                    results.Add(record);
            return results;
        }
        catch (Exception ex) when (ex is IndexOutOfRangeException or ArgumentOutOfRangeException or OverflowException)
        {
            // A planted or truncated container can point offsets anywhere; treat as "nothing recovered".
            return Array.Empty<GenericPassword>();
        }
    }

    private readonly record struct DbBlob(int Base, uint StartCrypto, uint TotalLength, byte[] Iv);

    /// <summary>Locates the DbBlob at metadata-table-offset + 0x38 and reads its crypto parameters.</summary>
    private static DbBlob? FindDbBlob(byte[] buffer)
    {
        if (buffer.Length < HeaderSize || !buffer.AsSpan(0, 4).SequenceEqual(KeychainMagic))
            return null;

        var tables = ReadTableIndex(buffer);
        if (!tables.TryGetValue(TableMetadata, out var metaOffset))
            return null;

        var b = HeaderSize + (int)metaOffset + 0x38;
        // _DB_BLOB: 8s common, I StartCrypto, I TotalLength, 16s rand, I seq, 8s params, 20s Salt, 8s IV, 20s sig
        if (b + 100 > buffer.Length)
            return null;
        var startCrypto = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 8));
        var totalLength = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 12));
        var iv = buffer[(b + 64)..(b + 72)];
        return new DbBlob(b, startCrypto, totalLength, iv);
    }

    /// <summary>Unwraps the DBKey (the key that unwraps every per-item key) from the DbBlob with the
    /// master key.</summary>
    private static byte[]? FindDbKey(byte[] buffer, DbBlob db, byte[] masterKey)
    {
        if (db.TotalLength <= db.StartCrypto || db.Base + (int)db.TotalLength > buffer.Length)
            return null;
        var cipher = buffer[(db.Base + (int)db.StartCrypto)..(db.Base + (int)db.TotalLength)];
        var plain = Des3CbcDecrypt(masterKey, db.Iv, cipher);
        return plain.Length >= KeyLen ? plain[..KeyLen] : null;
    }

    /// <summary>Builds the map from a generic-password SSGP label (magic+label, 20 bytes) to its
    /// decrypted per-item 3DES key, by unwrapping every symmetric-key record with the DBKey.</summary>
    private static Dictionary<string, byte[]> BuildItemKeyList(byte[] buffer, Dictionary<uint, uint> tables, byte[] dbKey)
    {
        var keys = new Dictionary<string, byte[]>();
        if (!tables.TryGetValue(TableSymmetricKey, out var symOffset))
            return keys;

        foreach (var recordOffset in ReadRecordOffsets(buffer, symOffset))
        {
            var b = HeaderSize + (int)symOffset + (int)recordOffset;
            // _KEY_BLOB_REC_HEADER: I RecordSize, I RecordCount, 124s dummy  (132 bytes)
            if (b + 132 > buffer.Length)
                continue;
            var recordSize = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b));
            if (b + (int)recordSize > buffer.Length)
                continue;
            var record = buffer[(b + 132)..(b + (int)recordSize)];
            // _KEY_BLOB: 8s common, I StartCrypto, I TotalLength, 8s IV  (24 bytes)
            if (record.Length < 24)
                continue;
            var startCrypto = BinaryPrimitives.ReadUInt32BigEndian(record.AsSpan(8));
            var totalLength = BinaryPrimitives.ReadUInt32BigEndian(record.AsSpan(12));
            var kbIv = record[16..24];
            var labelStart = (int)totalLength + 8;
            if (labelStart + 20 > record.Length || totalLength <= startCrypto || (int)totalLength > record.Length)
                continue;
            // Only Secure-Storage-Group ('ssgp') key records wrap generic-password item keys.
            if (!record.AsSpan(labelStart, 4).SequenceEqual("ssgp"u8))
                continue;
            var label = record[labelStart..(labelStart + 20)];   // 'ssgp' + 16-byte label
            var wrapped = record[(int)startCrypto..(int)totalLength];
            var itemKey = UnwrapKeyBlob(wrapped, kbIv, dbKey);
            if (itemKey is not null)
                keys[Convert.ToHexString(label)] = itemKey;
        }
        return keys;
    }

    /// <summary>RFC-3217 CMS 3DES unwrap: decrypt under the magic CMS IV, reverse the first 32 bytes,
    /// decrypt again under the blob's own IV, drop the 4-byte length prefix.</summary>
    private static byte[]? UnwrapKeyBlob(byte[] wrapped, byte[] iv, byte[] dbKey)
    {
        var plain = Des3CbcDecrypt(dbKey, MagicCmsIv, wrapped);
        if (plain.Length < 32)
            return null;
        var reversed = new byte[32];
        for (var i = 0; i < 32; i++)
            reversed[i] = plain[31 - i];
        var plain2 = Des3CbcDecrypt(dbKey, iv, reversed);
        if (plain2.Length < 4 + KeyLen)
            return null;
        var key = plain2[4..(4 + KeyLen)];
        return key.Length == KeyLen ? key : null;
    }

    private static GenericPassword? ReadGenericPassword(byte[] buffer, uint tableOffset, uint recordOffset, Dictionary<string, byte[]> itemKeys)
    {
        var b = HeaderSize + (int)tableOffset + (int)recordOffset;
        // _GENERIC_PW_HEADER: 22 uint32. [0]=RecordSize [4]=SSGPArea [8]=Description [13]=PrintName [19]=Account [20]=Service
        if (b + 88 > buffer.Length)
            return null;
        var recordSize = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b));
        var ssgpArea = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 16));
        if (b + (int)recordSize > buffer.Length)
            return null;

        var account = ReadLv(buffer, b, BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 76)) & 0xFFFFFFFE);
        var service = ReadLv(buffer, b, BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 80)) & 0xFFFFFFFE);
        var description = ReadLv(buffer, b, BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 32)) & 0xFFFFFFFE);

        byte[]? secret = null;
        if (ssgpArea != 0)
        {
            var recordBody = buffer[(b + 88)..(b + (int)recordSize)];
            if ((int)ssgpArea <= recordBody.Length && (int)ssgpArea >= 28)
            {
                var ssgp = recordBody[..(int)ssgpArea];
                // _SSGP: 4s Magic, 16s Label, 8s IV, then ciphertext
                var labelKey = Convert.ToHexString(ssgp[..20]);   // Magic+Label
                var iv = ssgp[20..28];
                var enc = ssgp[28..];
                if (itemKeys.TryGetValue(labelKey, out var itemKey))
                {
                    var pt = Des3CbcDecrypt(itemKey, iv, enc);
                    if (pt.Length > 0)
                        secret = pt;
                }
            }
        }
        return new GenericPassword(account, service, description, secret);
    }

    /// <summary>Reads the schema's table-offset array and maps each table's TableId to its offset.</summary>
    private static Dictionary<uint, uint> ReadTableIndex(byte[] buffer)
    {
        var result = new Dictionary<uint, uint>();
        var schemaOffset = (int)BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(12));
        if (schemaOffset + 8 > buffer.Length)
            return result;
        var tableCount = (int)BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(schemaOffset + 4));
        var arrayBase = HeaderSize + 8;
        for (var i = 0; i < tableCount; i++)
        {
            var pos = arrayBase + Atom * i;
            if (pos + 4 > buffer.Length)
                break;
            var tableOffset = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(pos));
            var tb = HeaderSize + (int)tableOffset;
            if (tb + 8 > buffer.Length)
                continue;
            var tableId = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(tb + 4));
            result[tableId] = tableOffset;
        }
        return result;
    }

    /// <summary>Walks a table's record-offset array (starts at table+28, skips zero/misaligned slots)
    /// until RecordCount live offsets are collected.</summary>
    private static IEnumerable<uint> ReadRecordOffsets(byte[] buffer, uint tableOffset)
    {
        var b = HeaderSize + (int)tableOffset;
        if (b + 28 > buffer.Length)
            yield break;
        var recordCount = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(b + 8));
        var recBase = b + 28;
        int found = 0, i = 0;
        while (found < recordCount)
        {
            var pos = recBase + Atom * i;
            if (pos + 4 > buffer.Length)
                yield break;
            var recordOffset = BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(pos));
            if (recordOffset != 0 && recordOffset % 4 == 0)
            {
                found++;
                yield return recordOffset;
            }
            i++;
        }
    }

    /// <summary>Reads a length-prefixed attribute value (4-byte big-endian length + bytes) as UTF-8.
    /// A zero/negative column pointer means the attribute is absent.</summary>
    private static string? ReadLv(byte[] buffer, int baseAddr, uint pcol)
    {
        if (pcol == 0)
            return null;
        var at = baseAddr + (int)pcol;
        if (at + 4 > buffer.Length)
            return null;
        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(buffer.AsSpan(at));
        if (length <= 0 || at + 4 + length > buffer.Length)
            return null;
        return System.Text.Encoding.UTF8.GetString(buffer, at + 4, length);
    }

    /// <summary>3DES-EDE-CBC decrypt with manual PKCS#7 unpad. Returns empty on a bad key/pad — a
    /// wrong master or item key surfaces here as a padding failure, which the callers read as
    /// "not recovered". Uses BouncyCastle so weak/semi-weak keys (common in these blobs) decrypt.</summary>
    private static byte[] Des3CbcDecrypt(byte[] key, byte[] iv, byte[] data)
    {
        if (data.Length == 0 || data.Length % Block != 0 || key.Length != KeyLen || iv.Length != Block)
            return Array.Empty<byte>();

        var cipher = new BufferedBlockCipher(new CbcBlockCipher(new DesEdeEngine()));
        cipher.Init(false, new ParametersWithIV(new KeyParameter(key), iv));
        var output = new byte[cipher.GetOutputSize(data.Length)];
        var len = cipher.ProcessBytes(data, 0, data.Length, output, 0);
        try
        {
            len += cipher.DoFinal(output, len);
        }
        catch (CryptoException)
        {
            return Array.Empty<byte>();
        }

        if (len == 0)
            return Array.Empty<byte>();
        int pad = output[len - 1];
        if (pad is < 1 or > Block || pad > len)
            return Array.Empty<byte>();
        for (var i = len - pad; i < len; i++)
            if (output[i] != pad)
                return Array.Empty<byte>();
        return output[..(len - pad)];
    }
}
