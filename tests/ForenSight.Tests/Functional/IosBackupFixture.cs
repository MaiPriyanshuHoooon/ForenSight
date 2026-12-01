using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Builds a synthetic ENCRYPTED iPhone backup the same way iOS does (keybag → PBKDF2 → RFC 3394 wrap →
/// per-file AES-256-CBC), so the decryptor is tested against bytes it did not produce itself. Synthetic
/// data only. Includes an RFC 3394 WRAP (the product only ever unwraps).
/// </summary>
internal static class IosBackupFixture
{
    public const uint FileClass = 3; // NSFileProtectionCompleteUntilFirstUserAuthentication

    /// <summary>Writes Manifest.plist, Manifest.db and the four Phase-2 databases into <paramref name="dir"/>.</summary>
    public static void Build(string dir, string password, string udid = "00008110-001A2B3C4D5E",
        IEnumerable<(string Domain, string Path, byte[] Bytes)>? extra = null, string[]? applications = null, Func<byte[], byte[]>? keychainPlist = null)
    {
        Directory.CreateDirectory(dir);
        var salt = RandomNumberGenerator.GetBytes(20);
        var dpsl = RandomNumberGenerator.GetBytes(20);
        const int iter = 10, dpic = 100;
        var stage1 = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), dpsl, dpic, HashAlgorithmName.SHA256, 32);
        var passcodeKey = Rfc2898DeriveBytes.Pbkdf2(stage1, salt, iter, HashAlgorithmName.SHA1, 32);
        var classKey = RandomNumberGenerator.GetBytes(32);

        var keybag = new MemoryStream();
        void Tlv(string tag, byte[] v) { keybag.Write(Encoding.ASCII.GetBytes(tag)); keybag.Write(BE((uint)v.Length)); keybag.Write(v); }
        Tlv("VERS", BE(3)); Tlv("TYPE", BE(1)); Tlv("UUID", RandomNumberGenerator.GetBytes(16)); Tlv("HMCK", new byte[40]);
        Tlv("WRAP", BE(1)); Tlv("SALT", salt); Tlv("ITER", BE(iter)); Tlv("DPWT", BE(1)); Tlv("DPIC", BE(dpic)); Tlv("DPSL", dpsl);
        Tlv("UUID", RandomNumberGenerator.GetBytes(16)); Tlv("CLAS", BE(FileClass)); Tlv("WRAP", BE(3)); Tlv("KTYP", BE(0));
        Tlv("WPKY", Wrap(passcodeKey, classKey));

        // Files to put in the backup.
        var work = Path.Combine(dir, "..", "fixture-plain-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        var files = new List<(string Domain, string Path, byte[] Bytes)>
        {
            ("HomeDomain", "Library/SMS/sms.db", File.ReadAllBytes(SmsDb(Path.Combine(work, "sms.db")))),
            ("HomeDomain", "Library/CallHistoryDB/CallHistory.storedata", File.ReadAllBytes(CallDb(Path.Combine(work, "calls.db")))),
            ("HomeDomain", "Library/AddressBook/AddressBook.sqlitedb", File.ReadAllBytes(AddressBook(Path.Combine(work, "ab.db")))),
            ("HomeDomain", "Library/Safari/History.db", File.ReadAllBytes(Safari(Path.Combine(work, "history.db")))),
        };
        if (keychainPlist is not null)
            files.Add(("KeychainDomain", "keychain-backup.plist", keychainPlist(classKey)));
        // An extra with the same domain + path replaces the default; any other is added.
        foreach (var e in extra ?? Array.Empty<(string, string, byte[])>())
        {
            files.RemoveAll(f => f.Domain == e.Domain && f.Path == e.Path);
            files.Add(e);
        }

        var manifestDbPlain = Path.Combine(work, "Manifest.db");
        using (var conn = Open(manifestDbPlain))
        {
            Exec(conn, "CREATE TABLE Files (fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB)");
            foreach (var (domain, rel, plain) in files)
            {
                var fileId = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(domain + "-" + rel))).ToLowerInvariant();
                var fileKey = RandomNumberGenerator.GetBytes(32);
                var wrapped = new byte[4 + 40];
                BinaryPrimitives.WriteUInt32LittleEndian(wrapped, FileClass);
                Wrap(classKey, fileKey).CopyTo(wrapped, 4);
                Directory.CreateDirectory(Path.Combine(dir, fileId[..2]));
                File.WriteAllBytes(Path.Combine(dir, fileId[..2], fileId), Encrypt(fileKey, plain));
                using var cmd = conn.CreateCommand();
                cmd.CommandText = "INSERT INTO Files VALUES ($id, $d, $p, 1, $f)";
                cmd.Parameters.AddWithValue("$id", fileId);
                cmd.Parameters.AddWithValue("$d", (object?)domain ?? DBNull.Value);
                cmd.Parameters.AddWithValue("$p", rel);
                cmd.Parameters.AddWithValue("$f", MbFileArchive(wrapped, FileClass, plain.Length));
                cmd.ExecuteNonQuery();
            }
        }
        var manifestKeyRaw = RandomNumberGenerator.GetBytes(32);
        var manifestKey = new byte[4 + 40];
        BinaryPrimitives.WriteUInt32LittleEndian(manifestKey, FileClass);
        Wrap(classKey, manifestKeyRaw).CopyTo(manifestKey, 4);
        File.WriteAllBytes(Path.Combine(dir, "Manifest.db"), Encrypt(manifestKeyRaw, File.ReadAllBytes(manifestDbPlain)));

        File.WriteAllText(Path.Combine(dir, "Manifest.plist"), $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <plist version="1.0"><dict>
              <key>IsEncrypted</key><true/>
              <key>BackupKeyBag</key><data>{Convert.ToBase64String(keybag.ToArray())}</data>
              <key>ManifestKey</key><data>{Convert.ToBase64String(manifestKey)}</data>
              <key>Lockdown</key><dict><key>ProductType</key><string>iPhone14,5</string><key>UniqueDeviceID</key><string>{udid}</string></dict>
              <key>Applications</key><dict>{string.Join("", (applications ?? new[] { "net.whatsapp.WhatsApp" }).Select(a => $"<key>{a}</key><dict/>"))}</dict>
            </dict></plist>
            """);
        Directory.Delete(work, recursive: true);
    }

    /// <summary>2025-10-25T21:14:00Z as Core Data seconds since 2001.</summary>
    public static readonly double T0 = (new DateTimeOffset(2025, 10, 25, 21, 14, 0, TimeSpan.Zero) - new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero)).TotalSeconds;

    /// <summary>A small SQLite file built from <paramref name="sql"/>, as bytes (for a replaced or extra backup file).</summary>
    public static byte[] SqliteBytes(string sql)
    {
        var path = Path.Combine(Path.GetTempPath(), "fs-fixture-" + Guid.NewGuid().ToString("N") + ".db");
        try { using (var c = Open(path)) Exec(c, sql); return File.ReadAllBytes(path); }
        finally { File.Delete(path); }
    }

    private static string SmsDb(string path)
    {
        using var c = Open(path);
        Exec(c, """
            CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT, service TEXT);
            CREATE TABLE chat (ROWID INTEGER PRIMARY KEY, chat_identifier TEXT, display_name TEXT);
            CREATE TABLE message (ROWID INTEGER PRIMARY KEY, text TEXT, attributedBody BLOB, handle_id INTEGER, date INTEGER, date_read INTEGER, is_from_me INTEGER, service TEXT, is_read INTEGER);
            CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
            CREATE TABLE attachment (ROWID INTEGER PRIMARY KEY, filename TEXT, transfer_name TEXT);
            CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
            INSERT INTO handle VALUES (1, '+919876544102', 'iMessage');
            INSERT INTO chat VALUES (1, '+919876544102', '');
            """);
        var ns = (long)(T0 * 1e9); // iOS 11+: nanoseconds
        Exec(c, $"INSERT INTO message VALUES (1, 'Bro the payment is pending, send today', NULL, 1, {ns}, 0, 0, 'iMessage', 1)");
        // iOS 16+: text NULL, words only in the typedstream attributedBody.
        using (var cmd = c.CreateCommand())
        {
            var body = Encoding.UTF8.GetBytes("Sending now. Same id na?");
            var blob = new List<byte>();
            blob.AddRange("\u0004\u000bstreamtyped\u0081è\u0003\u0084\u0001@\u0084\u0084\u0084\u0012NSAttributedString\u0000\u0084\u0084\bNSObject\u0000\u0085\u0092\u0084\u0084\u0084\bNSString\u0001\u0094\u0084\u0001+"u8.ToArray());
            blob.Add((byte)body.Length);
            blob.AddRange(body);
            cmd.CommandText = $"INSERT INTO message VALUES (2, NULL, $b, 1, {ns + 120_000_000_000}, 0, 1, 'iMessage', 1)";
            cmd.Parameters.AddWithValue("$b", blob.ToArray());
            cmd.ExecuteNonQuery();
        }
        Exec(c, "INSERT INTO chat_message_join VALUES (1, 1), (1, 2); INSERT INTO attachment VALUES (1, '~/Library/SMS/Attachments/IMG_1.jpg', 'IMG_1.jpg'); INSERT INTO message_attachment_join VALUES (1, 1);");
        return path;
    }

    private static string CallDb(string path)
    {
        using var c = Open(path);
        Exec(c, "CREATE TABLE ZCALLRECORD (Z_PK INTEGER PRIMARY KEY, ZDATE REAL, ZDURATION REAL, ZORIGINATED INTEGER, ZANSWERED INTEGER, ZADDRESS BLOB, ZSERVICE_PROVIDER TEXT, ZNAME TEXT, ZLOCATION TEXT)");
        using var cmd = c.CreateCommand();
        cmd.CommandText = $"INSERT INTO ZCALLRECORD VALUES (1, {T0 + 3600}, 1023.4, 0, 1, $a, 'net.whatsapp.WhatsApp', NULL, NULL), (2, {T0 + 7200}, 0, 0, 0, $b, 'com.apple.Telephony', NULL, 'India')";
        cmd.Parameters.AddWithValue("$a", Encoding.UTF8.GetBytes("+447700900123"));
        cmd.Parameters.AddWithValue("$b", "+919876544102");
        cmd.ExecuteNonQuery();
        return path;
    }

    private static string AddressBook(string path)
    {
        using var c = Open(path);
        Exec(c, """
            CREATE TABLE ABPerson (ROWID INTEGER PRIMARY KEY, First TEXT, Middle TEXT, Last TEXT, Organization TEXT, Nickname TEXT);
            CREATE TABLE ABMultiValue (UID INTEGER PRIMARY KEY, record_id INTEGER, property INTEGER, value TEXT);
            INSERT INTO ABPerson VALUES (1, 'Amit', NULL, 'Sharma', 'Acme', NULL);
            INSERT INTO ABMultiValue VALUES (1, 1, 3, '+91 98765 44102'), (2, 1, 4, 'amit@example.com');
            """);
        return path;
    }

    private static string Safari(string path)
    {
        using var c = Open(path);
        Exec(c, $"""
            CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
            CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);
            INSERT INTO history_items VALUES (1, 'https://example.com/upi', 3), (2, 'https://news.example.org/', 1);
            INSERT INTO history_visits VALUES (1, 1, {T0}, 'UPI'), (2, 1, {T0 + 5}, 'UPI'), (3, 1, {T0 + 30}, 'UPI'), (4, 2, {T0 + 600}, 'News');
            """);
        return path;
    }

    // ---- crypto (test side) --------------------------------------------------------------------------

    public static byte[] Wrap(byte[] kek, byte[] key)
    {
        var n = key.Length / 8;
        var a = 0xA6A6A6A6A6A6A6A6UL;
        var r = new ulong[n];
        for (var i = 0; i < n; i++) r[i] = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(8 * i));
        using var aes = Aes.Create();
        aes.Key = kek;
        var block = new byte[16];
        var outB = new byte[16];
        for (var j = 0; j <= 5; j++)
            for (var i = 1; i <= n; i++)
            {
                BinaryPrimitives.WriteUInt64BigEndian(block, a);
                BinaryPrimitives.WriteUInt64BigEndian(block.AsSpan(8), r[i - 1]);
                aes.EncryptEcb(block, outB, PaddingMode.None);
                a = BinaryPrimitives.ReadUInt64BigEndian(outB) ^ (ulong)(n * j + i);
                r[i - 1] = BinaryPrimitives.ReadUInt64BigEndian(outB.AsSpan(8));
            }
        var result = new byte[8 * (n + 1)];
        BinaryPrimitives.WriteUInt64BigEndian(result, a);
        for (var i = 0; i < n; i++) BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(8 * (i + 1)), r[i]);
        return result;
    }

    private static byte[] Encrypt(byte[] key, byte[] plain)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptCbc(plain, new byte[16], PaddingMode.PKCS7);
    }

    /// <summary>A minimal NSKeyedArchiver bplist of MBFile: $top.root → {ProtectionClass, Size, EncryptionKey → {NS.data}}.</summary>
    public static byte[] MbFileArchive(byte[] wrappedKey, uint protectionClass, long size)
    {
        // Objects: 0 root dict, 1 "$top", 2 "$objects", 3 top dict, 4 "root", 5 UID(1), 6 objects array,
        // 7 "$null", 8 MBFile dict, 9 "ProtectionClass", 10 int class, 11 "Size", 12 int size,
        // 13 "EncryptionKey", 14 UID(2), 15 key dict, 16 "NS.data", 17 data
        var objs = new List<byte[]>
        {
            Dict((1, 3), (2, 6)), Ascii("$top"), Ascii("$objects"), Dict((4, 5)), Ascii("root"), UidObj(1),
            Arr(7, 8, 15), Ascii("$null"), Dict((9, 10), (11, 12), (13, 14)), Ascii("ProtectionClass"), Int(protectionClass),
            Ascii("Size"), Int(size), Ascii("EncryptionKey"), UidObj(2), Dict((16, 17)), Ascii("NS.data"), Data(wrappedKey),
        };
        var ms = new MemoryStream();
        ms.Write("bplist00"u8);
        var offsets = new List<long>();
        foreach (var o in objs) { offsets.Add(ms.Position); ms.Write(o); }
        var tableOffset = ms.Position;
        foreach (var off in offsets) ms.Write(BE((uint)off));
        var trailer = new byte[32];
        trailer[6] = 4; trailer[7] = 1;
        BinaryPrimitives.WriteUInt64BigEndian(trailer.AsSpan(8), (ulong)objs.Count);
        BinaryPrimitives.WriteUInt64BigEndian(trailer.AsSpan(16), 0);
        BinaryPrimitives.WriteUInt64BigEndian(trailer.AsSpan(24), (ulong)tableOffset);
        ms.Write(trailer);
        return ms.ToArray();

        static byte[] Ascii(string s) => (s.Length < 15 ? new[] { (byte)(0x50 | s.Length) } : new byte[] { 0x5F, 0x10, (byte)s.Length })
            .Concat(Encoding.ASCII.GetBytes(s)).ToArray();
        static byte[] UidObj(byte v) => new byte[] { 0x80, v };
        static byte[] Int(long v) { var b = new byte[9]; b[0] = 0x13; BinaryPrimitives.WriteInt64BigEndian(b.AsSpan(1), v); return b; }
        static byte[] Data(byte[] d) => new byte[] { 0x4F, 0x10, (byte)d.Length }.Concat(d).ToArray();
        static byte[] Arr(params byte[] refs) => new[] { (byte)(0xA0 | refs.Length) }.Concat(refs).ToArray();
        static byte[] Dict(params (byte K, byte V)[] kv) => new[] { (byte)(0xD0 | kv.Length) }.Concat(kv.Select(p => p.K)).Concat(kv.Select(p => p.V)).ToArray();
    }

    private static byte[] BE(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }

    private static SqliteConnection Open(string path)
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        c.Open();
        return c;
    }

    private static void Exec(SqliteConnection c, string sql)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }
}
