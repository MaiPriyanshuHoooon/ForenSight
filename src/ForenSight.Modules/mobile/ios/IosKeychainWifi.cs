using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Mobile.Ios;

/// <summary>
/// Saved Wi-Fi passwords from the encrypted backup's <c>keychain-backup.plist</c>. Each <c>genp</c> item's <c>v_Data</c> is version(u32 LE)=3, protection class(u32 LE), wrapped-key
/// length(u32 LE), the item key (RFC 3394-wrapped by the backup keybag's class key), then AES-256-GCM ciphertext + 16-byte tag. Apple's GCM here uses an EMPTY IV (so J0 is the zero
/// block, which .NET's AesGcm cannot express), hence the small GCM below. The plaintext is a DER SET of (UTF8 key, value) pairs holding every attribute (svce, acct, agrp, v_Data...).
/// Items in the ThisDeviceOnly classes (9 to 11) are wrapped with a key that never left the phone and cannot be opened from a backup.
/// </summary>
internal static class IosKeychainWifi
{
    public sealed class Result
    {
        /// <summary>SSID bytes (hex) to the clear-text password.</summary>
        public Dictionary<string, string> Passwords { get; } = new(StringComparer.Ordinal);
        /// <summary>Wallet-app keychain items decrypted from the backup (seed phrases, private keys).</summary>
        public List<WalletSecret> WalletSecrets { get; } = new();
        public int Items, Decrypted, NotDecryptable, Malformed, WifiItems, WalletItems, Tombstones;
    }

    /// <summary>One decrypted wallet-app keychain item. <paramref name="Secret"/> is the clear-text value (a recovery phrase or a private key); "(hex) ..." when it is not valid UTF-8.</summary>
    public sealed record WalletSecret(string App, string Account, string Service, string AccessGroup, uint ProtectionClass, string Secret);

    // Access-group / service substrings for common non-custodial wallet apps whose keychain item
    // holds a recovery phrase or private key. An iOS access group is "<team-id>.<bundle>", so a
    // substring match on the bundle fragment is enough.
    private static readonly (string Needle, string App)[] WalletApps =
    {
        ("io.metamask", "MetaMask"),
        ("com.wallet.crypto.trustapp", "Trust Wallet"),
        ("trustwallet", "Trust Wallet"),
        ("com.coinbase.wallet", "Coinbase Wallet"),
        ("exodusmovement", "Exodus"),
        ("com.exodus", "Exodus"),
        ("app.phantom", "Phantom"),
        ("org.phantom", "Phantom"),
        ("me.rainbow", "Rainbow"),
        ("io.rainbow", "Rainbow"),
        ("piuccio.opensource.Mycelium", "Mycelium"),
        ("com.bitcoin.blockchain", "Blockchain.com"),
    };

    /// <summary>The friendly wallet name when the access group or service names a known wallet app, else null.</summary>
    internal static string? MatchWalletApp(string accessGroup, string service)
    {
        foreach (var (needle, app) in WalletApps)
            if (accessGroup.Contains(needle, StringComparison.OrdinalIgnoreCase) || service.Contains(needle, StringComparison.OrdinalIgnoreCase))
                return app;
        return null;
    }

    /// <summary>True when the clear-text secret reads as a BIP-39 recovery phrase (12 to 24 words, mostly on the wordlist), so it can be labelled a seed phrase rather than a raw key.</summary>
    internal static bool LooksLikeMnemonic(string secret)
    {
        var words = secret.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return words.Length is >= 12 and <= 24 && words.Count(JsonHelpers.IsBip39Word) * 2 >= words.Length;
    }

    public static Result Read(byte[] keychainPlist, BackupDecryptor decryptor, CancellationToken ct = default)
    {
        var res = new Result();
        if (PlistReader.ParseAny(keychainPlist) is not Dictionary<string, object?> root || root.GetValueOrDefault("genp") is not List<object?> genp)
            return res;
        foreach (var o in genp)
        {
            ct.ThrowIfCancellationRequested();
            res.Items++;
            if (o is not Dictionary<string, object?> e || e.GetValueOrDefault("v_Data") is not byte[] v || v.Length < 12 + 16)
            {
                res.Malformed++;
                continue;
            }
            var version = BinaryPrimitives.ReadUInt32LittleEndian(v);
            var cls = BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(4));
            var wlen = BinaryPrimitives.ReadUInt32LittleEndian(v.AsSpan(8));
            if (version != 3 || wlen is < 24 or > 128 || 12L + wlen + 16 > v.Length)
            {
                res.Malformed++;
                continue;
            }
            var key = decryptor.TryUnwrapForClass(cls, v.AsSpan(12, (int)wlen).ToArray());
            if (key is null || key.Length is not (16 or 24 or 32))
            {
                res.NotDecryptable++;
                continue;
            }
            var body = v.AsSpan(12 + (int)wlen);
            var plain = GcmEmptyIv(key, body[..^16], body[^16..]);
            if (plain is null)
            {
                res.Malformed++;
                continue;
            }
            res.Decrypted++;
            var attrs = ParseDer(plain);
            if (attrs is null)
            {
                res.Malformed++;
                continue;
            }
            if (attrs.TryGetValue("tomb", out var tomb) && tomb.Length == 1 && tomb[0] != 0)
            {
                res.Tombstones++;
                continue;
            }
            var svce = attrs.TryGetValue("svce", out var sv) ? Encoding.UTF8.GetString(sv) : "";
            var agrp = attrs.TryGetValue("agrp", out var ag) ? Encoding.UTF8.GetString(ag) : "";
            attrs.TryGetValue("v_Data", out var secret);

            if (svce == "AirPort" && attrs.TryGetValue("acct", out var acct) && acct.Length > 0 && secret is not null)
            {
                res.WifiItems++;
                try { res.Passwords[Convert.ToHexString(acct)] = new UTF8Encoding(false, true).GetString(secret); }
                catch (DecoderFallbackException) { res.Passwords[Convert.ToHexString(acct)] = "(hex) " + Convert.ToHexString(secret).ToLowerInvariant(); }
                continue;
            }

            if (secret is { Length: > 0 } && MatchWalletApp(agrp, svce) is { } walletApp)
            {
                res.WalletItems++;
                var account = attrs.TryGetValue("acct", out var wa) && wa.Length > 0 ? Encoding.UTF8.GetString(wa) : "";
                string text;
                try { text = new UTF8Encoding(false, true).GetString(secret); }
                catch (DecoderFallbackException) { text = "(hex) " + Convert.ToHexString(secret).ToLowerInvariant(); }
                res.WalletSecrets.Add(new WalletSecret(walletApp, account, svce, agrp, cls, text));
            }
        }
        return res;
    }

    /// <summary>The DER SET of SEQUENCE(UTF8 key, value) as key to raw value bytes (an INTEGER is its content bytes); null on any shape error.</summary>
    internal static Dictionary<string, byte[]>? ParseDer(byte[] b)
    {
        var d = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var p = 0;
        if (!Header(b, ref p, 0x31, out var end))
            return null;
        while (p < end)
        {
            if (!Header(b, ref p, 0x30, out var seqEnd) || !Header(b, ref p, 0x0C, out var kEnd))
                return null;
            var key = Encoding.UTF8.GetString(b, p, kEnd - p);
            p = kEnd;
            if (p >= seqEnd || !Len(b, p + 1, out var vl, out var vs) || vs + vl > seqEnd)
                return null;
            d[key] = b.AsSpan(vs, vl).ToArray();
            p = seqEnd;
        }
        return d;
    }

    private static bool Header(byte[] b, ref int p, byte tag, out int end)
    {
        end = 0;
        if (p >= b.Length || b[p] != tag || !Len(b, p + 1, out var len, out var start) || start + len > b.Length)
            return false;
        p = start;
        end = start + len;
        return true;
    }

    private static bool Len(byte[] b, int p, out int len, out int start)
    {
        len = 0;
        start = p;
        if (p >= b.Length)
            return false;
        var n = b[p++];
        if ((n & 0x80) == 0) { len = n; start = p; return true; }
        var c = n & 0x7F;
        if (c is 0 or > 4 || p + c > b.Length)
            return false;
        long l = 0;
        for (var i = 0; i < c; i++)
            l = (l << 8) | b[p + i];
        if (l > int.MaxValue)
            return false;
        len = (int)l;
        start = p + c;
        return true;
    }

    /// <summary>AES-GCM with a zero-length IV (J0 = 0^128), no AAD; null when the tag does not verify.</summary>
    internal static byte[]? GcmEmptyIv(byte[] key, ReadOnlySpan<byte> ct, ReadOnlySpan<byte> tag)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        Span<byte> h = stackalloc byte[16];
        aes.EncryptEcb(new byte[16], h, PaddingMode.None);
        var hv = ToPair(h);
        (ulong hi, ulong lo) y = (0, 0);
        for (var i = 0; i < ct.Length; i += 16)
        {
            Span<byte> blk = stackalloc byte[16];
            ct.Slice(i, Math.Min(16, ct.Length - i)).CopyTo(blk);
            var x = ToPair(blk);
            y = Mul((y.hi ^ x.hi, y.lo ^ x.lo), hv);
        }
        y = Mul((y.hi, y.lo ^ ((ulong)ct.Length * 8)), hv);
        Span<byte> e0 = stackalloc byte[16];
        aes.EncryptEcb(new byte[16], e0, PaddingMode.None);
        var t0 = ToPair(e0);
        Span<byte> want = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(want, t0.hi ^ y.hi);
        BinaryPrimitives.WriteUInt64BigEndian(want[8..], t0.lo ^ y.lo);
        if (!CryptographicOperations.FixedTimeEquals(want, tag))
            return null;
        var plain = new byte[ct.Length];
        var ctr = new byte[16];
        var ks = new byte[16];
        for (var i = 0; i < ct.Length; i += 16)
        {
            BinaryPrimitives.WriteUInt32BigEndian(ctr.AsSpan(12), (uint)(i / 16 + 1));
            aes.EncryptEcb(ctr, ks, PaddingMode.None);
            for (var j = 0; j < 16 && i + j < ct.Length; j++)
                plain[i + j] = (byte)(ct[i + j] ^ ks[j]);
        }
        return plain;
    }

    private static (ulong hi, ulong lo) ToPair(ReadOnlySpan<byte> b) => (BinaryPrimitives.ReadUInt64BigEndian(b), BinaryPrimitives.ReadUInt64BigEndian(b[8..]));

    // ponytail: bitwise GF(2^128) multiply, about 128 steps a block; a table-driven one if keychains reach hundreds of MB
    private static (ulong hi, ulong lo) Mul((ulong hi, ulong lo) x, (ulong hi, ulong lo) y)
    {
        ulong zh = 0, zl = 0, vh = y.hi, vl = y.lo;
        for (var i = 0; i < 128; i++)
        {
            var bit = i < 64 ? (x.hi >> (63 - i)) & 1 : (x.lo >> (127 - i)) & 1;
            if (bit == 1) { zh ^= vh; zl ^= vl; }
            var lsb = vl & 1;
            vl = (vl >> 1) | (vh << 63);
            vh >>= 1;
            if (lsb == 1) vh ^= 0xE100000000000000UL;
        }
        return (zh, zl);
    }
}
