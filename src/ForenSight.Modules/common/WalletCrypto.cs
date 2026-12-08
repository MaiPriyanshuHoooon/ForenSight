using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ForenSight.Modules.Analyzers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace ForenSight.Modules.Common;

/// <summary>
/// On-scene wallet decryption and lab-crack-hash export (Gateway #3 §5, amended 2026-12-08). Decrypts
/// a vault/keystore ONLY with an operator-supplied candidate password; when none unlocks it, formats a
/// Hashcat-ready hash for the lab. Offline, read-only, no new dependency (PBKDF2 and AES-GCM from the
/// BCL, scrypt and AES-CTR from the already-referenced BouncyCastle, Keccak from the analyzer layer).
/// </summary>
internal static class WalletCrypto
{
    public const int MaxDecryptPasswords = 10_000; // operator-held known passwords, not a cracking dictionary
    private const int MaxKdfIterations = 10_000_000; // real vaults: pbkdf2 up to ~600k; reject absurd attacker values before they hang the scan
    private const long MaxScryptMemoryBytes = 256L * 1024 * 1024; // 128 * N * r budget, so a hostile scrypt N cannot OOM the host

    // ---- primitives ----------------------------------------------------------------------------
    public static byte[] Pbkdf2Sha256(string password, byte[] salt, int iterations, int dkLen) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, dkLen);

    public static byte[] Scrypt(string password, byte[] salt, int n, int r, int p, int dkLen) =>
        SCrypt.Generate(Encoding.UTF8.GetBytes(password), salt, n, r, p, dkLen);

    /// <summary>AES-GCM decrypt where <paramref name="cipherWithTag"/> is the ciphertext with its 16-byte tag appended (MetaMask/WebCrypto layout). Null on auth failure or a malformed IV. Uses BouncyCastle's GCM, which — unlike the BCL's 12-byte-only <c>AesGcm</c> — accepts the 16-byte IV real MetaMask browser vaults use.</summary>
    public static byte[]? AesGcmDecrypt(byte[] key, byte[] iv, byte[] cipherWithTag)
    {
        if (cipherWithTag.Length < 16 || iv.Length == 0) return null;
        try
        {
            var gcm = new GcmBlockCipher(new AesEngine());
            gcm.Init(forEncryption: false, new AeadParameters(new KeyParameter(key), 128, iv));
            var outBuf = new byte[gcm.GetOutputSize(cipherWithTag.Length)];
            var len = gcm.ProcessBytes(cipherWithTag, 0, cipherWithTag.Length, outBuf, 0);
            gcm.DoFinal(outBuf, len);
            return outBuf;
        }
        catch (Exception ex) when (ex is InvalidCipherTextException or ArgumentException) { return null; } // wrong password (tag mismatch) or a malformed IV/key length
    }

    public static byte[] AesCtrDecrypt(byte[] key, byte[] iv, byte[] ct)
    {
        var cipher = new BufferedBlockCipher(new SicBlockCipher(new AesEngine()));
        cipher.Init(forEncryption: false, new ParametersWithIV(new KeyParameter(key), iv));
        var outBuf = new byte[cipher.GetOutputSize(ct.Length)];
        var len = cipher.ProcessBytes(ct, 0, ct.Length, outBuf, 0);
        len += cipher.DoFinal(outBuf, len);
        return len == outBuf.Length ? outBuf : outBuf[..len];
    }

    // ---- MetaMask / browser-extension vault ----------------------------------------------------
    public sealed record VaultParams(byte[] Salt, byte[] Iv, byte[] Data, int Iterations);

    /// <summary>Parses a MetaMask-shaped vault object (`data`/`iv`/`salt`, optional `keyMetadata.params.iterations`). Null if it is not that shape.</summary>
    public static VaultParams? ReadVault(JsonElement vault)
    {
        if (vault.ValueKind != JsonValueKind.Object) return null;
        if (!TryB64(vault, "data", out var data) || !TryB64(vault, "iv", out var iv) || !TryB64(vault, "salt", out var salt))
            return null;
        var iters = 10_000; // MetaMask's historical default; newer vaults state 600,000 in keyMetadata
        if (vault.TryGetProperty("keyMetadata", out var km) && km.ValueKind == JsonValueKind.Object
            && km.TryGetProperty("params", out var pr) && pr.ValueKind == JsonValueKind.Object
            && pr.TryGetProperty("iterations", out var it) && it.ValueKind == JsonValueKind.Number && it.TryGetInt32(out var n) && n > 0)
            iters = n;
        return new VaultParams(salt, iv, data, iters);
    }

    /// <summary>Tries each candidate password against a MetaMask vault; returns the recovered seed phrase and private keys on the first that decrypts, else null. Null up front when the vault's (attacker-controlled) iteration count is out of range, so the caller falls back to a crack-hash export.</summary>
    public static (string? Seed, IReadOnlyList<string> PrivateKeys)? TryDecryptVault(VaultParams v, IReadOnlyList<string> passwords, CancellationToken ct = default)
    {
        if (v.Iterations is <= 0 or > MaxKdfIterations) return null;
        foreach (var pw in passwords.Take(MaxDecryptPasswords))
        {
            ct.ThrowIfCancellationRequested();
            var key = Pbkdf2Sha256(pw, v.Salt, v.Iterations, 32);
            var pt = AesGcmDecrypt(key, v.Iv, v.Data);
            if (pt is null) continue;
            try
            {
                using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(pt));
                return (ExtractMnemonic(doc.RootElement), ExtractAll(doc.RootElement, "privateKey"));
            }
            catch (JsonException) { return (null, Array.Empty<string>()); } // decrypted but unexpected shape
        }
        return null;
    }

    /// <summary>Hashcat <c>-m 26600</c> line for a MetaMask vault: <c>$metamask$SALT$IV$DATA</c> (each base64).</summary>
    public static string MetaMaskHash(VaultParams v) =>
        $"$metamask${Convert.ToBase64String(v.Salt)}${Convert.ToBase64String(v.Iv)}${Convert.ToBase64String(v.Data)}";

    // ---- Ethereum keystore (web3 secret storage) -----------------------------------------------
    /// <summary>Tries each password against a web3 keystore `crypto` object; returns the 32-byte private key as hex on the first that passes the MAC, else null. <paramref name="ceiling"/> names an unsupported cipher/kdf.</summary>
    public static string? TryDecryptKeystore(JsonElement crypto, IReadOnlyList<string> passwords, out string? ceiling, CancellationToken ct = default)
    {
        ceiling = null;
        var cipher = Str(crypto, "cipher");
        if (cipher != "aes-128-ctr") { ceiling = $"keystore cipher '{cipher}' is not supported (only aes-128-ctr)"; return null; }
        if (!TryHex(crypto, "ciphertext", out var ctext) || !crypto.TryGetProperty("cipherparams", out var cp)
            || !TryHex(cp, "iv", out var iv) || !TryHex(crypto, "mac", out var mac))
            return null;
        var kdf = Str(crypto, "kdf");
        if (!crypto.TryGetProperty("kdfparams", out var kp) || !TryHex(kp, "salt", out var salt))
            return null;
        // Every KDF parameter below is attacker-controlled JSON from a target file. Validate each
        // BEFORE deriving: an out-of-range value must become a disclosed ceiling, never an uncaught
        // throw (which would wipe the whole wallet stage) or an unbounded scrypt/pbkdf2 allocation.
        var dklen = Int(kp, "dklen", 32);
        if (dklen is < 32 or > 64) { ceiling = $"keystore dklen {dklen} is out of range (32..64); dk[16:32] is the MAC key, so <32 is malformed"; return null; }

        Func<string, byte[]> derive;
        if (kdf == "scrypt")
        {
            int n = Int(kp, "n", 0), r = Int(kp, "r", 0), p = Int(kp, "p", 0);
            if (n < 2 || (n & (n - 1)) != 0 || r is < 1 or > 32 || p is < 1 or > 16 || 128L * n * r > MaxScryptMemoryBytes)
            { ceiling = $"keystore scrypt parameters (n={n}, r={r}, p={p}) are unsupported or exceed the memory budget"; return null; }
            derive = pw => Scrypt(pw, salt, n, r, p, dklen);
        }
        else if (kdf == "pbkdf2")
        {
            int c = Int(kp, "c", 0);
            if (c is < 1 or > MaxKdfIterations) { ceiling = $"keystore pbkdf2 iteration count {c} is out of range (1..{MaxKdfIterations})"; return null; }
            derive = pw => Pbkdf2Sha256(pw, salt, c, dklen);
        }
        else { ceiling = $"keystore KDF '{kdf}' is not supported (only scrypt and pbkdf2)"; return null; }

        foreach (var pw in passwords.Take(MaxDecryptPasswords))
        {
            ct.ThrowIfCancellationRequested();
            var dk = derive(pw);
            // MAC = keccak256( dk[16:32] || ciphertext ); guards against a wrong password.
            var macInput = new byte[16 + ctext.Length];
            Array.Copy(dk, 16, macInput, 0, 16);
            Array.Copy(ctext, 0, macInput, 16, ctext.Length);
            if (!CryptographicOperations.FixedTimeEquals(Keccak256.Hash(macInput), mac)) continue;
            return Convert.ToHexString(AesCtrDecrypt(dk[..16], iv, ctext)).ToLowerInvariant();
        }
        return null;
    }

    /// <summary>Hashcat line for a web3 keystore (<c>-m 15700</c> scrypt, <c>-m 15600</c> pbkdf2), ethereum2john format. Null if the crypto object is not a shape we can format. Sets <paramref name="mode"/> to the Hashcat mode string.</summary>
    public static string? KeystoreHash(JsonElement crypto, out string mode)
    {
        mode = "";
        var kdf = Str(crypto, "kdf");
        if (!TryHexStr(crypto, "ciphertext", out var ct) || !TryHexStr(crypto, "mac", out var mac)
            || !crypto.TryGetProperty("kdfparams", out var kp) || !TryHexStr(kp, "salt", out var salt))
            return null;
        if (kdf == "scrypt")
        {
            mode = "-m 15700";
            return $"$ethereum$s*{Int(kp, "n", 0)}*{Int(kp, "r", 0)}*{Int(kp, "p", 0)}*{salt}*{ct}*{mac}";
        }
        if (kdf == "pbkdf2")
        {
            mode = "-m 15600"; // Ethereum Wallet, PBKDF2-HMAC-SHA256 ($ethereum$p*). NOT -m 16300, which is the Pre-Sale wallet ($ethereum$w*).
            return $"$ethereum$p*{Int(kp, "c", 0)}*{salt}*{ct}*{mac}";
        }
        return null;
    }

    private static bool TryHexStr(JsonElement o, string name, out string hex)
    {
        hex = "";
        if (!o.TryGetProperty(name, out var e) || e.ValueKind != JsonValueKind.String) return false;
        var s = e.GetString()!;
        hex = s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? s[2..] : s;
        return hex.Length > 0 && hex.Length % 2 == 0 && hex.All(Uri.IsHexDigit);
    }

    // ---- shared helpers ------------------------------------------------------------------------
    private static string? ExtractMnemonic(JsonElement root)
    {
        string? found = null;
        JsonHelpers.Walk(root, 20_000, (node, name) =>
        {
            if (found is not null || !string.Equals(name, "mnemonic", StringComparison.OrdinalIgnoreCase)) return;
            if (node.ValueKind == JsonValueKind.String) found = node.GetString();
            // Some keyrings store the mnemonic as an array of UTF-8 byte codes.
            else if (node.ValueKind == JsonValueKind.Array)
            {
                var bytes = new List<byte>();
                foreach (var e in node.EnumerateArray())
                    if (e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var b) && b is >= 0 and <= 255) bytes.Add((byte)b);
                if (bytes.Count > 0) found = Encoding.UTF8.GetString(bytes.ToArray());
            }
        });
        return found;
    }

    private static IReadOnlyList<string> ExtractAll(JsonElement root, string propertyName)
    {
        var all = new List<string>();
        JsonHelpers.Walk(root, 20_000, (node, name) =>
        {
            if (all.Count < 50 && node.ValueKind == JsonValueKind.String && string.Equals(name, propertyName, StringComparison.OrdinalIgnoreCase))
                if (node.GetString() is { Length: > 0 } s && !all.Contains(s)) all.Add(s);
        });
        return all;
    }

    private static bool TryB64(JsonElement o, string name, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (!o.TryGetProperty(name, out var e) || e.ValueKind != JsonValueKind.String) return false;
        try { bytes = Convert.FromBase64String(e.GetString()!); return true; } catch (FormatException) { return false; }
    }

    private static bool TryHex(JsonElement o, string name, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (!o.TryGetProperty(name, out var e) || e.ValueKind != JsonValueKind.String) return false;
        var s = e.GetString()!;
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        if (s.Length == 0 || s.Length % 2 != 0) return false;
        try { bytes = Convert.FromHexString(s); return true; } catch (FormatException) { return false; }
    }

    private static string? Str(JsonElement o, string name) =>
        o.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;

    private static int Int(JsonElement o, string name, int fallback) =>
        o.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out var n) ? n : fallback;
}
