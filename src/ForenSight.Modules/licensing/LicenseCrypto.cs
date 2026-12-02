using System.Security.Cryptography;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// The symmetric primitives for the crypto-load-bearing entitlement scheme (docs/decisions/licensing.md
/// §7 Q8). All from <see cref="System.Security.Cryptography"/> (net8 ships AES-256-GCM + HKDF-SHA256) —
/// nothing hand-rolled. Ed25519 is the ONE primitive net8 lacks; that lives in <see cref="Ed25519Signing"/>.
///
/// Envelope shape: the generic tier→module entitlement table is AES-256-GCM sealed under a random
/// build-time CONTENT key and embedded in the binary. Each signed licence carries that content key
/// WRAPPED under a KEK derived from (a) 32 bytes of secret key material in the licence + (b) the live
/// controller-serial fingerprint. No genuine licence ⇒ no wrapped key ⇒ nothing decrypts; a cloned
/// licence on a different stick ⇒ different fingerprint ⇒ wrong KEK ⇒ GCM auth-tag failure ⇒ hard fail.
/// </summary>
internal static class LicenseCrypto
{
    private const int NonceLen = 12;   // AES-GCM standard nonce
    private const int TagLen = 16;     // 128-bit auth tag
    public const int KeyLen = 32;      // AES-256 / content key / key material

    private const string KekInfo = "ForenSight-entitlement-kek-v1";
    private const string IndexKeyInfo = "ForenSight-content-index-v1";

    /// <summary>
    /// Derive the AES-256 key for the Gateway #10 content-index envelope's optional licence-bound mode
    /// (docs/decisions/content-search-index.md §6 Q7). SAME HKDF inputs as <see cref="DeriveKek"/> — the
    /// live controller-serial <paramref name="fingerprint"/> as IKM and the licence's 32 secret bytes as
    /// salt — but a DISTINCT <c>info</c> label so this key is cryptographically separated from the
    /// entitlement KEK (never the same key for two purposes). Reproducible on re-open only on the SAME
    /// USB + SAME licence, so the index is unreadable off the stick that made it.
    /// </summary>
    public static byte[] DeriveIndexKey(byte[] fingerprint, byte[] keyMaterial) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm: fingerprint, outputLength: KeyLen,
            salt: keyMaterial, info: System.Text.Encoding.ASCII.GetBytes(IndexKeyInfo));

    /// <summary>
    /// Derive the key-encryption-key that wraps the content key. Binds BOTH inputs Q8 names:
    /// <paramref name="fingerprint"/> = SHA-256(serial+salt) as the HKDF IKM (b — the live device),
    /// <paramref name="keyMaterial"/> = the licence's 32 secret bytes as the HKDF salt (a — the licence).
    /// Change either and the KEK changes, so the wrap (below) fails its GCM tag.
    /// </summary>
    public static byte[] DeriveKek(byte[] fingerprint, byte[] keyMaterial) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm: fingerprint, outputLength: KeyLen,
            salt: keyMaterial, info: System.Text.Encoding.ASCII.GetBytes(KekInfo));

    /// <summary>AES-256-GCM seal → <c>nonce(12) ‖ ciphertext ‖ tag(16)</c>, a single self-contained blob.</summary>
    public static byte[] Seal(byte[] key, byte[] plaintext)
    {
        RunKeyFingerprints.Note(key);   // fingerprint only, for self-key suppression in a memory key scan
        var nonce = RandomNumberGenerator.GetBytes(NonceLen);
        var ct = new byte[plaintext.Length];
        var tag = new byte[TagLen];
        using var gcm = new AesGcm(key, TagLen);
        gcm.Encrypt(nonce, plaintext, ct, tag);
        var blob = new byte[NonceLen + ct.Length + TagLen];
        Buffer.BlockCopy(nonce, 0, blob, 0, NonceLen);
        Buffer.BlockCopy(ct, 0, blob, NonceLen, ct.Length);
        Buffer.BlockCopy(tag, 0, blob, NonceLen + ct.Length, TagLen);
        return blob;
    }

    /// <summary>AES-256-GCM open of a <see cref="Seal"/> blob. Returns null on ANY authentication
    /// failure (wrong key, tampered blob, truncated) — the caller treats null as a hard licence
    /// failure (Q8: no plaintext to fall through to).</summary>
    public static byte[]? Open(byte[] key, byte[] blob)
    {
        RunKeyFingerprints.Note(key);   // fingerprint only, for self-key suppression in a memory key scan
        if (blob.Length < NonceLen + TagLen)
            return null;
        var nonce = blob[..NonceLen];
        var tag = blob[^TagLen..];
        var ct = blob[NonceLen..^TagLen];
        var pt = new byte[ct.Length];
        try
        {
            using var gcm = new AesGcm(key, TagLen);
            gcm.Decrypt(nonce, ct, tag, pt);
            return pt;
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }
}
