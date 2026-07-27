using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using ForenSight.Modules.Licensing;

namespace ForenSight.Modules.Search;

/// <summary>How the content-index AES-256 key is derived (docs/gateways/content-search-index.md §6 Q7).</summary>
internal enum IndexKeyClass : byte
{
    /// <summary>Operator passphrase via Argon2id (the portable default — a reviewer on any machine can open it).</summary>
    PassphraseArgon2id = 1,
    /// <summary>Licence + controller-serial HKDF (Gateway #8 §7 Q8) — the index is unreadable off the creating USB.</summary>
    LicenceBoundHkdf = 2,
}

/// <summary>The key + its class for one seal/open. Passphrase mode carries the passphrase (the builder
/// generates the Argon2 salt); licence mode carries the already-derived 32-byte HKDF key.</summary>
internal sealed record IndexKeySource(IndexKeyClass Class, string? Passphrase, byte[]? DerivedKey)
{
    public static IndexKeySource FromPassphrase(string passphrase) =>
        new(IndexKeyClass.PassphraseArgon2id, passphrase, null);
    public static IndexKeySource FromLicenceKey(byte[] key32) =>
        new(IndexKeyClass.LicenceBoundHkdf, null, key32);
}

/// <summary>Result of opening an envelope: the decrypted plaintext <c>.db</c> bytes plus the integrity
/// verdict lines to disclose (§3). <see cref="Plaintext"/> is null on a hard refusal (Q8).</summary>
internal sealed record EnvelopeOpenResult(byte[]? Plaintext, IReadOnlyList<string> Disclosures, string? RefusalReason)
{
    public bool Ok => Plaintext is not null;
}

/// <summary>
/// The AES-256-GCM envelope sealing a finished FTS5 <c>.db</c> at rest (docs/gateways/content-search-index.md
/// §6 Q7/Q9 — envelope, NOT a SQLCipher/native-provider swap). Reuses the Gateway #8 <see cref="LicenseCrypto"/>
/// primitives (AES-256-GCM Seal/Open, HKDF); the ONE thing Gateway #8 didn't need is a passphrase KDF, so
/// Argon2id comes from the already-vendored BouncyCastle. No new dependency.
///
/// Wire format (all little-endian; length-prefixed via <see cref="BinaryWriter"/>):
///   magic "FSIDX1" (6) · formatVersion (1) · keyClass (1) ·
///   salt (len32+bytes, empty for licence mode) · argonIterations (i32) · argonMemKiB (i32) · argonParallelism (i32) ·
///   plaintextSha256 (32) · signature (len32+bytes, empty if unsigned) · sealedBlob (len32+bytes = nonce‖ct‖tag)
///
/// Integrity (Q8): GCM authenticates the ciphertext — a hand-edited <c>.db</c> or wrong key fails Open and is
/// REFUSED. The recorded SHA-256 of the plaintext is re-computed after decrypt and compared (catches a swapped
/// header); an optional Ed25519 signature over that hash (verified with the embedded Gateway #8 public key) is
/// checked when present. Any failure ⇒ refusal, never silent trust.
/// </summary>
internal static class ContentIndexEnvelope
{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("FSIDX1");
    private const byte FormatVersion = 1;

    // Argon2id work factors for a passphrase protecting evidence content at rest. Interactive-but-firm:
    // 64 MiB, 3 passes, single lane. Stored in the header so a future tuning doesn't break old indexes.
    private const int ArgonIterations = 3;
    private const int ArgonMemoryKiB = 64 * 1024;
    private const int ArgonParallelism = 1;
    private const int SaltLen = 16;

    /// <summary>Derive the AES-256 key for a passphrase envelope, generating a fresh salt (seal side).</summary>
    private static byte[] DeriveArgon2id(string passphrase, byte[] salt, int iterations, int memKiB, int parallelism)
    {
        var p = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithIterations(iterations)
            .WithMemoryAsKB(memKiB)
            .WithParallelism(parallelism)
            .WithSalt(salt)
            .Build();
        var gen = new Argon2BytesGenerator();
        gen.Init(p);
        var key = new byte[LicenseCrypto.KeyLen];
        gen.GenerateBytes(Encoding.UTF8.GetBytes(passphrase), key, 0, key.Length);
        return key;
    }

    /// <summary>Seal <paramref name="plaintextDb"/> into the envelope bytes. <paramref name="signingSeed"/>
    /// is the optional Ed25519 private seed (dev/test only — the field binary has no private key, so
    /// signatures are absent by default, matching Q8's "optional" signature).</summary>
    public static byte[] Seal(byte[] plaintextDb, IndexKeySource key, byte[]? signingSeed = null)
    {
        byte[] aesKey;
        byte[] salt;
        int iters = 0, mem = 0, par = 0;
        if (key.Class == IndexKeyClass.PassphraseArgon2id)
        {
            if (string.IsNullOrEmpty(key.Passphrase))
                throw new ArgumentException("Passphrase key source requires a passphrase.", nameof(key));
            salt = RandomNumberGenerator.GetBytes(SaltLen);
            iters = ArgonIterations; mem = ArgonMemoryKiB; par = ArgonParallelism;
            aesKey = DeriveArgon2id(key.Passphrase, salt, iters, mem, par);
        }
        else
        {
            if (key.DerivedKey is not { Length: LicenseCrypto.KeyLen })
                throw new ArgumentException("Licence-bound key source requires a 32-byte derived key.", nameof(key));
            salt = Array.Empty<byte>();
            aesKey = key.DerivedKey;
        }

        var sha = SHA256.HashData(plaintextDb);
        var sig = signingSeed is null ? Array.Empty<byte>() : Ed25519Signing.Sign(signingSeed, sha);
        var sealed_ = LicenseCrypto.Seal(aesKey, plaintextDb);

        using var ms = new MemoryStream();
        using var w = new BinaryWriter(ms);
        w.Write(Magic);
        w.Write(FormatVersion);
        w.Write((byte)key.Class);
        WriteBytes(w, salt);
        w.Write(iters); w.Write(mem); w.Write(par);
        w.Write(sha);
        WriteBytes(w, sig);
        WriteBytes(w, sealed_);
        w.Flush();
        return ms.ToArray();
    }

    /// <summary>Open an envelope. <paramref name="passphrase"/> is required for a passphrase envelope,
    /// <paramref name="licenceKey"/> for a licence-bound one — the mismatch (giving a passphrase to a
    /// licence-bound index or vice-versa) is a clean refusal, not a crash. <paramref name="verifyPublicKey"/>
    /// is the embedded Ed25519 public key used to verify a present signature.</summary>
    public static EnvelopeOpenResult Open(
        byte[] envelope, string? passphrase, byte[]? licenceKey, byte[]? verifyPublicKey)
    {
        var disclosures = new List<string>();
        IndexKeyClass keyClass;
        byte[] salt, sha, sig, sealedBlob;
        int iters, mem, par;
        try
        {
            using var ms = new MemoryStream(envelope);
            using var r = new BinaryReader(ms);
            var magic = r.ReadBytes(Magic.Length);
            if (!magic.AsSpan().SequenceEqual(Magic))
                return Refuse(disclosures, "not a ForenSight content index (bad magic) — refusing.");
            var fmt = r.ReadByte();
            if (fmt != FormatVersion)
                return Refuse(disclosures, $"unsupported index format version {fmt} (expected {FormatVersion}).");
            keyClass = (IndexKeyClass)r.ReadByte();
            // A length prefix can never exceed the envelope's own size — bound reads by it so a corrupt
            // header can't request a giant allocation, without capping legitimately large indexes (Q10).
            var max = envelope.Length;
            salt = ReadBytes(r, max);
            iters = r.ReadInt32(); mem = r.ReadInt32(); par = r.ReadInt32();
            sha = r.ReadBytes(32);
            sig = ReadBytes(r, max);
            sealedBlob = ReadBytes(r, max);
        }
        catch (Exception ex) when (ex is EndOfStreamException or IOException or ArgumentException)
        {
            return Refuse(disclosures, "index envelope is truncated or malformed — refusing (possible tamper).");
        }

        byte[] aesKey;
        if (keyClass == IndexKeyClass.PassphraseArgon2id)
        {
            if (string.IsNullOrEmpty(passphrase))
                return Refuse(disclosures, "this index is passphrase-encrypted — supply --passphrase.");
            aesKey = DeriveArgon2id(passphrase, salt, iters, mem, par);
        }
        else if (keyClass == IndexKeyClass.LicenceBoundHkdf)
        {
            if (licenceKey is not { Length: LicenseCrypto.KeyLen })
                return Refuse(disclosures, "this index is licence-bound — supply --license (the SAME licence + USB that created it).");
            aesKey = licenceKey;
        }
        else
        {
            return Refuse(disclosures, $"unknown index key class {(byte)keyClass}.");
        }

        var plaintext = LicenseCrypto.Open(aesKey, sealedBlob);
        if (plaintext is null)
            return Refuse(disclosures,
                keyClass == IndexKeyClass.PassphraseArgon2id
                    ? "decryption failed — wrong passphrase, or the index was tampered with (GCM auth failure)."
                    : "decryption failed — wrong licence/USB, or the index was tampered with (GCM auth failure).");

        // GCM already guarantees ciphertext integrity; this re-hash catches a swapped/edited HEADER hash
        // and is the value disclosed in the footprint chain-of-custody (Q8).
        var actual = SHA256.HashData(plaintext);
        if (!actual.AsSpan().SequenceEqual(sha))
            return Refuse(disclosures, "recorded SHA-256 does not match the decrypted index — refusing (tamper).");
        disclosures.Add($"Index integrity: decrypted content SHA-256 = {Convert.ToHexString(actual).ToLowerInvariant()} (verified against the recorded hash).");

        if (sig.Length > 0)
        {
            if (verifyPublicKey is null || !Ed25519Signing.Verify(verifyPublicKey, sha, sig))
                return Refuse(disclosures, "Ed25519 signature on the index did not verify against the embedded public key — refusing (tamper/forgery).");
            disclosures.Add("Index integrity: Ed25519 signature VERIFIED against the embedded Gateway #8 public key.");
        }
        else
        {
            disclosures.Add("Index integrity: no Ed25519 signature present (unsigned index — the SHA-256 + AES-GCM auth tag are the integrity floor).");
        }

        return new EnvelopeOpenResult(plaintext, disclosures, null);
    }

    private static EnvelopeOpenResult Refuse(List<string> disclosures, string reason) =>
        new(null, disclosures, reason);

    private static void WriteBytes(BinaryWriter w, byte[] b) { w.Write(b.Length); w.Write(b); }

    private static byte[] ReadBytes(BinaryReader r, long max)
    {
        var len = r.ReadInt32();
        if (len < 0 || len > max)
            throw new IOException("implausible length prefix in index envelope.");
        return r.ReadBytes(len);
    }
}
