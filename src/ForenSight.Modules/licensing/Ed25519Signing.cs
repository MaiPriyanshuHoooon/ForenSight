using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace ForenSight.Modules.Licensing;

/// <summary>
/// Ed25519 detached-signature verify/sign (docs/decisions/licensing.md §7 Q2 — the minisign/signify
/// offline pattern). net8's <see cref="System.Security.Cryptography"/> has no Ed25519, so this wraps
/// BouncyCastle (pure-managed, NativeAOT-friendly — no libsodium native dependency to break the
/// single-file publish). We do NOT hand-roll the curve (locked prohibition).
///
/// VERIFY runs in the field binary against the embedded public key. SIGN is used ONLY by the dev
/// provisioning tool (<see cref="DevProvisioning"/>) and tests — the real private key is §17
/// lab-only and never lives in the repo or the shipped binary.
/// </summary>
internal static class Ed25519Signing
{
    public const int PublicKeyLen = 32;
    public const int PrivateSeedLen = 32;
    public const int SignatureLen = 64;

    /// <summary>Verify a detached signature over <paramref name="message"/> with a raw 32-byte public key.
    /// Returns false (never throws) on a bad key length, bad signature length, or a failed verify.</summary>
    public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
    {
        if (publicKey.Length != PublicKeyLen || signature.Length != SignatureLen)
            return false;
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(forSigning: false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Dev/test only: sign <paramref name="message"/> with a raw 32-byte private seed.</summary>
    public static byte[] Sign(byte[] privateSeed, byte[] message)
    {
        var signer = new Ed25519Signer();
        signer.Init(forSigning: true, new Ed25519PrivateKeyParameters(privateSeed, 0));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Dev/test only: derive the raw 32-byte public key from a private seed.</summary>
    public static byte[] PublicFromSeed(byte[] privateSeed) =>
        new Ed25519PrivateKeyParameters(privateSeed, 0).GeneratePublicKey().GetEncoded();
}
