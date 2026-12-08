using System.Text.Json;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Verifies the Gateway #3 §5 (amended 2026-12-08) on-scene wallet decryption against vectors built
/// by INDEPENDENT reference implementations: the MetaMask vault by Python's cryptography (PBKDF2 +
/// AES-GCM), the Ethereum keystore by the canonical Web3 Secret Storage Definition vector (password
/// "testpassword"). A green run here is what proves the decrypt path actually recovers the secret
/// rather than degrading silently to empty — the real-host gate for a pure-crypto path.
/// </summary>
public sealed class WalletCryptoTests
{
    private const string Mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow";

    // Built by Python cryptography: PBKDF2-SHA256(pw, salt, 10000, 32) -> AES-256-GCM(iv), data = ciphertext||tag.
    // IV is 16 bytes, as real MetaMask browser vaults (@metamask/browser-passworder) use — the BCL AesGcm
    // only accepts 12, so this vector is what proves the BouncyCastle GCM path handles the real-world case.
    private const string MmPassword = "correct-horse-battery";
    private const string MmSalt = "ABEiM0RVZneImaq7zN3u/wARIjNEVWZ3iJmqu8zd7v8=";
    private const string MmIv = "CgsMDQ4PEBESExQVFhcYGQ==";
    private const string MmData = "LeF1nT3vHzfD0lAWBzB/zuxk38vLW6nCue6Rtr2BxVThqb3S58JI+gVp/UtI0EEIjN0Pl0+t1UHKRYT9R9Ii8PM3mGxtzZFlsPMl3k7FfdySIhhADsdQraQh8AjpAEhDfZfF/59w9SrnKU0/PXLL0rmf5wbkho3nlfKv43jFGctAx6igOyZXV5BZwLrdUbFAljIVdorjFP+aKOTLekWPNSjToE6W";

    private static JsonElement Vault(string data) => JsonDocument.Parse(
        $"{{\"data\":\"{data}\",\"iv\":\"{MmIv}\",\"salt\":\"{MmSalt}\"}}").RootElement;

    [Fact]
    public void Metamask_vault_decrypts_to_the_seed_with_the_right_password()
    {
        var v = WalletCrypto.ReadVault(Vault(MmData));
        Assert.NotNull(v);
        var r = WalletCrypto.TryDecryptVault(v!, new[] { "wrong", MmPassword });
        Assert.NotNull(r);
        Assert.Equal(Mnemonic, r!.Value.Seed);
    }

    [Fact]
    public void Metamask_vault_does_not_unlock_for_a_wrong_password()
    {
        var v = WalletCrypto.ReadVault(Vault(MmData));
        Assert.NotNull(v);
        Assert.Null(WalletCrypto.TryDecryptVault(v!, new[] { "nope", "also-wrong" }));
    }

    [Fact]
    public void Metamask_hash_is_the_hashcat_26600_format()
    {
        var v = WalletCrypto.ReadVault(Vault(MmData))!;
        Assert.Equal($"$metamask${MmSalt}${MmIv}${MmData}", WalletCrypto.MetaMaskHash(v));
    }

    // Web3 Secret Storage Definition canonical PBKDF2 vector; password "testpassword".
    private const string KeystorePbkdf2 = """
        {
          "cipher": "aes-128-ctr",
          "cipherparams": { "iv": "6087dab2f9fdbbfaddc31a909735c1e6" },
          "ciphertext": "5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46",
          "kdf": "pbkdf2",
          "kdfparams": { "c": 262144, "dklen": 32, "prf": "hmac-sha256",
            "salt": "ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd" },
          "mac": "517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"
        }
        """;

    [Fact]
    public void Ethereum_pbkdf2_keystore_decrypts_to_the_known_private_key()
    {
        var crypto = JsonDocument.Parse(KeystorePbkdf2).RootElement;
        var key = WalletCrypto.TryDecryptKeystore(crypto, new[] { "testpassword" }, out var ceiling);
        Assert.Null(ceiling);
        Assert.Equal("7a28b5ba57c53603b0b07b56bba752f7784bf506fa95edc395f5cf6c7514fe9d", key);
    }

    [Fact]
    public void Ethereum_keystore_mac_rejects_a_wrong_password()
    {
        var crypto = JsonDocument.Parse(KeystorePbkdf2).RootElement;
        Assert.Null(WalletCrypto.TryDecryptKeystore(crypto, new[] { "wrongpassword" }, out _));
    }

    [Fact]
    public void Ethereum_keystore_hash_is_the_hashcat_15600_pbkdf2_format()
    {
        var crypto = JsonDocument.Parse(KeystorePbkdf2).RootElement;
        var hash = WalletCrypto.KeystoreHash(crypto, out var mode);
        Assert.Equal("-m 15600", mode);
        Assert.StartsWith("$ethereum$p*262144*ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd*5318b4d5", hash);
    }

    [Theory]
    // Cross-checked against Python hashlib (reference impls), so these catch a BouncyCastle/BCL regression.
    [InlineData("978cb5d175fed4230e256f8d64f52e755f518326277211d43de8046612765ca8")]
    public void Scrypt_matches_an_independent_reference(string expected)
    {
        var salt = Convert.FromHexString("ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd");
        var dk = WalletCrypto.Scrypt(MmPassword, salt, n: 1024, r: 8, p: 1, dkLen: 32);
        Assert.Equal(expected, Convert.ToHexString(dk).ToLowerInvariant());
    }

    [Fact]
    public void Pbkdf2_sha256_matches_an_independent_reference()
    {
        var salt = Convert.FromBase64String(MmSalt);
        var dk = WalletCrypto.Pbkdf2Sha256(MmPassword, salt, 10000, 32);
        Assert.Equal("351cb64370e8da09d56b10406588873a05f27d0587bcd5950afd11bf4d34d375", Convert.ToHexString(dk).ToLowerInvariant());
    }

    // ---- hardening against adversarial wallet parameters (findings from end-of-batch audit) -----

    private static JsonElement KeystoreCrypto(string kdf, string kdfparams) => JsonDocument.Parse($$"""
        {
          "cipher": "aes-128-ctr",
          "cipherparams": { "iv": "6087dab2f9fdbbfaddc31a909735c1e6" },
          "ciphertext": "5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46",
          "kdf": "{{kdf}}",
          "kdfparams": {{kdfparams}},
          "mac": "517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"
        }
        """).RootElement;

    [Theory]
    [InlineData("pbkdf2", "{\"c\":262144,\"dklen\":16,\"salt\":\"aabb\"}")]            // dklen < 32: MAC key would underflow
    [InlineData("scrypt", "{\"n\":0,\"r\":8,\"p\":1,\"dklen\":32,\"salt\":\"aabb\"}")]  // N must be a power of two > 1
    [InlineData("scrypt", "{\"n\":3,\"r\":8,\"p\":1,\"dklen\":32,\"salt\":\"aabb\"}")]  // N not a power of two
    [InlineData("scrypt", "{\"n\":33554432,\"r\":8,\"p\":1,\"dklen\":32,\"salt\":\"aabb\"}")] // 128*N*r blows the memory budget
    [InlineData("pbkdf2", "{\"c\":0,\"dklen\":32,\"salt\":\"aabb\"}")]                 // iteration count 0
    [InlineData("pbkdf2", "{\"c\":99999999,\"dklen\":32,\"salt\":\"aabb\"}")]          // iteration count over the cap
    public void Adversarial_keystore_params_yield_a_ceiling_and_never_throw(string kdf, string kdfparams)
    {
        var crypto = KeystoreCrypto(kdf, kdfparams);
        string? key = null, ceiling = null;
        var ex = Record.Exception(() => key = WalletCrypto.TryDecryptKeystore(crypto, new[] { "testpassword" }, out ceiling));
        Assert.Null(ex);       // a planted malformed keystore must never throw up the pipeline (would wipe the stage)
        Assert.Null(key);
        Assert.NotNull(ceiling);
    }

    [Fact]
    public void Metamask_vault_with_an_absurd_iteration_count_returns_null_without_running_pbkdf2()
    {
        var vault = JsonDocument.Parse(
            $"{{\"data\":\"{MmData}\",\"iv\":\"{MmIv}\",\"salt\":\"{MmSalt}\",\"keyMetadata\":{{\"params\":{{\"iterations\":2000000000}}}}}}").RootElement;
        var v = WalletCrypto.ReadVault(vault);
        Assert.NotNull(v);
        Assert.Equal(2_000_000_000, v!.Iterations);
        Assert.Null(WalletCrypto.TryDecryptVault(v, new[] { MmPassword })); // out-of-range iterations: no derivation, no hang
    }
}
