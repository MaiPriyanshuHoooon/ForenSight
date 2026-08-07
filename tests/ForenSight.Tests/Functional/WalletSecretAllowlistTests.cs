using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// Strengthens A3's single most important invariant: no secret material ever leaves the wallet
/// deep-parse stage. The dev agent's own tests check specific planted literals per fixture; this
/// file adds two things those tests don't: (1) a CLOSED field-name allowlist asserted directly —
/// so a future field added to <see cref="WalletFileParser"/>/<see cref="BrowserWalletExtensions"/>
/// without updating this allowlist fails here, regardless of what it's named or whether anyone
/// remembered to test its content; (2) adversarial secret SHAPES the existing fixtures don't
/// plant (xprv/tprv/zprv extended-key prefixes, a raw 32-byte hex private key, a real canonical
/// BIP-39 test mnemonic, and a MetaMask vault at the JSON ROOT with no "vault" string wrapper).
/// Synthetic fixtures only. The "abandon...about" mnemonic below is the well-known public BIP-39
/// all-zero-entropy TEST vector — never a real seed, safe to use in a repo.
/// </summary>
public sealed class WalletSecretAllowlistTests
{
    // The canonical BIP-39 all-zero test mnemonic (publicly documented test vector — not a real
    // wallet's seed). Planted so a real 12-word run is what the parser's has_seed_phrase logic
    // sees, not just a placeholder sentence.
    private const string TestMnemonic =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    private const string XprvLiteral = "xprv9s21ZrQH143K3QTDL9Hpu8mBWWkwx4NGaJnXfR6oSCLzagbeeQIntShNQ3tYnkfe0";
    private const string TprvLiteral = "tprv8ZgxMBicQKsPd9TeAdPADNnSyH9SSUUbTVeFszDE23Ki6TBB5nCV";
    private const string ZprvLiteral = "zprvAWgYBBk7JR8Gj4dHZfWnk4y6qGN1jvdKW5W6zVpQJKrIYD2CGqbkQ7Jc";
    private const string RawPrivateKeyHex = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"; // 64 synthetic hex chars

    // ---- WalletFileParser field-name allowlist (union of every Build call site) ----------------
    private static readonly HashSet<string> WalletContentsAllowlist = new(StringComparer.Ordinal)
    {
        "app", "path", "wallet_format", "entry_name", "size_bytes", "modified_utc",
        "encrypted", "key_record_count", "ckey_record_count", "keymeta_record_count",
        "minversion", "has_defaultkey", "address_label_count", "address", "label",
        "key_record_count_heuristic", "ckey_record_count_heuristic", "keymeta_record_count_heuristic",
        "has_defaultkey_heuristic", "name_record_count_heuristic", "note", "ciphertext_size_bytes",
        "wallet_type", "seed_type", "has_seed_phrase", "use_encryption", "xpub_count", "xpub_values",
        "receiving_address_count", "change_address_count", "version", "id", "crypto_kdf", "crypto_cipher",
        "top_level_keys",
    };

    private static readonly HashSet<string> BrowserWalletAllowlist = new(StringComparer.Ordinal)
    {
        "extension_id", "product_name", "browser", "profile", "path", "record_count_read",
        "records_truncated", "blocks_skipped", "files_skipped", "newest_store_file_mtime_utc",
        "vault_present", "vault_data_base64_length", "vault_kdf_algorithm", "vault_kdf_iterations",
        "eth_addresses", "sol_addresses", "account_labels", "network_hosts",
    };

    private static readonly string[] AllSecretLiterals =
    {
        TestMnemonic, XprvLiteral, TprvLiteral, ZprvLiteral, RawPrivateKeyHex,
    };

    // ---- WalletFileParser: adversarial secret shapes across every format in one run ------------
    [Fact]
    public async Task WalletFileParser_facts_stay_inside_the_allowlist_and_never_leak_any_planted_secret_shape()
    {
        using var dir = new TempDirectory();
        using var scratch = new TempDirectory();
        var context = NewContext();

        var walkFacts = new List<Fact>();

        // Bitcoin Core SQLite: ckey/mkey VALUES hold the raw-hex "private key" and an xprv-shaped
        // string — the parser only ever counts these record TYPES, never reads their values.
        var btcPath = Path.Combine(dir.Path, "wallet.dat");
        BuildBitcoinCoreSqliteWithSecrets(btcPath);
        walkFacts.Add(WalletFact("Bitcoin Core", btcPath));

        // Electrum: a REAL-shaped 12-word BIP-39 run as the seed.
        var electrumDir = Path.Combine(dir.Path, "wallets");
        Directory.CreateDirectory(electrumDir);
        var electrumPath = Path.Combine(electrumDir, "default_wallet");
        File.WriteAllText(electrumPath, JsonSerializer.Serialize(new
        {
            wallet_type = "standard",
            seed_type = "segwit",
            use_encryption = false,
            keystore = new { seed = TestMnemonic, xpub = "zpub6jftahH18ngZx" },
        }));
        walkFacts.Add(WalletFact("Electrum", electrumPath));

        // Ethereum keystore: ciphertext holds the raw private-key-shaped hex + a tprv literal
        // tacked on for good measure.
        var keystoreDir = Path.Combine(dir.Path, "keystore");
        Directory.CreateDirectory(keystoreDir);
        var keystorePath = Path.Combine(keystoreDir, "UTC--2024-01-01T00-00-00.000000000Z--abc");
        File.WriteAllText(keystorePath, JsonSerializer.Serialize(new
        {
            address = "abc1234567890abcdef1234567890abcdef1234",
            id = "3198bc9c-6672-5ab3-d995-4942343ae5b6",
            version = 3,
            crypto = new
            {
                cipher = "aes-128-ctr",
                ciphertext = RawPrivateKeyHex + TprvLiteral,
                kdf = "scrypt",
                kdfparams = new { n = 8192 },
            },
        }));
        walkFacts.Add(WalletFact("Ethereum Keystore", keystorePath));

        // Exodus: inventory-only directory whose file CONTENT is a zprv literal — must never be
        // opened at all, only name/size/mtime reported.
        var exodusDir = Path.Combine(dir.Path, "exodus.wallet");
        Directory.CreateDirectory(exodusDir);
        File.WriteAllText(Path.Combine(exodusDir, "seed.seco"), ZprvLiteral);
        walkFacts.Add(WalletFact("Exodus", exodusDir));

        // Generic *.wallet probe: an unknown top-level field literally named "privateKey" whose
        // VALUE is the xprv literal — top_level_keys reports the NAME "privateKey" (by design,
        // it is only ever key NAMES), never the xprv value.
        var genericPath = Path.Combine(dir.Path, "custom.wallet");
        File.WriteAllText(genericPath, JsonSerializer.Serialize(new { privateKey = XprvLiteral, note = "x" }));
        walkFacts.Add(WalletFact("Unknown Wallet App", genericPath));

        var facts = await WalletFileParser.RunAsync("test.allowlist", walkFacts, scratch.Path, context, CancellationToken.None);

        Assert.NotEmpty(facts);
        AssertAllowlistClosed(facts, WalletContentsAllowlist);
        AssertNoSecretLiteralAnywhere(facts, AllSecretLiterals);
        AssertNoExtendedKeyPrefixAnywhere(facts);
        AssertNoBarePrivateKeyHexAnywhere(facts);
    }

    /// <summary>PoC1 / BLOCKING 1 — <c>JsonElement.ToString()</c> returns <c>GetRawText()</c> for
    /// every non-string kind, so a hostile <c>"version": {object}</c> used to copy that whole raw
    /// JSON subtree — including nested secrets — verbatim into the "version" Fact field, straight
    /// through to report.html. <c>ParseEthereumKeystoreIfShaped</c> is the fallback for every
    /// wallet-category file that isn't wallet.dat/UTC--*/Electrum/*.wallet, so any planted file
    /// with a "crypto" member reaches it.</summary>
    [Fact]
    public async Task PoC1_hostile_object_shaped_version_field_never_echoes_its_raw_json()
    {
        using var dir = new TempDirectory();
        using var scratch = new TempDirectory();
        var context = NewContext();

        const string secret = "SEEDPHRASE-abandon-abandon-about-THIS-MUST-NEVER-LEAK";
        var path = Path.Combine(dir.Path, "hostile.keystore");
        File.WriteAllText(path, JsonSerializer.Serialize(new
        {
            crypto = new { cipher = "aes-128-ctr", kdf = "scrypt" },
            version = new { note = secret, ciphertext = secret },
        }));

        var facts = await WalletFileParser.RunAsync("poc", new[] { WalletFact("X", path) }, scratch.Path, context, CancellationToken.None);

        AssertAllowlistClosed(facts, WalletContentsAllowlist);
        AssertNoSecretLiteralAnywhere(facts, new[] { secret });
        var fact = Assert.Single(facts);
        // Scrubbed to null, not merely truncated — an object/array is never a valid "version".
        Assert.Null(fact.Fields["version"]);
    }

    /// <summary>Round-2 audit BLOCKING — Cap bounded VOLUME, not SHAPE, so a raw private key
    /// (64 hex), an xprv (111 chars), and a 12-word mnemonic (~92 chars) all fit under their
    /// field's cap and passed through untouched. Each must now be the redaction marker, not the
    /// literal and not merely absent — and every legitimate sibling value must ride through unchanged.</summary>
    [Fact]
    public async Task Round2_hostile_secret_shaped_values_are_redacted_with_a_visible_marker_not_silently_dropped()
    {
        using var dir = new TempDirectory();
        using var scratch = new TempDirectory();
        var context = NewContext();

        // Payloads 1+2: raw private-key hex in BOTH "address" and "version", alongside legitimate id/crypto_kdf.
        var keystorePath = Path.Combine(dir.Path, "UTC--2024-01-01T00-00-00.000000000Z--hostile");
        File.WriteAllText(keystorePath, JsonSerializer.Serialize(new
        {
            address = RawPrivateKeyHex,
            version = RawPrivateKeyHex,
            id = "3198bc9c-6672-5ab3-d995-4942343ae5b6",
            crypto = new { cipher = "aes-128-ctr", kdf = "scrypt" },
        }));
        var keystoreFacts = await WalletFileParser.RunAsync("test.allowlist", new[] { WalletFact("Ethereum Keystore", keystorePath) }, scratch.Path, context, CancellationToken.None);
        var keystoreFact = Assert.Single(keystoreFacts);
        Assert.Equal(JsonHelpers.RedactedMarker, keystoreFact.Fields["address"]);
        Assert.Equal(JsonHelpers.RedactedMarker, keystoreFact.Fields["version"]);
        Assert.Equal("3198bc9c-6672-5ab3-d995-4942343ae5b6", keystoreFact.Fields["id"]); // untouched
        Assert.Equal("scrypt", keystoreFact.Fields["crypto_kdf"]); // untouched

        // Payload 3: an xprv sitting under a property literally named "xpub".
        var electrumDir = Path.Combine(dir.Path, "wallets");
        Directory.CreateDirectory(electrumDir);
        var electrumPath = Path.Combine(electrumDir, "default_wallet");
        File.WriteAllText(electrumPath, JsonSerializer.Serialize(new
        {
            wallet_type = "standard",
            keystore = new { xpub = XprvLiteral },
        }));
        var electrumFacts = await WalletFileParser.RunAsync("test.allowlist", new[] { WalletFact("Electrum", electrumPath) }, scratch.Path, context, CancellationToken.None);
        var electrumFact = Assert.Single(electrumFacts);
        Assert.Equal(JsonHelpers.RedactedMarker, electrumFact.Fields["xpub_values"]);
        Assert.Equal("standard", electrumFact.Fields["wallet_type"]); // untouched

        // Payload 4: a 12-word mnemonic used as the "id", alongside a legitimate scalar "version".
        var mnemonicPath = Path.Combine(dir.Path, "UTC--2024-01-01T00-00-01.000000000Z--mnemonicid");
        File.WriteAllText(mnemonicPath, JsonSerializer.Serialize(new
        {
            id = TestMnemonic,
            version = 3,
            crypto = new { cipher = "aes-128-ctr", kdf = "scrypt" },
        }));
        var mnemonicFacts = await WalletFileParser.RunAsync("test.allowlist", new[] { WalletFact("Ethereum Keystore", mnemonicPath) }, scratch.Path, context, CancellationToken.None);
        var mnemonicFact = Assert.Single(mnemonicFacts);
        Assert.Equal(JsonHelpers.RedactedMarker, mnemonicFact.Fields["id"]);
        Assert.Equal("3", mnemonicFact.Fields["version"]); // untouched — a legitimate scalar

        var allFacts = keystoreFacts.Concat(electrumFacts).Concat(mnemonicFacts).ToList();
        AssertAllowlistClosed(allFacts, WalletContentsAllowlist);
        AssertNoSecretLiteralAnywhere(allFacts, new[] { RawPrivateKeyHex, XprvLiteral, TestMnemonic });

        // One footprint line per redaction, naming the field and the matched shape class.
        var details = context.Footprint.Snapshot().Select(e => e.Detail).ToList();
        Assert.Contains(details, d => d.Contains("redacted field 'address'") && d.Contains("raw private-key hex"));
        Assert.Contains(details, d => d.Contains("redacted field 'version'") && d.Contains("raw private-key hex"));
        Assert.Contains(details, d => d.Contains("redacted field 'xpub_values'") && d.Contains("extended private key"));
        Assert.Contains(details, d => d.Contains("redacted field 'id'") && d.Contains("BIP-39 seed phrase"));
    }

    /// <summary>Round-2 audit non-over-rejection: legitimate xpub/ypub/zpub, a 40-hex "0x…" ETH
    /// address, a uuid, and short scalars must never trip the shape detectors.</summary>
    [Fact]
    public void LooksLikeSecret_never_flags_legitimate_xpub_ypub_zpub_eth_address_or_uuid()
    {
        Assert.False(JsonHelpers.LooksLikeSecret("xpub6jftahH18ngZxsyJjodwXJZWJUYaHtd35ycqRVzZzRhcHfnq", out _));
        Assert.False(JsonHelpers.LooksLikeSecret("ypub6XmDVQg5xUyKZH8VZQ4Q9K7z2QGm3v8Y5cQm2p6y1", out _));
        Assert.False(JsonHelpers.LooksLikeSecret("zpub6nSMEfKcTgUqfsCPPTf1dCS3JmDuHTMLNoLDvhpuVW3wcKSnEEgTiZnAaVCLfLTfLcBEzPZs2CqPS8bJdCUX9k2", out _));
        Assert.False(JsonHelpers.LooksLikeSecret("0x5aae5f2f1a0b0e4b2c0d4f6a8b9c1d3e5f7a9b1c", out _));
        Assert.False(JsonHelpers.LooksLikeSecret("3198bc9c-6672-5ab3-d995-4942343ae5b6", out _));
        Assert.False(JsonHelpers.LooksLikeSecret("scrypt", out _));
        Assert.False(JsonHelpers.LooksLikeSecret("3", out _));
    }

    // ---- BrowserWalletExtensions: vault at the JSON ROOT (no "vault" string wrapper) + a leaked-
    // looking key name that must still never surface any value ----------------------------------
    [Fact]
    public void BrowserWalletExtensions_ReadStoreFact_never_leaks_a_root_level_vault_or_an_xprv_planted_under_an_unlisted_key()
    {
        using var dir = new TempDirectory();
        var profileDir = Path.Combine(dir.Path, "Default");
        var storeDir = Path.Combine(profileDir, "Local Extension Settings", "nkbihfbeogaeaoehlefnkodbefgpgknn");
        Directory.CreateDirectory(storeDir);

        const string rootVaultCiphertext = "ROOTLEVELVAULTSHOULDNEVERLEAKbase64ciphertext==";
        var rootLevelVaultValue = JsonSerializer.Serialize(new
        {
            data = rootVaultCiphertext,
            iv = "aaaaaaaaaaaaaaaaaaaaaaaa",
            salt = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            keyMetadata = new { algorithm = "PBKDF2", @params = new { iterations = 10000 } },
        });

        // A second record with an xprv literal sitting under a key this reader never harvests —
        // proves the allowlist-of-FIELDS discipline, not just "the one field we remembered to test".
        var unrelatedRecordValue = JsonSerializer.Serialize(new { debugDump = XprvLiteral, other = ZprvLiteral });

        WriteLevelDbLog(Path.Combine(storeDir, "000003.log"), new[]
        {
            (Encoding.UTF8.GetBytes("VaultController"), Encoding.UTF8.GetBytes(rootLevelVaultValue)),
            (Encoding.UTF8.GetBytes("SomeOtherController"), Encoding.UTF8.GetBytes(unrelatedRecordValue)),
        });

        var context = NewContext();
        var fact = BrowserWalletExtensions.ReadStoreFact(
            "test.allowlist", "Chrome", profileDir, "nkbihfbeogaeaoehlefnkodbefgpgknn", "MetaMask", storeDir, context);

        Assert.NotNull(fact);
        Assert.Equal("True", fact!.Fields["vault_present"]); // root-level shape must still be detected
        Assert.Equal("PBKDF2", fact.Fields["vault_kdf_algorithm"]);

        AssertAllowlistClosed(new[] { fact }, BrowserWalletAllowlist);
        AssertNoSecretLiteralAnywhere(new[] { fact }, new[] { rootVaultCiphertext, XprvLiteral, ZprvLiteral });
        AssertNoExtendedKeyPrefixAnywhere(new[] { fact });
    }

    // ---- shared assertions ----------------------------------------------------------------------

    /// <summary>The load-bearing check: every field NAME emitted must already be in the closed
    /// allowlist — not "does this specific test's planted secret appear", but "could ANY field,
    /// present or future, carry it". A field added later without updating the allowlist fails here.</summary>
    private static void AssertAllowlistClosed(IReadOnlyList<Fact> facts, HashSet<string> allowlist)
    {
        foreach (var fact in facts)
        {
            foreach (var key in fact.Fields.Keys)
            {
                Assert.True(allowlist.Contains(key),
                    $"Fact field '{key}' (module={fact.ModuleId}, sub={fact.SubArtifact}) is NOT on the reviewed " +
                    "allowlist — a new field must be consciously added to the allowlist (and re-audited for secret " +
                    "leakage) before it ships, not silently pass because a specific-literal test didn't happen to catch it.");
            }
        }
    }

    private static void AssertNoSecretLiteralAnywhere(IReadOnlyList<Fact> facts, string[] secrets)
    {
        foreach (var fact in facts)
            foreach (var value in fact.Fields.Values)
                if (value is not null)
                    foreach (var secret in secrets)
                        Assert.DoesNotContain(secret, value, StringComparison.OrdinalIgnoreCase);
    }

    private static readonly System.Text.RegularExpressions.Regex ExtendedKeyPrefixRe =
        new(@"\b[xyzt]prv[0-9A-Za-z]{20,}\b", System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>Generic pattern check — catches an xprv/yprv/zprv/tprv-shaped string in ANY field
    /// value, not just the one literal this test happened to plant.</summary>
    private static void AssertNoExtendedKeyPrefixAnywhere(IReadOnlyList<Fact> facts)
    {
        foreach (var fact in facts)
            foreach (var value in fact.Fields.Values)
                if (value is not null)
                    Assert.False(ExtendedKeyPrefixRe.IsMatch(value),
                        $"Field value '{value}' in module={fact.ModuleId} sub={fact.SubArtifact} matches an extended-key (xprv/yprv/zprv/tprv) shape.");
    }

    private static readonly System.Text.RegularExpressions.Regex Hex64Re =
        new(@"\b[0-9a-fA-F]{62,64}\b", System.Text.RegularExpressions.RegexOptions.Compiled);

    /// <summary>Generic pattern check — a bare 62-64 hex-char run is exactly the shape of a raw
    /// private key; no legitimate wallet-deep-parse field is ever supposed to hold one.</summary>
    private static void AssertNoBarePrivateKeyHexAnywhere(IReadOnlyList<Fact> facts)
    {
        foreach (var fact in facts)
            foreach (var (fieldName, value) in fact.Fields)
                if (value is not null && fieldName is not "id") // "id" is a UUID, never 64 hex chars — no false-positive risk, kept explicit rather than silently excluded
                    Assert.False(Hex64Re.IsMatch(value),
                        $"Field '{fieldName}' = '{value}' in module={fact.ModuleId} sub={fact.SubArtifact} matches a raw-private-key hex shape.");
    }

    // ---- helpers ----------------------------------------------------------------------------
    private static Fact WalletFact(string app, string path) =>
        new("test.allowlist", "Crypto Wallet Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["category"] = "Crypto Wallet Files", ["app"] = app, ["path"] = path });

    private static CollectionContext NewContext()
    {
        var placeholder = Path.GetTempPath();
        return new CollectionContext
        {
            TargetPath = placeholder,
            OutputDirectory = placeholder,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = HostOs.MacOS,
            LabMode = true,
        };
    }

    private static byte[] CompactString(string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s);
        return new byte[] { (byte)bytes.Length }.Concat(bytes).ToArray();
    }

    private static void BuildBitcoinCoreSqliteWithSecrets(string path)
    {
        using var conn = new SqliteConnection($"Data Source={path}");
        conn.Open();
        using (var create = conn.CreateCommand())
        {
            create.CommandText = "CREATE TABLE main (key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL);";
            create.ExecuteNonQuery();
        }

        void Insert(byte[] key, byte[] value)
        {
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO main (key, value) VALUES ($k, $v);";
            cmd.Parameters.AddWithValue("$k", key);
            cmd.Parameters.AddWithValue("$v", value);
            cmd.ExecuteNonQuery();
        }

        // "key" record's VALUE is the raw private-key hex bytes; "mkey"'s VALUE is an xprv
        // literal — both record TYPES are only ever counted, their VALUES never read.
        Insert(CompactString("key").Concat(new byte[] { 0x01 }).ToArray(), Encoding.ASCII.GetBytes(RawPrivateKeyHex));
        Insert(CompactString("mkey").Concat(new byte[] { 0x00 }).ToArray(), Encoding.ASCII.GetBytes(XprvLiteral));
        var nameKey = CompactString("name").Concat(CompactString("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")).ToArray();
        Insert(nameKey, CompactString("ordinary public label")); // legitimate public field, allowed through
    }

    // Hand-frames a minimal LevelDB .log (7-byte header, one FULL-type WriteBatch) — same
    // technique as WalletDeepParseTests.WriteLevelDbLog, kept local since that one is private.
    private static void WriteLevelDbLog(string path, (byte[] Key, byte[] Value)[] records)
    {
        using var body = new MemoryStream();
        foreach (var (key, value) in records)
        {
            body.WriteByte(1); // tag: put
            var kl = Varint(key.Length); body.Write(kl); body.Write(key);
            var vl = Varint(value.Length); body.Write(vl); body.Write(value);
        }
        var batch = new byte[12 + body.Length];
        BitConverter.GetBytes(1UL).CopyTo(batch, 0);
        BitConverter.GetBytes((uint)records.Length).CopyTo(batch, 8);
        body.ToArray().CopyTo(batch, 12);

        using var file = new FileStream(path, FileMode.Create, FileAccess.Write);
        file.Write(new byte[4]);
        file.Write(BitConverter.GetBytes((ushort)batch.Length));
        file.WriteByte(1); // FULL
        file.Write(batch);
    }

    private static byte[] Varint(int n)
    {
        var bytes = new List<byte>();
        var v = (uint)n;
        while (v >= 0x80) { bytes.Add((byte)((v & 0x7F) | 0x80)); v >>= 7; }
        bytes.Add((byte)v);
        return bytes.ToArray();
    }
}
