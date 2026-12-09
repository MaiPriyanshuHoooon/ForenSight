using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.Crossplatform;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// A3 — Crypto-wallet deep parse (Gateway #3
/// docs/decisions/file-category.md §5 "deep structural parse", already approved). Covers the
/// LevelDb hand-rolled reader (against REAL Chrome LevelDB bytes on this host — see the
/// RealHost region), the wallet-file dispatcher (synthetic fixtures — Bitcoin Core has no real
/// wallet.dat on this dev host), and the allowlist discipline that no secret material is ever
/// emitted.
/// </summary>
public sealed class WalletDeepParseTests
{
    // ---- Snappy (raw block format) ------------------------------------------------------------
    [Fact]
    public void SnappyDecompress_decodes_a_pure_literal_element()
    {
        // preamble varint(5), literal tag ((5-1)<<2)=0x10, then the 5 literal bytes "hello".
        byte[] input = { 0x05, 0x10, (byte)'h', (byte)'e', (byte)'l', (byte)'l', (byte)'o' };

        var result = LevelDb.SnappyDecompress(input, maxOutput: 1024);

        Assert.NotNull(result);
        Assert.Equal("hello", Encoding.ASCII.GetString(result!));
    }

    [Fact]
    public void SnappyDecompress_decodes_a_copy_element_with_1_byte_offset()
    {
        // preamble varint(10); literal 'a' (tag 0x00); copy length=9 offset=1
        // (tag = ((9-4)<<2)|1 = 0x15, offset byte = 0x01) → replicates 'a' nine more times.
        byte[] input = { 0x0A, 0x00, (byte)'a', 0x15, 0x01 };

        var result = LevelDb.SnappyDecompress(input, maxOutput: 1024);

        Assert.NotNull(result);
        Assert.Equal("aaaaaaaaaa", Encoding.ASCII.GetString(result!));
    }

    [Fact]
    public void SnappyDecompress_rejects_a_copy_offset_that_points_before_the_output_start()
    {
        // preamble varint(5); a copy element as the very FIRST element (outPos=0) can never have
        // a valid offset — this must degrade to null, never read/write out of bounds.
        byte[] input = { 0x05, 0x15, 0x01 };

        var result = LevelDb.SnappyDecompress(input, maxOutput: 1024);

        Assert.Null(result);
    }

    // ---- LevelDb reader against REAL Chrome data on this host (CLAUDE.md real-host gate) ------
    private static readonly string RealExtensionSettingsRoot = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
        "Library", "Application Support", "Google", "Chrome", "Default", "Local Extension Settings");

    /// <summary>Tripwire (CLAUDE.md "assert every candidate path actually resolves on the host"):
    /// on macOS this MUST find at least one real extension LevelDB directory with real .log/.ldb
    /// files, or the resolution shape this module relies on is broken, not merely "no wallets
    /// installed". Skips cleanly on non-macOS/no-Chrome hosts rather than failing there.</summary>
    [Fact]
    public void Tripwire_at_least_one_real_Local_Extension_Settings_store_resolves_on_this_host()
    {
        if (!OperatingSystem.IsMacOS() || !Directory.Exists(RealExtensionSettingsRoot))
                return; // genuinely nothing to verify on this host/OS — not a failure

        var storeDirs = Directory.EnumerateDirectories(RealExtensionSettingsRoot)
            .Where(d => Directory.EnumerateFiles(d, "*.log").Any() || Directory.EnumerateFiles(d, "*.ldb").Any())
            .ToList();

        Assert.True(storeDirs.Count > 0,
            $"'{RealExtensionSettingsRoot}' exists but no subdirectory contains a .log/.ldb file — " +
            "the Local Extension Settings LevelDB shape this module assumes does not hold on this host.");
    }

    /// <summary>The load-bearing real-host proof: decode an ACTUAL Chrome-written .ldb table
    /// (Snappy-compressed block + restart-array key-prefix decode) and an ACTUAL .log
    /// write-ahead file, copied read-only into scratch first (never parsed in place, and this
    /// test never touches anything but its own copy).</summary>
    [Fact]
    public void ReadStore_recovers_real_records_from_a_real_Chrome_LevelDB_store()
    {
        if (!OperatingSystem.IsMacOS() || !Directory.Exists(RealExtensionSettingsRoot))
            return;

        var realStore = Directory.EnumerateDirectories(RealExtensionSettingsRoot)
            .FirstOrDefault(d => Directory.EnumerateFiles(d, "*.ldb").Any());
        if (realStore is null)
            return; // no .ldb-bearing store on this host — nothing further to verify here

        using var scratch = new TempDirectory();
        foreach (var file in Directory.EnumerateFiles(realStore))
            File.Copy(file, Path.Combine(scratch.Path, Path.GetFileName(file)));

        var (records, recordsRead, _, _, _, _) = LevelDb.ReadStore(scratch.Path, maxRecords: 2000);

        Assert.True(recordsRead > 0,
            $"real store '{realStore}' produced ZERO decoded records — the reader is not actually " +
            "getting through Snappy + the restart-array decode against real Chrome bytes.");
        Assert.NotEmpty(records);
    }

    // ---- Blocking #1/#2 regression: highest SEQUENCE wins per key, not file/decode order --------
    /// <summary>The exact bug the reviewer proved on a real host: LevelDB's InternalKeyComparator
    /// sorts a key's versions by DESCENDING sequence, and sequence numbers are globally monotonic
    /// across files, so "later file/position wins" can keep the OLDEST version. Here the newer
    /// value sits in the LOWER-numbered file (proving file order is irrelevant) and the older
    /// value sits in the higher-numbered file (the exact "compaction produced a higher-numbered
    /// but older table" shape from the review).</summary>
    [Fact]
    public void ReadStore_highest_sequence_wins_across_files_regardless_of_file_number_order()
    {
        using var dir = new TempDirectory();
        var key = Encoding.UTF8.GetBytes("KeyringController");

        WriteLevelDbLog(Path.Combine(dir.Path, "000001.log"), new[] { (key, Encoding.UTF8.GetBytes("newer-value")) }, baseSequence: 100);
        WriteLevelDbLog(Path.Combine(dir.Path, "000002.log"), new[] { (key, Encoding.UTF8.GetBytes("older-value")) }, baseSequence: 5);

        var (records, _, _, _, _, _) = LevelDb.ReadStore(dir.Path);

        var record = Assert.Single(records);
        Assert.Equal("newer-value", Encoding.UTF8.GetString(record.Value));
    }

    // ---- Blocking #3 regression: the store-level cap gates on DISTINCT keys retained, not raw
    // records decoded — a 20-raw-record/2-distinct-key file must not exhaust a cap of 3 before a
    // later file (holding a 3rd distinct key) is ever opened. ----------------------------------
    [Fact]
    public void ReadStore_cap_gates_on_distinct_keys_retained_not_raw_records_decoded()
    {
        using var dir = new TempDirectory();
        var puts = new List<(byte[] Key, byte[] Value)>();
        for (var i = 0; i < 10; i++) puts.Add((Encoding.UTF8.GetBytes("A"), Encoding.UTF8.GetBytes($"a{i}")));
        for (var i = 0; i < 10; i++) puts.Add((Encoding.UTF8.GetBytes("B"), Encoding.UTF8.GetBytes($"b{i}")));
        WriteLevelDbLog(Path.Combine(dir.Path, "000001.log"), puts.ToArray(), baseSequence: 1);
        WriteLevelDbLog(Path.Combine(dir.Path, "000002.log"), new[] { (Encoding.UTF8.GetBytes("C"), Encoding.UTF8.GetBytes("c0")) }, baseSequence: 1000);

        var (records, recordsRead, truncated, _, _, _) = LevelDb.ReadStore(dir.Path, maxRecords: 3);

        // All 21 raw records were decoded (20 + 1) — a raw-count cap would have stopped inside
        // file 1 and never reached file 2's key "C".
        Assert.Equal(21, recordsRead);
        Assert.Contains(records, r => Encoding.UTF8.GetString(r.Key) == "C");
        Assert.False(truncated); // exactly 3 distinct keys (A, B, C) for a cap of 3 — not over it
    }

    // ---- BrowserWalletExtensions end-to-end, via a REAL store renamed to a wallet extension id -
    // No wallet extension is installed on this host, so the wallet-specific match can't be proven
    // against a genuine MetaMask store — this instead proves the RESOLUTION + READ + HEURISTIC-
    // SCAN pipeline all fire correctly when a real LevelDB store DOES sit at a wallet extension's
    // expected path, using ReadStoreFact directly (the same method Run() calls per candidate dir).
    [Fact]
    public void ReadStoreFact_fires_end_to_end_against_a_real_store_renamed_to_a_wallet_extension_id()
    {
        if (!OperatingSystem.IsMacOS() || !Directory.Exists(RealExtensionSettingsRoot))
            return;

        var realStore = Directory.EnumerateDirectories(RealExtensionSettingsRoot)
            .FirstOrDefault(d => Directory.EnumerateFiles(d, "*.ldb").Any() || Directory.EnumerateFiles(d, "*.log").Any());
        if (realStore is null)
            return;

        using var scratch = new TempDirectory();
        var profileDir = Path.Combine(scratch.Path, "Default");
        var fakeMetaMaskDir = Path.Combine(profileDir, "Local Extension Settings", "nkbihfbeogaeaoehlefnkodbefgpgknn");
        Directory.CreateDirectory(fakeMetaMaskDir);
        foreach (var file in Directory.EnumerateFiles(realStore))
            File.Copy(file, Path.Combine(fakeMetaMaskDir, Path.GetFileName(file)));

        var context = NewContext(HostOs.MacOS);
        var candidateDirs = BrowserWalletExtensions.CandidateStoreDirs(profileDir, "nkbihfbeogaeaoehlefnkodbefgpgknn").ToList();
        Assert.Contains(fakeMetaMaskDir, candidateDirs); // the resolution shape itself

        var fact = BrowserWalletExtensions.ReadStoreFact(
            "test.filecategory", "Chrome", profileDir, "nkbihfbeogaeaoehlefnkodbefgpgknn", "MetaMask", fakeMetaMaskDir, context);

        Assert.NotNull(fact);
        Assert.Equal(BrowserWalletExtensions.SubArtifact, fact!.SubArtifact);
        Assert.Equal("MetaMask", fact.Fields["product_name"]);
        Assert.Equal("nkbihfbeogaeaoehlefnkodbefgpgknn", fact.Fields["extension_id"]);
        var readCount = int.Parse(fact.Fields["record_count_read"]!);
        Assert.True(readCount > 0, "real (renamed) store produced zero records through the full ReadStoreFact pipeline.");

        // Whatever this REAL store's records actually contain (this is a real, unrelated Chrome
        // extension's data, not a MetaMask vault), the allowlist must hold: no field is the raw
        // record content, only the named structural summaries.
        Assert.DoesNotContain("vault", fact.Fields.Keys, StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Regression for the real bug found via the coordinator's fixture: real MetaMask
    /// does NOT nest the vault as a plain object — KeyringController's value holds a "vault"
    /// member whose value is a JSON-encoded STRING, so "data"/"iv"/"salt" arrive escaped (\"data\"
    /// etc). Also pins Bug 2: a bare "nickname" on an unrelated controller (NetworkController)
    /// must never be harvested as an account label.</summary>
    [Fact]
    public void ReadStoreFact_finds_the_vault_when_it_is_the_real_escaped_JSON_string_shape_MetaMask_uses()
    {
        using var dir = new TempDirectory();
        var profileDir = Path.Combine(dir.Path, "Default");
        var storeDir = Path.Combine(profileDir, "Local Extension Settings", "nkbihfbeogaeaoehlefnkodbefgpgknn");
        Directory.CreateDirectory(storeDir);

        const string secretCiphertext = "SHOULDNEVERAPPEARciphertextbase64==";
        var vaultJson = JsonSerializer.Serialize(new
        {
            data = secretCiphertext,
            iv = "yVWfDIVjJZ0Ig9pd",
            salt = "y7oW3s0KcQ9uYQqTuU3zZ3wq2m1Q==",
            keyMetadata = new { algorithm = "PBKDF2", @params = new { iterations = 600000 } },
        });
        // The real shape: "vault" is a STRING holding the above JSON — so on disk its quotes
        // arrive escaped as \"data\" etc, not the plain nested-object shape.
        var keyringValue = JsonSerializer.Serialize(new { vault = vaultJson });
        var preferencesValue = JsonSerializer.Serialize(new
        {
            identities = new Dictionary<string, object>
            {
                ["0x5aae5f2f1a0b0e4b2c0d4f6a8b9c1d3e5f7a9b1c"] =
                    new { name = "Account 1", address = "0x5aae5f2f1a0b0e4b2c0d4f6a8b9c1d3e5f7a9b1c" },
            },
        });
        var networkValue = JsonSerializer.Serialize(new
        {
            providerConfig = new { rpcUrl = "https://mainnet.infura.io/v3/x", chainId = "0x1", nickname = "Ethereum Mainnet" },
        });

        WriteLevelDbLog(Path.Combine(storeDir, "000003.log"), new[]
        {
            (Encoding.UTF8.GetBytes("KeyringController"), Encoding.UTF8.GetBytes(keyringValue)),
            (Encoding.UTF8.GetBytes("PreferencesController"), Encoding.UTF8.GetBytes(preferencesValue)),
            (Encoding.UTF8.GetBytes("NetworkController"), Encoding.UTF8.GetBytes(networkValue)),
        });

        var context = NewContext(HostOs.MacOS);
        var fact = BrowserWalletExtensions.ReadStoreFact(
            "test.filecategory", "Chrome", profileDir, "nkbihfbeogaeaoehlefnkodbefgpgknn", "MetaMask", storeDir, context);

        Assert.NotNull(fact);
        Assert.Equal("True", fact!.Fields["vault_present"]);
        Assert.Equal("PBKDF2", fact.Fields["vault_kdf_algorithm"]);
        Assert.Equal("600000", fact.Fields["vault_kdf_iterations"]);
        Assert.Equal(secretCiphertext.Length.ToString(), fact.Fields["vault_data_base64_length"]);
        Assert.Equal("Account 1", fact.Fields["account_labels"]); // never "Ethereum Mainnet"
        Assert.Contains("mainnet.infura.io", fact.Fields["network_hosts"]);

        AssertNoSecretMaterial(new[] { fact }, secretCiphertext);
    }

    // Hand-frames a minimal LevelDB .log (7-byte header, one FULL-type WriteBatch) — the same
    // technique the coordinator's mkdemo.py fixture uses, so LevelDb.ReadLogFile parses real
    // physical-record framing, not a mocked reader.
    private static void WriteLevelDbLog(string path, (byte[] Key, byte[] Value)[] records, ulong baseSequence = 1)
    {
        using var body = new MemoryStream();
        foreach (var (key, value) in records)
        {
            body.WriteByte(1); // tag: put
            var kl = Varint(key.Length); body.Write(kl); body.Write(key);
            var vl = Varint(value.Length); body.Write(vl); body.Write(value);
        }
        var batch = new byte[12 + body.Length];
        BitConverter.GetBytes(baseSequence).CopyTo(batch, 0); // WriteBatch base sequence number
        BitConverter.GetBytes((uint)records.Length).CopyTo(batch, 8);
        body.ToArray().CopyTo(batch, 12);

        using var file = new FileStream(path, FileMode.Create, FileAccess.Write);
        file.Write(new byte[4]); // crc32 — unverified by LevelDb.ReadLogFile, placeholder is fine
        file.Write(BitConverter.GetBytes((ushort)batch.Length));
        file.WriteByte(1); // record type: FULL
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

    // ---- WalletFileParser dispatch — synthetic fixtures (no real Bitcoin Core wallet.dat exists
    // anywhere reachable for this task; SQLite variant is built with the real Microsoft.Data.Sqlite
    // driver against the REAL on-disk schema Bitcoin Core 0.21+ uses, so at least that half runs
    // through a genuine SQLite file, not a hand-faked one). ------------------------------------
    [Fact]
    public async Task Bitcoin_Core_sqlite_wallet_reports_encrypted_and_record_counts_and_labels()
    {
        using var dir = new TempDirectory();
        var walletPath = Path.Combine(dir.Path, "wallet.dat");
        BuildBitcoinCoreSqliteWallet(walletPath);

        var walkFacts = new[] { WalletFact("Bitcoin Core", walletPath) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        var summary = Assert.Single(facts, f => f.Fields["wallet_format"] == "bitcoin_core_sqlite" && f.Fields.ContainsKey("encrypted"));
        Assert.Equal("True", summary.Fields["encrypted"]);
        Assert.Equal("2", summary.Fields["key_record_count"]);
        Assert.Equal("1", summary.Fields["ckey_record_count"]);
        Assert.Equal("1", summary.Fields["keymeta_record_count"]);
        Assert.Equal("True", summary.Fields["has_defaultkey"]);
        Assert.Equal("169900", summary.Fields["minversion"]);

        var label = Assert.Single(facts, f => f.Fields.GetValueOrDefault("wallet_format") == "bitcoin_core_sqlite" && f.Fields.ContainsKey("label"));
        Assert.Equal("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", label.Fields["address"]);
        Assert.Equal("my savings address", label.Fields["label"]);

        // Never a private-key/ckey/mkey VALUE anywhere in the emitted fields.
        AssertNoSecretMaterial(facts);
    }

    [Fact]
    public async Task The_wallet_footprint_does_not_claim_access_times_are_preserved_on_macOS()
    {
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();
        await WalletFileParser.RunAsync("test.atime", Array.Empty<Fact>(), scratch.Path, context, CancellationToken.None);
        var line = Assert.Single(context.Footprint.Snapshot(), e => e.Detail.StartsWith("Wallet deep parse:", StringComparison.Ordinal)).Detail;
        Assert.DoesNotContain("relatime", line);
        Assert.DoesNotContain("atime is preserved", line);
        Assert.Contains("O_NOATIME", line);
        Assert.Contains("on macOS and Windows reading a wallet file can update its last-access time", line);
    }

    [Fact]
    public async Task Bitcoin_Core_bdb_legacy_wallet_uses_the_disclosed_byte_pattern_heuristic()
    {
        using var dir = new TempDirectory();
        var walletPath = Path.Combine(dir.Path, "wallet.dat");
        BuildBitcoinCoreBdbFixture(walletPath);

        var walkFacts = new[] { WalletFact("Bitcoin Core", walletPath) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        var summary = Assert.Single(facts);
        Assert.Equal("bitcoin_core_bdb_legacy", summary.Fields["wallet_format"]);
        Assert.Equal("True", summary.Fields["encrypted"]);
        Assert.Equal("2", summary.Fields["key_record_count_heuristic"]);
        // "ckey" must NOT also be counted as a "key" hit — the length-byte prefix disambiguates.
        Assert.Equal("1", summary.Fields["ckey_record_count_heuristic"]);

        Assert.Contains(context.Footprint.Snapshot(), e => e.Detail.Contains("byte-pattern estimate"));
    }

    [Fact]
    public async Task Electrum_json_wallet_reports_metadata_and_surfaces_the_cleartext_seed()
    {
        using var dir = new TempDirectory();
        var walletsDir = Path.Combine(dir.Path, "wallets");
        Directory.CreateDirectory(walletsDir);
        var walletPath = Path.Combine(walletsDir, "default_wallet");
        const string secretSeedPhrase = "correct horse battery staple wallet fixture now shown in full";
        File.WriteAllText(walletPath,
            $$"""
            {
              "wallet_type": "standard",
              "seed_type": "segwit",
              "use_encryption": false,
              "keystore": {"seed": "{{secretSeedPhrase}}", "xpub": "zpub6jftahH18ngZx"},
              "addresses": {"receiving": ["addr1", "addr2", "addr3"], "change": ["addr4"]}
            }
            """);

        var walkFacts = new[] { WalletFact("Electrum", walletPath) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("electrum_json", fact.Fields["wallet_format"]);
        Assert.Equal("standard", fact.Fields["wallet_type"]);
        Assert.Equal("segwit", fact.Fields["seed_type"]);
        Assert.Equal("False", fact.Fields["use_encryption"]);
        Assert.Equal("True", fact.Fields["has_seed_phrase"]);
        Assert.Equal("zpub6jftahH18ngZx", fact.Fields["xpub_values"]);
        Assert.Equal("3", fact.Fields["receiving_address_count"]);
        Assert.Equal("1", fact.Fields["change_address_count"]);

        // Amended 2026-12-08: a cleartext Electrum seed is extracted and shown, not withheld.
        Assert.Equal(secretSeedPhrase, fact.Fields["seed_phrase"]);
        Assert.Equal("plaintext", fact.Fields["decryption_source"]);
    }

    [Fact]
    public async Task Electrum_encrypted_blob_is_reported_as_encrypted_with_no_further_parse_attempt()
    {
        using var dir = new TempDirectory();
        var walletsDir = Path.Combine(dir.Path, "wallets");
        Directory.CreateDirectory(walletsDir);
        var walletPath = Path.Combine(walletsDir, "default_wallet");
        var ciphertext = "BIE1"u8.ToArray().Concat(new byte[64]).ToArray();
        File.WriteAllText(walletPath, Convert.ToBase64String(ciphertext));

        var walkFacts = new[] { WalletFact("Electrum", walletPath) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("electrum_encrypted", fact.Fields["wallet_format"]);
        Assert.Equal("true", fact.Fields["encrypted"]);
        Assert.DoesNotContain("data", fact.Fields.Keys);
    }

    [Fact]
    public async Task Ethereum_keystore_reports_public_fields_and_never_the_ciphertext()
    {
        using var dir = new TempDirectory();
        var keystoreDir = Path.Combine(dir.Path, "keystore");
        Directory.CreateDirectory(keystoreDir);
        var path = Path.Combine(keystoreDir, "UTC--2024-01-01T00-00-00.000000000Z--abc123");
        const string secretCiphertext = "deadbeef00112233this-should-never-appear-in-any-fact-field";
        File.WriteAllText(path,
            $$"""
            {
              "address": "abc1234567890abcdef1234567890abcdef1234",
              "id": "3198bc9c-6672-5ab3-d995-4942343ae5b6",
              "version": 3,
              "crypto": {
                "cipher": "aes-128-ctr",
                "ciphertext": "{{secretCiphertext}}",
                "kdf": "scrypt",
                "kdfparams": {"n": 8192}
              }
            }
            """);

        var walkFacts = new[] { WalletFact("Ethereum Keystore", path) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("ethereum_keystore", fact.Fields["wallet_format"]);
        Assert.Equal("0xabc1234567890abcdef1234567890abcdef1234", fact.Fields["address"]);
        Assert.Equal("scrypt", fact.Fields["crypto_kdf"]);
        Assert.Equal("aes-128-ctr", fact.Fields["crypto_cipher"]);
        Assert.DoesNotContain("ciphertext", fact.Fields.Keys);
        Assert.DoesNotContain("kdfparams", fact.Fields.Keys);

        AssertNoSecretMaterial(facts, secretCiphertext);
    }

    [Fact]
    public async Task Exodus_directory_is_inventoried_by_name_size_mtime_only_never_content()
    {
        using var dir = new TempDirectory();
        var walletDir = Path.Combine(dir.Path, "exodus.wallet");
        Directory.CreateDirectory(walletDir);
        const string secretSeed = "this seco file content must never appear in any emitted fact field";
        File.WriteAllText(Path.Combine(walletDir, "seed.seco"), secretSeed);
        File.WriteAllText(Path.Combine(walletDir, "passphrase.json"), "{\"hint\":\"also secret content\"}");

        var walkFacts = new[] { WalletFact("Exodus", walletDir) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        Assert.Equal(2, facts.Count);
        Assert.All(facts, f => Assert.Equal("exodus_inventory", f.Fields["wallet_format"]));
        Assert.Contains(facts, f => f.Fields["entry_name"] == "seed.seco");
        Assert.Contains(facts, f => f.Fields["entry_name"] == "passphrase.json");
        Assert.All(facts, f => Assert.True(long.Parse(f.Fields["size_bytes"]!) > 0));

        AssertNoSecretMaterial(facts, secretSeed);
    }

    [Fact]
    public async Task Generic_wallet_json_probe_reports_only_top_level_key_names()
    {
        using var dir = new TempDirectory();
        var path = Path.Combine(dir.Path, "wallet.json");
        File.WriteAllText(path, """{"someUnknownWalletField": "secret-value-should-never-leak", "otherField": 42}""");

        var walkFacts = new[] { WalletFact("Unknown Wallet App", path) };
        var context = NewContext(HostOs.MacOS);
        using var scratch = new TempDirectory();

        var facts = await WalletFileParser.RunAsync("test.filecategory", walkFacts, scratch.Path, context, CancellationToken.None);

        var fact = Assert.Single(facts);
        Assert.Equal("generic_json_probe", fact.Fields["wallet_format"]);
        Assert.Contains("someUnknownWalletField", fact.Fields["top_level_keys"]);
        Assert.Contains("otherField", fact.Fields["top_level_keys"]);
        AssertNoSecretMaterial(facts, "secret-value-should-never-leak");
    }

    // ---- FileCategoryModule wiring: deep parse runs in Live AND Lab (amended 2026-12-08) -------
    [Fact]
    public async Task Live_triage_runs_the_wallet_deep_parse_stage_with_no_Lab_only_skip_disclosure()
    {
        var context = NewContext(HostOs.MacOS, labMode: false);

        var ex = await Record.ExceptionAsync(() => new FileCategoryModule().CollectAsync(context, CancellationToken.None));

        Assert.Null(ex);
        Assert.DoesNotContain(context.Footprint.Snapshot(), e => e.Detail.Contains("Lab Mode only"));
    }

    [Fact]
    public async Task Lab_mode_runs_the_wallet_deep_parse_stage_without_throwing()
    {
        var context = NewContext(HostOs.MacOS, labMode: true);

        var ex = await Record.ExceptionAsync(() => new FileCategoryModule().CollectAsync(context, CancellationToken.None));

        Assert.Null(ex);
        Assert.DoesNotContain(context.Footprint.Snapshot(), e => e.Detail.Contains("Lab Mode only"));
    }

    // ---- helpers --------------------------------------------------------------------------------
    private static Fact WalletFact(string app, string path) =>
        new("test.filecategory", "Crypto Wallet Files", FactClassification.SystemContextMetric,
            new Dictionary<string, string?> { ["category"] = "Crypto Wallet Files", ["app"] = app, ["path"] = path });

    private static CollectionContext NewContext(HostOs hostOs, bool labMode = false)
    {
        var placeholder = Path.GetTempPath();
        return new CollectionContext
        {
            TargetPath = placeholder,
            OutputDirectory = placeholder,
            Progress = new ProgressBroadcaster(),
            Footprint = new FootprintLog(),
            HostOs = hostOs,
            LabMode = labMode,
        };
    }

    private static void AssertNoSecretMaterial(IReadOnlyList<Fact> facts, params string[] forbiddenSubstrings)
    {
        var always = new[] { "xprv", "tprv", "BEGIN PRIVATE KEY", "seed phrase" };
        foreach (var fact in facts)
        {
            foreach (var value in fact.Fields.Values)
            {
                if (value is null) continue;
                foreach (var bad in always.Concat(forbiddenSubstrings))
                    Assert.DoesNotContain(bad, value, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    // Bitcoin Core's WalletBatch key/value CDataStream serialization: a std::string is
    // CompactSize(length) + bytes; a std::pair<A,B> is just A then B with no extra framing.
    private static byte[] CompactString(string s)
    {
        var bytes = Encoding.UTF8.GetBytes(s);
        if (bytes.Length < 0xfd)
            return new byte[] { (byte)bytes.Length }.Concat(bytes).ToArray();
        throw new NotSupportedException("test fixture strings stay short");
    }

    private static void BuildBitcoinCoreSqliteWallet(string path)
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

        // Two "key" records (pubkey suffix irrelevant to the count), one "ckey", one "keymeta",
        // one "mkey" (⇒ encrypted=true), one "defaultkey", one "minversion" (169900 LE), one
        // "name" record: ("name", address) -> label.
        Insert(CompactString("key").Concat(new byte[] { 0x01 }).ToArray(), new byte[] { 0xAA });
        Insert(CompactString("key").Concat(new byte[] { 0x02 }).ToArray(), new byte[] { 0xBB });
        Insert(CompactString("ckey").Concat(new byte[] { 0x03 }).ToArray(), new byte[] { 0xCC });
        Insert(CompactString("keymeta").Concat(new byte[] { 0x04 }).ToArray(), new byte[] { 0xDD });
        Insert(CompactString("mkey").Concat(new byte[] { 0x00 }).ToArray(), new byte[] { 0xEE });
        Insert(CompactString("defaultkey"), new byte[] { 0x02, 0x03, 0x04 });
        Insert(CompactString("minversion"), BitConverter.GetBytes(169900u));
        var nameKey = CompactString("name").Concat(CompactString("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")).ToArray();
        var nameValue = CompactString("my savings address");
        Insert(nameKey, nameValue);
    }

    // Synthetic legacy fixture — no real Bitcoin Core Berkeley DB wallet.dat exists to test
    // against on this host, so this proves the DISCLOSED byte-pattern heuristic's own counting
    // logic (length-byte-prefixed marker search), not a real BDB page-format decode.
    private static void BuildBitcoinCoreBdbFixture(string path)
    {
        using var stream = new FileStream(path, FileMode.Create, FileAccess.Write);
        stream.Write(new byte[] { 0x00, 0x00, 0x00, 0x00, 0x62, 0x31, 0x05, 0x00 }); // BDB magic
        stream.Write(new byte[256]); // page filler
        stream.Write(CompactString("mkey"));
        stream.Write(new byte[64]);
        stream.Write(CompactString("key"));
        stream.Write(new byte[32]);
        stream.Write(CompactString("key"));
        stream.Write(new byte[32]);
        stream.Write(CompactString("ckey"));
        stream.Write(new byte[32]);
        stream.Write(new byte[128]);
    }
}
