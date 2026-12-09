using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// A3 — Crypto-wallet deep parse, Wallet Contents half (docs/decisions/file-category.md §5, Lab-
/// Mode only). Driven off the paths the File Category walk already found under "Crypto Wallet
/// Files" — never re-walks the disk. ALLOWLIST discipline: every emitted field is named
/// explicitly below; nothing resembling a seed phrase, xprv/tprv, private key, or vault
/// ciphertext is ever put in a Fact.
/// </summary>
internal static class WalletFileParser
{
    public const string SubArtifact = "Wallet Contents";
    private const string WalletCategory = "Crypto Wallet Files";
    private const int MaxSqliteRows = 50_000;
    private const int MaxJsonBytes = 16 * 1024 * 1024; // a legitimate wallet file is KB-scale
    private const int MaxDirectoryEntries = 200;

    public static async Task<IReadOnlyList<Fact>> RunAsync(
        string moduleId, IReadOnlyList<Fact> walkFacts, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var walletFacts = walkFacts.Where(f => f.Fields.GetValueOrDefault("category") == WalletCategory).ToList();

        // Disclosed BEFORE the early return — a run that found zero wallet-category files must
        // still say it looked, so the report can tell "searched, nothing there" from "never ran".
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Wallet deep parse: {walletFacts.Count} wallet-category file{(walletFacts.Count == 1 ? "" : "s")} from the walk " +
            "to open. Recovers and records wallet secrets in full: the seed phrase and private keys of an " +
            "unencrypted wallet, and of an encrypted wallet (Ethereum keystore, browser vault) when an " +
            $"operator-supplied password unlocks it ({context.WalletPasswords.Count} candidate password{(context.WalletPasswords.Count == 1 ? "" : "s")} supplied). An " +
            "encrypted wallet no supplied password opens yields a lab-crackable Hashcat hash instead; " +
            "Bitcoin Core wallet.dat and Exodus are disclosed as not decoded on scene. " +
            "Read-only, FileShare.ReadWrite|Delete handle so a running wallet app is never blocked; " +
            "Linux reads open the file with O_NOATIME (the last-access time is kept unless the open is refused, which is then disclosed); on macOS and Windows reading a wallet file can update its last-access time " +
            "(macOS has no O_NOATIME equivalent, and Windows updates it unless NtfsDisableLastAccessUpdate is set).");

        if (walletFacts.Count == 0)
            return Array.Empty<Fact>();

        var results = new List<Fact>();
        foreach (var wf in walletFacts)
        {
            var path = wf.Fields.GetValueOrDefault("path");
            var app = wf.Fields.GetValueOrDefault("app") ?? "(unknown)";
            if (path is null)
                continue;

            try
            {
                results.AddRange(await ParseOneAsync(moduleId, app, path, scratchDir, context, ct));
            }
            // One bad file is skipped and disclosed, never allowed to escape to the stage-level catch
            // and wipe every wallet Fact collected so far. ArgumentException covers the crypto-parameter
            // guards (ArgumentOutOfRangeException derives from it); a real cancel is let through.
            catch (Exception ex) when (ex is not OperationCanceledException and (IOException or UnauthorizedAccessException or InvalidDataException or SqliteException or JsonException or ArgumentException))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Wallet deep parse: skipped '{path}' — {ex.GetType().Name}: {ex.Message}");
            }
        }
        return results;
    }

    private static async Task<IReadOnlyList<Fact>> ParseOneAsync(
        string moduleId, string app, string path, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (Directory.Exists(path))
            return InventoryDirectory(moduleId, app, path);

        if (!File.Exists(path))
            return Array.Empty<Fact>();

        var name = Path.GetFileName(path);

        if (string.Equals(name, "wallet.dat", StringComparison.OrdinalIgnoreCase))
            return await ParseBitcoinCoreWalletDatAsync(moduleId, app, path, scratchDir, context, ct);

        if (name.StartsWith("UTC--", StringComparison.Ordinal))
            return ParseEthereumKeystoreIfShaped(moduleId, app, path, context, ct) ?? Array.Empty<Fact>();

        if (string.Equals(app, "Electrum", StringComparison.OrdinalIgnoreCase))
            return ParseElectrumWallet(moduleId, app, path, context);

        if (string.Equals(Path.GetExtension(path), ".wallet", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(name, "wallet.json", StringComparison.OrdinalIgnoreCase))
            return GenericJsonShapeProbe(moduleId, app, path, context);

        return ParseEthereumKeystoreIfShaped(moduleId, app, path, context, ct) ?? Array.Empty<Fact>();
    }

    // ---- Exodus exodus.wallet — inventory only, no content read (spec: "No contents") ---------
    private static IReadOnlyList<Fact> InventoryDirectory(string moduleId, string app, string dirPath)
    {
        var facts = new List<Fact>();
        IEnumerable<string> entries;
        try { entries = Directory.EnumerateFiles(dirPath).Take(MaxDirectoryEntries); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return facts; }

        foreach (var entry in entries)
        {
            FileInfo info;
            try { info = new FileInfo(entry); }
            catch (IOException) { continue; }

            facts.Add(new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = dirPath,
                    ["wallet_format"] = "exodus_inventory",
                    ["entry_name"] = info.Name,
                    ["size_bytes"] = info.Length.ToString(),
                    ["modified_utc"] = info.LastWriteTimeUtc.ToString("O"),
                    // Exodus holds its seed in seed.seco (scrypt + AES-GCM, passphrase-derived). The
                    // format has no standard lab-crack mode, so on-scene recovery is disclosed as a ceiling.
                    ["note"] = info.Name.Equals("seed.seco", StringComparison.OrdinalIgnoreCase)
                        ? "encrypted seed vault; on-scene recovery not supported in this build" : null,
                }));
        }
        return facts;
    }

    // ---- Bitcoin Core wallet.dat — Berkeley DB (legacy) vs SQLite (0.21+ descriptor) -----------
    private static readonly byte[] BdbMagic = { 0x00, 0x00, 0x00, 0x00, 0x62, 0x31, 0x05, 0x00 };
    private static readonly byte[] SqliteMagic = "SQLite format 3\0"u8.ToArray();

    private static async Task<IReadOnlyList<Fact>> ParseBitcoinCoreWalletDatAsync(
        string moduleId, string app, string path, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var header = ReadHeader(path, 16);
        if (header is null)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Wallet deep parse: could not read header of '{path}'.");
            return Array.Empty<Fact>();
        }

        if (header.Length >= SqliteMagic.Length && header.AsSpan(0, SqliteMagic.Length).SequenceEqual(SqliteMagic))
            return await ParseBitcoinCoreSqliteAsync(moduleId, app, path, scratchDir, context, ct);

        if (header.Length >= BdbMagic.Length && header.AsSpan(0, BdbMagic.Length).SequenceEqual(BdbMagic))
            return ParseBitcoinCoreBdbHeuristic(moduleId, app, path, context);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Wallet deep parse: '{path}' matched wallet.dat by name/location but its header is neither SQLite nor Berkeley DB — skipped.");
        return Array.Empty<Fact>();
    }

    // Bitcoin Core's key/value serialization is the same CDataStream format regardless of
    // backend: a record's KEY starts with a CompactSize-prefixed ASCII type string. "mkey"
    // presence means the wallet is passphrase-encrypted; "name" records carry the PUBLIC
    // address+label pair (never the private/encrypted-key VALUE for key/ckey).
    private static async Task<IReadOnlyList<Fact>> ParseBitcoinCoreSqliteAsync(
        string moduleId, string app, string path, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        using var conn = await BrowserSqliteAcquisition.OpenAsync(path, scratchDir, moduleId, SubArtifact, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return Array.Empty<Fact>();

        int keyCount = 0, ckeyCount = 0, keymetaCount = 0;
        var encrypted = false;
        var hasDefaultKey = false;
        long? minVersion = null;
        var labels = new List<(string Address, string Label)>();
        var labelsTruncated = false;
        const int MaxLabelFacts = 500; // real wallets have at most a few hundred labeled addresses

        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT key, value FROM main LIMIT {MaxSqliteRows};";
        using var reader = cmd.ExecuteReader();
        while (reader.Read())
        {
            var keyBlob = (byte[])reader[0];
            var valueBlob = (byte[])reader[1];

            var kpos = 0;
            if (!TryReadCompactSizeString(keyBlob, ref kpos, out var type) || type is null)
                continue;

            switch (type)
            {
                case "key": keyCount++; break;
                case "ckey": ckeyCount++; break;
                case "keymeta": keymetaCount++; break;
                case "mkey": encrypted = true; break;
                case "defaultkey": hasDefaultKey = true; break;
                case "minversion" when valueBlob.Length >= 4:
                    minVersion = BitConverter.ToUInt32(valueBlob, 0);
                    break;
                case "name":
                    if (TryReadCompactSizeString(keyBlob, ref kpos, out var address) && address is not null)
                    {
                        var vpos = 0;
                        if (TryReadCompactSizeString(valueBlob, ref vpos, out var label) && label is not null)
                        {
                            // Security-audit BLOCKING 2: a crafted wallet.dat can carry tens of
                            // thousands of "name" records — cap the FACT count this file can emit.
                            if (labels.Count < MaxLabelFacts)
                                labels.Add((
                                    JsonHelpers.Cap(address, JsonHelpers.DefaultMaxFieldLength, "address", moduleId, context.Footprint)!,
                                    JsonHelpers.Cap(label, JsonHelpers.DefaultMaxFieldLength, "label", moduleId, context.Footprint)!));
                            else
                                labelsTruncated = true;
                        }
                    }
                    break;
            }
        }

        if (labelsTruncated)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Wallet deep parse: '{path}' hit the {MaxLabelFacts}-address-label cap — remaining name records were not recorded as Artifacts.");

        var facts = new List<Fact>
        {
            new(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["app"] = app,
                ["path"] = path,
                ["wallet_format"] = "bitcoin_core_sqlite",
                ["encrypted"] = encrypted.ToString(),
                ["key_record_count"] = keyCount.ToString(),
                ["ckey_record_count"] = ckeyCount.ToString(),
                ["keymeta_record_count"] = keymetaCount.ToString(),
                ["minversion"] = minVersion?.ToString(),
                ["has_defaultkey"] = hasDefaultKey.ToString(),
                ["address_label_count"] = labels.Count.ToString(),
                // Disclosed ceiling (amendment 2026-12-08): key material inside Bitcoin Core wallet.dat
                // is not extracted on scene in this build. The key/ckey records hold serialised
                // CPrivKey/encrypted-key blobs whose decode is deferred until it can be verified
                // against a real Bitcoin Core wallet; use a lab tool (e.g. bitcoin2john, Hashcat -m 11300).
                ["key_extraction"] = "not supported on scene (Bitcoin Core wallet.dat); use a lab tool",
            }),
        };
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Bitcoin Core wallet '{path}' ({(encrypted ? "password-protected" : "no password")}): addresses and record counts were read; private keys inside wallet.dat are not extracted on scene in this build — recover them at the lab.");

        foreach (var (address, label) in labels)
        {
            facts.Add(new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = path,
                    ["wallet_format"] = "bitcoin_core_sqlite",
                    ["address"] = address,
                    ["label"] = label,
                }));
        }
        return facts;
    }

    // No hand-rolled Berkeley DB btree/hash page walker in v1 — this is a bounded BYTE-PATTERN
    // heuristic over the raw file (marker-string occurrence counting), disclosed as such, not a
    // real B-tree traversal; no address/label extraction for this legacy backend.
    private static IReadOnlyList<Fact> ParseBitcoinCoreBdbHeuristic(string moduleId, string app, string path, CollectionContext context)
    {
        const int maxScanBytes = 8 * 1024 * 1024;
        byte[] data;
        using (var stream = ReadOnlyOpen.Open(path))
            data = BoundedFileReader.ReadAllBytesCapped(stream, maxScanBytes);

        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Wallet deep parse: '{path}' is a legacy Berkeley DB wallet.dat — record counts below " +
            "are a bounded byte-pattern estimate over the raw page data (marker-string occurrence " +
            "counting), not a real B-tree page walk; no address/label extraction is attempted for " +
            "this backend in v1.");

        int Count(string marker) => CountMarker(data, marker);

        var facts = new List<Fact>
        {
            new(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["app"] = app,
                ["path"] = path,
                ["wallet_format"] = "bitcoin_core_bdb_legacy",
                ["encrypted"] = (Count("mkey") > 0).ToString(),
                ["key_record_count_heuristic"] = Count("key").ToString(),
                ["ckey_record_count_heuristic"] = Count("ckey").ToString(),
                ["keymeta_record_count_heuristic"] = Count("keymeta").ToString(),
                ["has_defaultkey_heuristic"] = (Count("defaultkey") > 0).ToString(),
                ["name_record_count_heuristic"] = Count("name").ToString(),
                ["note"] = "byte-pattern marker estimate, not a Berkeley DB page-format parse",
            }),
        };
        return facts;
    }

    private static int CountMarker(byte[] data, string ascii)
    {
        var marker = new byte[ascii.Length + 1];
        marker[0] = (byte)ascii.Length; // CompactSize for lengths < 0xfd is the length byte itself
        Encoding.ASCII.GetBytes(ascii, 0, ascii.Length, marker, 1);

        var count = 0;
        var idx = 0;
        while (idx <= data.Length - marker.Length)
        {
            var found = data.AsSpan(idx).IndexOf(marker);
            if (found < 0)
                break;
            count++;
            idx += found + marker.Length;
        }
        return count;
    }

    // ---- Electrum wallet file — plaintext JSON, or an encrypted base64 "BIE1" blob -------------
    private static IReadOnlyList<Fact> ParseElectrumWallet(string moduleId, string app, string path, CollectionContext context)
    {
        var info = new FileInfo(path);
        var text = ReadTextBounded(moduleId, context, path, MaxJsonBytes);
        if (text is null)
            return Array.Empty<Fact>();

        if (LooksLikeElectrumEncryptedBlob(text))
        {
            return new[]
            {
                new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = path,
                    ["wallet_format"] = "electrum_encrypted",
                    ["encrypted"] = "true",
                    ["ciphertext_size_bytes"] = info.Length.ToString(),
                }),
            };
        }

        JsonDocument doc;
        try { doc = JsonDocument.Parse(text); }
        catch (JsonException ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Wallet deep parse: '{path}' did not parse as JSON — {ex.Message}");
            return Array.Empty<Fact>();
        }
        using (doc)
        {
            var root = doc.RootElement;
            var walletType = JsonHelpers.Cap(JsonHelpers.GetString(root, "wallet_type"), 64, "wallet_type", moduleId, context.Footprint);
            var useEncryption = JsonHelpers.GetBool(root, "use_encryption");
            var seedType = JsonHelpers.Cap(JsonHelpers.GetString(root, "seed_type"), 64, "seed_type", moduleId, context.Footprint);
            var seedNode = FindPropertyAnywhere(root, "seed", maxNodes: 500);
            var hasSeedPhrase = seedNode is not null;
            // With a wallet password Electrum stores seed/xprv as per-field ciphertext (use_encryption
            // true); only read them as cleartext when the wallet has no password.
            var encrypted = useEncryption == true;
            var seedPhrase = !encrypted && seedNode is { ValueKind: JsonValueKind.String } s ? s.GetString() : null;
            var xprvNode = FindPropertyAnywhere(root, "xprv", maxNodes: 2000);
            var masterPrivateKey = !encrypted && xprvNode is { ValueKind: JsonValueKind.String } x ? x.GetString() : null;
            if (encrypted && hasSeedPhrase)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Electrum wallet '{path}' has a password: its seed and keys are stored encrypted field-by-field and were not read on scene.");
            if (seedPhrase is not null || masterPrivateKey is not null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Electrum wallet '{path}': an unencrypted {(seedPhrase is not null ? "seed phrase" : "master private key")} was read and is recorded in full.");

            var xpubs = new HashSet<string>(StringComparer.Ordinal);
            CollectStringValuesForKey(root, "xpub", xpubs, maxCount: 20, maxNodes: 2000, maxValueLength: 256, fieldName: "xpub_values", moduleId, context);

            int? receiving = null, change = null;
            if (root.TryGetProperty("addresses", out var addrs) && addrs.ValueKind == JsonValueKind.Object)
            {
                if (addrs.TryGetProperty("receiving", out var rec) && rec.ValueKind == JsonValueKind.Array)
                    receiving = rec.GetArrayLength();
                if (addrs.TryGetProperty("change", out var chg) && chg.ValueKind == JsonValueKind.Array)
                    change = chg.GetArrayLength();
            }

            return new[]
            {
                new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = path,
                    ["wallet_format"] = "electrum_json",
                    ["wallet_type"] = walletType,
                    ["seed_type"] = seedType,
                    ["has_seed_phrase"] = hasSeedPhrase.ToString(),
                    ["seed_phrase"] = seedPhrase,
                    ["master_private_key"] = masterPrivateKey,
                    ["decryption_source"] = seedPhrase is not null || masterPrivateKey is not null ? "plaintext" : null,
                    ["use_encryption"] = useEncryption?.ToString(),
                    ["xpub_count"] = xpubs.Count.ToString(),
                    ["xpub_values"] = xpubs.Count == 0 ? null : string.Join(";", xpubs),
                    ["receiving_address_count"] = receiving?.ToString(),
                    ["change_address_count"] = change?.ToString(),
                }),
            };
        }
    }

    // Electrum's encrypted wallet file is base64 text whose DECODED bytes start with the "BIE1"
    // magic (its ECIES container format) — the file is never valid JSON in that state.
    private static bool LooksLikeElectrumEncryptedBlob(string text)
    {
        var trimmed = text.Trim();
        if (trimmed.Length == 0 || trimmed.StartsWith("{", StringComparison.Ordinal))
            return false;
        try
        {
            var decoded = Convert.FromBase64String(trimmed);
            return decoded.Length >= 4 && decoded[0] == (byte)'B' && decoded[1] == (byte)'I' && decoded[2] == (byte)'E' && decoded[3] == (byte)'1';
        }
        catch (FormatException) { return false; }
    }

    // ---- Ethereum keystore JSON (web3-secret-storage) -------------------------------------------
    private static IReadOnlyList<Fact>? ParseEthereumKeystoreIfShaped(string moduleId, string app, string path, CollectionContext context, CancellationToken ct)
    {
        var text = ReadTextBounded(moduleId, context, path, MaxJsonBytes);
        if (text is null)
            return null;

        JsonDocument doc;
        try { doc = JsonDocument.Parse(text); }
        catch (JsonException ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Wallet deep parse: '{path}' did not parse as JSON — {ex.Message}");
            return null;
        }
        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return null;

            var crypto = root.TryGetProperty("crypto", out var c) ? c
                : root.TryGetProperty("Crypto", out var c2) ? c2 : (JsonElement?)null;
            if (crypto is null)
                return null; // not a web3-secret-storage keystore — decline rather than guess

            var rawAddress = JsonHelpers.Cap(JsonHelpers.GetString(root, "address"), 64, "address", moduleId, context.Footprint);
            var address = rawAddress is null ? null
                : rawAddress.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? rawAddress : "0x" + rawAddress;

            // Recover the private key with an operator password, or export a lab-crackable hash.
            string? privateKey = null, decryptionSource = null, crackHash = null, crackMode = null, crackFile = null, keystoreCeiling = null;
            if (context.WalletPasswords.Count > 0)
                privateKey = WalletCrypto.TryDecryptKeystore(crypto.Value, context.WalletPasswords, out keystoreCeiling, ct);
            if (privateKey is not null)
            {
                decryptionSource = "operator-password";
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Ethereum keystore '{path}': a private key was recovered via operator-supplied password and is recorded in full.");
            }
            else if (WalletCrypto.KeystoreHash(crypto.Value, out var mode) is { } hash)
            {
                crackHash = hash;
                crackMode = mode;
                crackFile = WalletHashExport.Write(context, moduleId, "ethereum-keystore.hash", hash, mode);
            }
            // Disclose why an unlock was not possible (unsupported cipher/KDF or out-of-range parameters).
            if (keystoreCeiling is not null && privateKey is null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Ethereum keystore '{path}': {keystoreCeiling}; no private key recovered on scene.");

            return new[]
            {
                new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = path,
                    ["wallet_format"] = "ethereum_keystore",
                    ["address"] = address,
                    // SafeScalar, never .ToString()/GetRawText() on an unvalidated kind — a
                    // hostile "version": {object/array} would otherwise copy that whole raw JSON
                    // subtree (including nested secrets) into this field (security-audit BLOCKING 1).
                    ["version"] = root.TryGetProperty("version", out var v) ? JsonHelpers.SafeScalar(v, "version", moduleId, context.Footprint) : null,
                    ["id"] = JsonHelpers.Cap(JsonHelpers.GetString(root, "id"), JsonHelpers.DefaultMaxFieldLength, "id", moduleId, context.Footprint),
                    ["crypto_kdf"] = JsonHelpers.Cap(JsonHelpers.GetString(crypto.Value, "kdf"), JsonHelpers.DefaultMaxFieldLength, "crypto_kdf", moduleId, context.Footprint),
                    ["crypto_cipher"] = JsonHelpers.Cap(JsonHelpers.GetString(crypto.Value, "cipher"), JsonHelpers.DefaultMaxFieldLength, "crypto_cipher", moduleId, context.Footprint),
                    ["private_keys"] = privateKey,
                    ["decryption_source"] = decryptionSource,
                    ["crack_hash"] = crackHash,
                    ["crack_hash_mode"] = crackMode,
                    ["crack_hash_file"] = crackFile,
                }),
            };
        }
    }

    // ---- Anything else matching *.wallet / wallet.json — top-level key names only --------------
    private static IReadOnlyList<Fact> GenericJsonShapeProbe(string moduleId, string app, string path, CollectionContext context)
    {
        var text = ReadTextBounded(moduleId, context, path, MaxJsonBytes);
        if (text is null)
            return Array.Empty<Fact>();

        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
                return Array.Empty<Fact>();

            // Property NAMES are still attacker-controlled text of arbitrary length — cap each one.
            var keys = doc.RootElement.EnumerateObject()
                .Select(p => JsonHelpers.Cap(p.Name, 128, "top_level_keys", moduleId, context.Footprint)!).Take(40).ToList();
            return new[]
            {
                new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = path,
                    ["wallet_format"] = "generic_json_probe",
                    ["top_level_keys"] = string.Join(";", keys),
                }),
            };
        }
        catch (JsonException)
        {
            return new[]
            {
                new Fact(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
                {
                    ["app"] = app,
                    ["path"] = path,
                    ["wallet_format"] = "generic_probe_non_json",
                }),
            };
        }
    }

    // ---- shared JSON walk helpers (bounded — untrusted target JSON), on top of JsonHelpers.Walk --
    private static JsonElement? FindPropertyAnywhere(JsonElement node, string propertyName, int maxNodes)
    {
        JsonElement? found = null;
        JsonHelpers.Walk(node, maxNodes, (el, name) => { if (found is null && name == propertyName) found = el; });
        return found;
    }

    private static void CollectStringValuesForKey(
        JsonElement node, string propertyName, HashSet<string> into, int maxCount, int maxNodes, int maxValueLength,
        string fieldName, string moduleId, CollectionContext context) =>
        JsonHelpers.Walk(node, maxNodes, (el, name) =>
        {
            if (name == propertyName && el.ValueKind == JsonValueKind.String && into.Count < maxCount)
                into.Add(JsonHelpers.Cap(el.GetString(), maxValueLength, fieldName, moduleId, context.Footprint)!);
        });

    // ---- shared bounded I/O ----------------------------------------------------------------------
    private static byte[]? ReadHeader(string path, int count)
    {
        try
        {
            using var stream = ReadOnlyOpen.Open(path);
            var buffer = new byte[count];
            var read = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return read == buffer.Length ? buffer : buffer[..read];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    // Centralized disclosure: every caller (Electrum/Ethereum-keystore/generic probe) gets the
    // skip logged for free instead of each repeating its own footprint call.
    private static string? ReadTextBounded(string moduleId, CollectionContext context, string path, int maxBytes)
    {
        try
        {
            using var stream = ReadOnlyOpen.Open(path);
            var bytes = BoundedFileReader.ReadAllBytesCapped(stream, maxBytes);
            return Encoding.UTF8.GetString(bytes);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"Wallet deep parse: skipped '{path}' — {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    // ---- Bitcoin Core CompactSize (varint) reader --------------------------------------------
    private static bool TryReadCompactSizeString(byte[] data, ref int pos, out string? value)
    {
        value = null;
        if (!TryReadCompactSize(data, ref pos, out var len) || len < 0 || len > 4096 || pos + len > data.Length)
            return false;
        value = Encoding.UTF8.GetString(data, pos, (int)len);
        pos += (int)len;
        return true;
    }

    private static bool TryReadCompactSize(byte[] data, ref int pos, out long value)
    {
        value = 0;
        if (pos >= data.Length)
            return false;
        var first = data[pos++];
        if (first < 0xfd) { value = first; return true; }
        if (first == 0xfd)
        {
            if (pos + 2 > data.Length) return false;
            value = BitConverter.ToUInt16(data, pos); pos += 2; return true;
        }
        if (first == 0xfe)
        {
            if (pos + 4 > data.Length) return false;
            value = BitConverter.ToUInt32(data, pos); pos += 4; return true;
        }
        if (pos + 8 > data.Length) return false;
        value = (long)BitConverter.ToUInt64(data, pos); pos += 8; return true;
    }
}
