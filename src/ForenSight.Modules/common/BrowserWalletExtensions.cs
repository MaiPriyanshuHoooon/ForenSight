using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Crossplatform;

namespace ForenSight.Modules.Common;

/// <summary>
/// A3 — Crypto-wallet deep parse, Browser Wallet Extensions half (docs/decisions/file-category.md
/// §5, Lab-Mode only). Resolves Chromium profile dirs via <see cref="BrowserHomes"/> +
/// <see cref="ChromiumBrowserCollector.DiscoverAllProfiles"/> (reused, not duplicated), then reads
/// each known wallet extension's chrome.storage.local LevelDB store with <see cref="LevelDb"/>.
/// ALLOWLIST discipline: only the fields named in <see cref="Build"/> are ever emitted.
/// </summary>
internal static class BrowserWalletExtensions
{
    public const string SubArtifact = "Browser Wallet Extensions";
    private const int MaxRecordsPerStore = 5000;

    private static readonly IReadOnlyDictionary<string, string> WalletExtensionIds = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["nkbihfbeogaeaoehlefnkodbefgpgknn"] = "MetaMask",
        ["bfnaelmomeimhlpmgjnjophhpkkoljpa"] = "Phantom",
        ["hnfanknocfeofbddgcijnmhnfnkdnaad"] = "Coinbase Wallet",
        ["fhbohimaelbohpjbbldcngcnapndodjp"] = "Binance",
        ["egjidjbpglichdcondbcbdnbeeppgdph"] = "Trust",
        ["acmacodkjbdgmoleebolmdjonilkdbch"] = "Rabby",
        ["dmkamcknogkgcdfhhbddcghachkejeap"] = "Keplr",
        ["ibnejdfjmmkpcnlpebklmnkoeoihofec"] = "TronLink",
        ["aholpfdialjgjfhomihkjbmgjidlcdno"] = "Exodus Web3",
        ["mcohilncbfahbmgdjkbpemcciiolgcge"] = "OKX",
    };

    public static IReadOnlyList<Fact> Run(string moduleId, CollectionContext context, CancellationToken ct = default)
    {
        var homes = BrowserHomes.ResolveHomeDirectories(moduleId, context);
        var profiles = ChromiumBrowserCollector.DiscoverAllProfiles(moduleId, context, homes).ToList();

        // Disclosed BEFORE any early return — a --lab run with nothing to find must still say it
        // searched, so the report can tell "scanned, nothing there" from "stage never ran".
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Browser Wallet Extensions: searched {profiles.Count} Chromium profile{(profiles.Count == 1 ? "" : "s")} across " +
            $"{WalletExtensionIds.Count} known wallet-extension id{(WalletExtensionIds.Count == 1 ? "" : "s")} (Local Extension Settings + " +
            "IndexedDB). Stores are opened read-only (FileShare.ReadWrite|Delete, the LevelDB lock " +
            "file is never created/opened) via a hand-rolled reader; reading these files can update their " +
            "last-access time (Linux relatime updates it when it is older than the modification time or a day, macOS updates it on a plain read, and Windows does unless " +
            "NtfsDisableLastAccessUpdate is set). Value scanning is a bounded regex/JSON match over the recovered records, not a " +
            "per-wallet-version structured schema parse. Where a vault is found, its seed phrase and " +
            "private keys are recovered and recorded in full when an operator-supplied password unlocks " +
            "it; a vault no supplied password opens yields a Hashcat -m 26600 crack-hash for the lab instead.");

        if (profiles.Count == 0)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        foreach (var (browser, profileDir, _) in profiles)
        {
            foreach (var (extensionId, productName) in WalletExtensionIds)
            {
                foreach (var storeDir in CandidateStoreDirs(profileDir, extensionId))
                {
                    if (!Directory.Exists(storeDir))
                        continue;
                    facts.Add(ReadStoreFact(moduleId, browser, profileDir, extensionId, productName, storeDir, context, ct));
                }
            }
        }

        return facts;
    }

    // internal: WalletDeepParseTests proves the resolution+read pathway against a real (renamed) store.
    internal static IEnumerable<string> CandidateStoreDirs(string profileDir, string extensionId)
    {
        yield return Path.Combine(profileDir, "Local Extension Settings", extensionId);
        yield return Path.Combine(profileDir, "IndexedDB", $"chrome-extension_{extensionId}_0.indexeddb.leveldb");
    }

    internal static Fact ReadStoreFact(
        string moduleId, string browser, string profileDir, string extensionId, string productName, string storeDir, CollectionContext context, CancellationToken ct = default)
    {
        List<LevelDb.KvRecord> recs;
        int recordsRead, blocksSkipped, filesSkipped;
        bool truncated;
        DateTime newestUtc;
        try
        {
            (recs, recordsRead, truncated, newestUtc, blocksSkipped, filesSkipped) = LevelDb.ReadStore(storeDir, MaxRecordsPerStore);
        }
        // Belt-and-suspenders: ReadStore fails closed per-file/per-block internally, but this
        // hand-rolled parser runs over adversarial bytes — never trust "it never throws" alone.
        catch (Exception ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"Browser Wallet Extensions: '{storeDir}' — aborted by an unexpected {ex.GetType().Name}: {ex.Message}. Treated as empty, not skipped from the report.");
            return Build(moduleId, browser, profileDir, extensionId, productName, storeDir, 0, false, 0, 0, DateTime.MinValue, new WalletValueScan(moduleId, context.Footprint));
        }

        // A store that exists and parses to nothing must still be visible — silence here is
        // indistinguishable from a real MetaMask dir whose files were all rejected. filesSkipped
        // also covers "the whole directory could not be listed" (a TCC/EPERM denial), not just one bad file.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"Browser Wallet Extensions: '{storeDir}' — {recordsRead} record{(recordsRead == 1 ? "" : "s")} read (distinct keys " +
            $"retained), {blocksSkipped} block{(blocksSkipped == 1 ? "" : "s")} skipped (unsupported compression, corrupt trailer, or " +
            $"decompression budget), {filesSkipped} file{(filesSkipped == 1 ? "" : "s")} — or, if the whole directory was denied, " +
            "the directory itself — skipped (read error).");

        var scan = new WalletValueScan(moduleId, context.Footprint);
        foreach (var record in recs)
            scan.Scan(record.Value);

        // Recover the seed with an operator password, or export a Hashcat-crackable vault hash.
        // The decrypt runs on an adversarial vault blob; contained here so one hostile store degrades
        // to a disclosed row and never escapes to wipe the whole wallet stage (OperationCanceledException
        // is let through so a real cancel still aborts the scan).
        string? seed = null, privateKeys = null, decryptionSource = null, crackHash = null, crackMode = null, crackFile = null;
        if (scan.Vault is { } vault)
        {
            try
            {
                if (context.WalletPasswords.Count > 0 && WalletCrypto.TryDecryptVault(vault, context.WalletPasswords, ct) is { } opened)
                {
                    seed = opened.Seed;
                    privateKeys = opened.PrivateKeys.Count == 0 ? null : string.Join(";", opened.PrivateKeys);
                    decryptionSource = seed is not null || privateKeys is not null ? "operator-password" : null;
                }
                if (decryptionSource is null)
                {
                    crackHash = WalletCrypto.MetaMaskHash(vault);
                    crackMode = "-m 26600";
                    crackFile = WalletHashExport.Write(context, moduleId, "metamask.hash", crackHash, crackMode);
                    if (vault.Iterations != 10_000)
                        context.Footprint.Record(FootprintKind.Other, moduleId,
                            $"Browser Wallet Extensions: '{storeDir}' vault uses {vault.Iterations:N0} PBKDF2 iterations; the exported Hashcat -m 26600 hash assumes the legacy 10,000-iteration format and may not crack a modern (e.g. 600,000-iteration) vault.");
                }
                if (decryptionSource is not null)
                    context.Footprint.Record(FootprintKind.Other, moduleId,
                        $"Browser Wallet Extensions: a {(seed is not null ? "recovery phrase" : "private key")} was recovered from '{storeDir}' via operator-supplied password and is recorded in full.");
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"Browser Wallet Extensions: '{storeDir}' vault could not be processed — {ex.GetType().Name}: {ex.Message}. Reported without a recovered secret; other wallets are unaffected.");
            }
        }

        return Build(moduleId, browser, profileDir, extensionId, productName, storeDir, recordsRead, truncated, blocksSkipped, filesSkipped, newestUtc, scan,
            seed, privateKeys, decryptionSource, crackHash, crackMode, crackFile);
    }

    private static Fact Build(
        string moduleId, string browser, string profileDir, string extensionId, string productName, string storeDir,
        int recordsRead, bool truncated, int blocksSkipped, int filesSkipped, DateTime newestUtc, WalletValueScan scan,
        string? seed = null, string? privateKeys = null, string? decryptionSource = null, string? crackHash = null, string? crackMode = null, string? crackFile = null) =>
        new(moduleId, SubArtifact, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["extension_id"] = extensionId,
            ["product_name"] = productName,
            ["browser"] = browser,
            ["profile"] = Path.GetFileName(profileDir),
            ["path"] = storeDir,
            ["record_count_read"] = recordsRead.ToString(),
            ["records_truncated"] = truncated.ToString(),
            ["blocks_skipped"] = blocksSkipped.ToString(),
            ["files_skipped"] = filesSkipped.ToString(),
            ["newest_store_file_mtime_utc"] = newestUtc == DateTime.MinValue ? null : newestUtc.ToString("O"),
            ["vault_present"] = scan.VaultPresent.ToString(),
            ["vault_data_base64_length"] = scan.VaultDataBase64Length?.ToString(),
            ["vault_kdf_algorithm"] = scan.KdfAlgorithm,
            ["vault_kdf_iterations"] = scan.KdfIterations?.ToString(),
            ["eth_addresses"] = scan.EthAddresses.Count == 0 ? null : string.Join(";", scan.EthAddresses),
            ["sol_addresses"] = scan.SolAddresses.Count == 0 ? null : string.Join(";", scan.SolAddresses),
            ["account_labels"] = scan.Labels.Count == 0 ? null : string.Join(";", scan.Labels),
            ["network_hosts"] = scan.NetworkHosts.Count == 0 ? null : string.Join(";", scan.NetworkHosts),
            ["seed_phrase"] = seed,
            ["private_keys"] = privateKeys,
            ["decryption_source"] = decryptionSource,
            ["crack_hash"] = crackHash,
            ["crack_hash_mode"] = crackMode,
            ["crack_hash_file"] = crackFile,
        });

    // Structural JSON scan (+ escape-tolerant regex backstop) over recovered LevelDB record
    // VALUES — see docs/decisions/file-category.md §5 for the real MetaMask vault/data shapes
    // this exists to catch (escaped-string vault, single top-level "data" key).
    private sealed class WalletValueScan(string moduleId, FootprintLog footprint)
    {
        // Escape-tolerant backstop: (?:\\)? lets each quote be either a bare `"` or an escaped
        // `\"`, so this still fires on a record this reader could not parse as valid JSON at all.
        private static readonly Regex VaultDataFallback = new(
            "(?:\\\\)?\"data(?:\\\\)?\"\\s*:\\s*(?:\\\\)?\"([A-Za-z0-9+/=]{8,})(?:\\\\)?\"", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private static readonly Regex IvSaltFallback = new(
            "(?:\\\\)?\"iv(?:\\\\)?\".{0,300}(?:\\\\)?\"salt(?:\\\\)?\"|(?:\\\\)?\"salt(?:\\\\)?\".{0,300}(?:\\\\)?\"iv(?:\\\\)?\"",
            RegexOptions.Compiled | RegexOptions.Singleline, TimeSpan.FromSeconds(1));
        private static readonly Regex AlgorithmFallback = new(
            "(?:\\\\)?\"algorithm(?:\\\\)?\"\\s*:\\s*(?:\\\\)?\"([^\"\\\\]{1,32})(?:\\\\)?\"", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private static readonly Regex IterationsFallback = new(
            "(?:\\\\)?\"iterations(?:\\\\)?\"\\s*:\\s*(\\d{1,9})", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private static readonly Regex EthAddressRe = new(
            "\"(0x[0-9a-fA-F]{40})\"", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private static readonly Regex SolAddressRe = new(
            "\"(?:publicKey|address|walletAddress)\"\\s*:\\s*\"([1-9A-HJ-NP-Za-km-z]{32,44})\"", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
        private static readonly Regex RpcUrlRe = new(
            "\"rpc(?:Url|Target)\"\\s*:\\s*\"(https?://[^\"]+)\"", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

        private const int MaxCollected = 50;
        private const int MaxDecodeDepth = 2; // bounds string-in-string-in-string re-parsing
        private const int MaxNodesPerRecord = 4000; // bounds a pathological/adversarial value

        public bool VaultPresent { get; private set; }
        public WalletCrypto.VaultParams? Vault { get; private set; } // the clean data/iv/salt, for on-scene decrypt or hash export
        public int? VaultDataBase64Length { get; private set; }
        public string? KdfAlgorithm { get; private set; }
        public int? KdfIterations { get; private set; }
        public HashSet<string> EthAddresses { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> SolAddresses { get; } = new(StringComparer.Ordinal);
        public HashSet<string> Labels { get; } = new(StringComparer.Ordinal);
        public HashSet<string> NetworkHosts { get; } = new(StringComparer.Ordinal);

        public void Scan(byte[] valueBytes)
        {
            if (valueBytes.Length == 0)
                return;

            string text;
            try { text = Encoding.UTF8.GetString(valueBytes); }
            catch (Exception ex) when (ex is DecoderFallbackException or ArgumentException) { return; }

            try
            {
                if (TryParseJson(text, out var doc))
                {
                    using (doc)
                        WalkRecord(doc!.RootElement);
                }

                // Regex backstop, tolerant of \" escaping — only fills gaps the structural walk
                // above did not already find (e.g. a record that failed to parse as JSON at all).
                if (!VaultPresent)
                {
                    var m = VaultDataFallback.Match(text);
                    if (m.Success && IvSaltFallback.IsMatch(text))
                    {
                        VaultPresent = true;
                        VaultDataBase64Length ??= m.Groups[1].Value.Length;
                    }
                }
                if (KdfAlgorithm is null && AlgorithmFallback.Match(text) is { Success: true } am)
                    KdfAlgorithm = JsonHelpers.Cap(am.Groups[1].Value, 64, "vault_kdf_algorithm", moduleId, footprint);
                if (KdfIterations is null && IterationsFallback.Match(text) is { Success: true } im &&
                    int.TryParse(im.Groups[1].Value, out var iters))
                    KdfIterations = iters;

                AddMatches(EthAddressRe, text, EthAddresses, "eth_addresses");
                AddMatches(SolAddressRe, text, SolAddresses, "sol_addresses");

                foreach (Match m in RpcUrlRe.Matches(text))
                {
                    if (NetworkHosts.Count >= MaxCollected)
                        break;
                    if (Uri.TryCreate(m.Groups[1].Value, UriKind.Absolute, out var uri))
                        NetworkHosts.Add(JsonHelpers.Cap(uri.Host, 128, "network_hosts", moduleId, footprint)!);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // A pathological/adversarial value took too long to match — drop this ONE record's
                // contribution, never hang the scan (§0.2 untrusted-input defense).
            }
        }

        // One JsonHelpers.Walk pass per record: checks every OBJECT node for the vault shape,
        // harvests identities/accounts labels by property name, and re-parses any JSON-shaped
        // STRING value (bounded depth) so an escaped nested vault is found the same way as a
        // plain nested one — real MetaMask stores KeyringController.vault as such a string.
        private void WalkRecord(JsonElement root)
        {
            var decodeDepth = 0;
            void Visit(JsonElement el, string? propertyName)
            {
                if (el.ValueKind == JsonValueKind.Object)
                    CheckVaultShape(el);

                if (propertyName == "identities" && el.ValueKind == JsonValueKind.Object)
                    HarvestIdentities(el);
                else if (propertyName == "accounts" && el.ValueKind is JsonValueKind.Object or JsonValueKind.Array)
                    HarvestAccounts(el);
                else if (el.ValueKind == JsonValueKind.String && decodeDepth < MaxDecodeDepth)
                {
                    var s = el.GetString();
                    if (s is { Length: > 1 } && (s[0] == '{' || s[0] == '[') && TryParseJson(s, out var inner))
                        using (inner)
                        {
                            decodeDepth++;
                            JsonHelpers.Walk(inner!.RootElement, MaxNodesPerRecord, Visit);
                            decodeDepth--;
                        }
                }
            }
            JsonHelpers.Walk(root, MaxNodesPerRecord, Visit);
        }

        private void CheckVaultShape(JsonElement node)
        {
            if (VaultPresent ||
                !node.TryGetProperty("data", out var dataEl) || dataEl.ValueKind != JsonValueKind.String ||
                !node.TryGetProperty("iv", out var ivEl) || ivEl.ValueKind != JsonValueKind.String ||
                !node.TryGetProperty("salt", out var saltEl) || saltEl.ValueKind != JsonValueKind.String)
                return;

            VaultPresent = true;
            VaultDataBase64Length = dataEl.GetString()!.Length;
            Vault = WalletCrypto.ReadVault(node); // captured so the caller can decrypt it or export a crack-hash
            if (node.TryGetProperty("keyMetadata", out var km) && km.ValueKind == JsonValueKind.Object)
                ExtractKdf(km);
        }

        // identities: { "<address>": { "name": "...", "address": "0x..." }, ... }
        private void HarvestIdentities(JsonElement identities)
        {
            foreach (var entry in identities.EnumerateObject())
            {
                if (entry.Value.ValueKind != JsonValueKind.Object)
                    continue;
                AddLabel(JsonHelpers.GetString(entry.Value, "name") ?? JsonHelpers.GetString(entry.Value, "nickname"));
                AddEthAddress(JsonHelpers.GetString(entry.Value, "address"));
            }
        }

        // Newer internalAccounts.accounts shape: an object OR array of { address, name } / {
        // address, metadata: { name } } entries — both seen across MetaMask versions.
        private void HarvestAccounts(JsonElement accounts)
        {
            var entries = accounts.ValueKind == JsonValueKind.Object
                ? accounts.EnumerateObject().Select(p => p.Value)
                : accounts.EnumerateArray();
            foreach (var entry in entries)
            {
                if (entry.ValueKind != JsonValueKind.Object)
                    continue;
                var label = JsonHelpers.GetString(entry, "name");
                if (label is null && entry.TryGetProperty("metadata", out var meta) && meta.ValueKind == JsonValueKind.Object)
                    label = JsonHelpers.GetString(meta, "name");
                AddLabel(label);
                AddEthAddress(JsonHelpers.GetString(entry, "address"));
            }
        }

        private void ExtractKdf(JsonElement keyMetadata)
        {
            KdfAlgorithm ??= JsonHelpers.Cap(JsonHelpers.GetString(keyMetadata, "algorithm"), 64, "vault_kdf_algorithm", moduleId, footprint);
            if (KdfIterations is not null)
                return;
            // Some MetaMask versions store iterations flat, others nest it under "params".
            if (keyMetadata.TryGetProperty("iterations", out var it) && it.ValueKind == JsonValueKind.Number && it.TryGetInt32(out var i1))
                KdfIterations = i1;
            else if (keyMetadata.TryGetProperty("params", out var p) && p.ValueKind == JsonValueKind.Object &&
                     p.TryGetProperty("iterations", out var it2) && it2.ValueKind == JsonValueKind.Number && it2.TryGetInt32(out var i2))
                KdfIterations = i2;
        }

        // Security-audit BLOCKING 2: count was capped at MaxCollected but LENGTH was not — up to
        // 50 * 512KB (the per-value cap) could land in one field. Cap each value too.
        private void AddLabel(string? label)
        {
            if (label is not null && Labels.Count < MaxCollected)
                Labels.Add(JsonHelpers.Cap(label, 128, "account_labels", moduleId, footprint)!);
        }

        private void AddEthAddress(string? address)
        {
            if (address is not null && EthAddresses.Count < MaxCollected)
                EthAddresses.Add(JsonHelpers.Cap(address, 128, "eth_addresses", moduleId, footprint)!);
        }

        private static bool TryParseJson(string text, out JsonDocument? doc)
        {
            try { doc = JsonDocument.Parse(text); return true; }
            catch (JsonException) { doc = null; return false; }
        }

        private void AddMatches(Regex regex, string text, HashSet<string> into, string fieldName)
        {
            foreach (Match m in regex.Matches(text))
            {
                if (into.Count >= MaxCollected)
                    break;
                into.Add(JsonHelpers.Cap(m.Groups[1].Value, 128, fieldName, moduleId, footprint)!);
            }
        }
    }
}
