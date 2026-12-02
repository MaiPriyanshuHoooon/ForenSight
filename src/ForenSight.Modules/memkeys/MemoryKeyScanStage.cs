using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Licensing;

namespace ForenSight.Modules.MemKeys;

/// <summary>The post-capture stage of crossplatform.ramacquisition (Gateway #29): one read of the image, keys and patterns out, facts and key files made. Collector only: no severity.</summary>
internal static class MemoryKeyScanStage
{
    private const string Keys = "Recovered Encryption Keys", Hits = "Memory Pattern Hits", Summary = "Memory Key Scan Summary";
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static async Task<IReadOnlyList<Fact>> RunAsync(string moduleId, CollectionContext ctx, string imagePath, string dumpSha256, CancellationToken ct)
    {
        var fp = ctx.Footprint;
        var facts = new List<Fact>();
        var rel = Path.GetRelativePath(ctx.OutputDirectory, imagePath);
        var info = new FileInfo(imagePath);
        if (!info.Exists) { fp.Record(FootprintKind.Other, moduleId, "The memory key scan did not run: the memory image file could not be found."); return facts; }
        var workers = ctx.CapWorkers(Math.Min(Environment.ProcessorCount, 8));
        var redact = ctx.RedactSecretsOptIn;
        var clock = Stopwatch.StartNew();

        // Pre-flight: time the first 256 MiB so a slow destination is stated before the full read, not discovered after.
        var rate = await MeasureReadRateAsync(imagePath, ct);
        var estimate = rate > 0 ? info.Length / rate : 0;
        fp.Record(FootprintKind.Other, moduleId,
            $"Memory key scan started on a {info.Length / 1048576.0:N0} MiB image with {workers} worker thread{(workers == 1 ? "" : "s")}. The first 256 MiB read at {rate / 1048576.0:N0} MiB/s, so a full read is estimated at {estimate:N0} s." +
            (estimate > 300 ? " That is slow: the destination drive is probably USB 2 or a slow card. The scan continues; untick Scan Memory for Encryption Keys, or use --scan-memory-keys only with a faster drive, to avoid it." : ""));

        var lists = LoadKeywordLists(ctx, moduleId);
        var patterns = new PatternScanner(lists, ctx.LabMode);
        var engine = new MemoryScanEngine { Patterns = patterns };
        ctx.Progress.SetActivity("Reading the memory image once for keys and patterns");
        var stats = await engine.RunAsync(imagePath, workers, ct);

        // Self-echo: the keys this program derived this run are never reported (fingerprints only, see RunKeyFingerprints).
        var own = engine.Aes.Where(kv => RunKeyFingerprints.IsOwn(kv.Value.Key)).Select(kv => kv.Key).ToList();
        foreach (var k in own) engine.Aes.TryRemove(k, out _);

        var windows = ctx.HostOs == HostOs.Windows;
        var sources = ProofSources.Find(ctx.TargetPath, ctx.HostOs, engine.Aes.Count >= 2, out var sourceNote);
        ctx.Progress.SetActivity("Checking recovered keys against the selected volume");
        var (recovered, used, attr) = KeyAttributor.Attribute(engine.Aes.Values.ToList(), sources, windows, workers, ct);

        foreach (var r in engine.Rsa.Values)
            recovered.Add(new RecoveredKey
            {
                KeyType = "RSA private key", Algorithm = "RSA", KeyBits = r.Key.Bits, Material = r.Key.Der, ExportKind = "rsa", Confidence = "Validated",
                UnlocksReason = "The two primes multiply to the modulus", RsaBits = r.Key.Bits, RsaPublicFingerprint = r.Key.PublicFingerprint,
                Occurrences = r.Count, Offsets = r.Offsets.OrderBy(o => o).ToList(),
            });

        var unattributed = engine.Aes.Values.Where(k => !used.Contains(k)).OrderBy(k => k.Offsets.FirstOrDefault()).ToList();
        var exports = redact ? new Dictionary<string, (string Rel, string Sha)>() : WriteExports(ctx, moduleId, recovered, unattributed, rel);

        foreach (var r in recovered.OrderByDescending(r => r.Confidence == "Confirmed").ThenBy(r => r.KeyType))
        {
            var ex = exports.GetValueOrDefault(r.Fingerprint);
            var f = new Dictionary<string, string?>
            {
                ["key_type"] = r.KeyType, ["algorithm"] = r.Algorithm, ["key_bits"] = r.KeyBits.ToString(Inv),
                ["key_hex"] = redact ? Mask(Convert.ToHexString(r.Material).ToLowerInvariant()) : Convert.ToHexString(r.Material).ToLowerInvariant(),
                ["key_fingerprint"] = r.Fingerprint, ["unlocks"] = r.Unlocks, ["unlocks_reason"] = r.UnlocksReason, ["confidence"] = r.Confidence,
                ["dump_offset"] = r.Offsets.Count > 0 ? Hex(r.Offsets[0]) : null,
                ["occurrences"] = r.Occurrences.ToString(Inv),
                ["other_offsets"] = r.Offsets.Count > 1 ? string.Join("; ", r.Offsets.Skip(1).Select(Hex)) : null,
                ["dump_sha256"] = dumpSha256, ["dump_relative_path"] = rel,
                ["export_file"] = ex.Rel, ["export_sha256"] = ex.Sha,
                ["rsa_modulus_bits"] = r.RsaBits > 0 ? r.RsaBits.ToString(Inv) : null, ["rsa_public_fingerprint"] = r.RsaPublicFingerprint,
                ["record_count"] = "1", ["secrets_redacted"] = redact ? "true" : "false",
            };
            facts.Add(new Fact(moduleId, Keys, FactClassification.SystemContextMetric, f));
        }
        var uaExport = exports.GetValueOrDefault("unattributed");
        if (unattributed.Count > 0)
            facts.Add(new Fact(moduleId, Keys, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["key_type"] = "AES key (unattributed)", ["algorithm"] = "AES", ["unlocks_reason"] = $"{unattributed.Count:N0} further AES key schedule{(unattributed.Count == 1 ? "" : "s")} found in memory and not matched to any drive or container on the selected volume",
                ["confidence"] = "Weak", ["dump_offset"] = Hex(unattributed[0].Offsets.FirstOrDefault()), ["occurrences"] = unattributed.Sum(k => k.Count).ToString(Inv),
                ["dump_sha256"] = dumpSha256, ["dump_relative_path"] = rel, ["export_file"] = uaExport.Rel, ["export_sha256"] = uaExport.Sha,
                ["record_count"] = unattributed.Count.ToString(Inv), ["secrets_redacted"] = redact ? "true" : "false",
            }));

        foreach (var h in patterns.Hits.Values.OrderBy(h => h.Kind).ThenByDescending(h => h.Count))
        {
            var secret = h.Kind is "Seed phrase" or "Wallet private key" or "Private key block";
            facts.Add(new Fact(moduleId, Hits, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["value"] = redact && secret ? Mask(h.Value) : h.Value, ["kind"] = h.Kind, ["encoding"] = h.Encoding,
                ["context_snippet"] = redact && secret ? "" : h.Snippet, ["dump_offset"] = Hex(h.Offsets.FirstOrDefault()),
                ["occurrences"] = h.Count.ToString(Inv), ["other_offsets"] = h.Offsets.Count > 1 ? string.Join("; ", h.Offsets.Skip(1).Select(Hex)) : null,
                ["dump_sha256"] = dumpSha256, ["dump_relative_path"] = rel, ["record_count"] = "1", ["secrets_redacted"] = redact && secret ? "true" : "false",
            }));
        }

        var confirmed = recovered.Count(r => r.Confidence == "Confirmed");
        var ceilings = new List<string>
        {
            "AES keys only: Serpent, Twofish, Camellia, Kuznyechik and cascaded VeraCrypt volumes were not searched",
            "VeraCrypt RAM encryption (1.24 and later, off by default) would hide its keys from this search",
            "AES schedules stored with byte-swapped words (some software AES libraries) were not searched",
            "YARA rules were not run over the memory image",
            "Keys were checked only against the selected volume and container files in the user's own folders",
        };
        if (sourceNote.Length > 0) ceilings.Add("Key proof: " + sourceNote);
        if (attr.PairCapHit) ceilings.Add("The XTS pair search stopped at its cap; some pairs were not tried");
        if (stats.Problem is not null) ceilings.Add("Image reading stopped early: " + stats.Problem);
        if (patterns.CapDrops > 0) ceilings.Add($"{patterns.CapDrops:N0} further distinct pattern values were not kept because a per-kind limit was reached");

        facts.Add(new Fact(moduleId, Summary, FactClassification.SystemContextMetric, new Dictionary<string, string?>
        {
            ["image_format"] = stats.Format switch { DumpFormat.Raw => "raw", DumpFormat.Lime => "LiME", _ => "AVML compressed LiME" },
            ["bytes_scanned"] = stats.BytesScanned.ToString(Inv), ["zero_bytes_skipped"] = stats.ZeroBytesSkipped.ToString(Inv),
            ["read_rate_mb_s"] = (rate / 1048576.0).ToString("F0", Inv), ["estimated_read_seconds"] = estimate.ToString("F0", Inv),
            ["wall_seconds"] = clock.Elapsed.TotalSeconds.ToString("F1", Inv), ["scan_seconds_per_gb"] = stats.BytesScanned > 0 ? (stats.Seconds / (stats.BytesScanned / 1073741824.0)).ToString("F1", Inv) : null,
            ["workers"] = workers.ToString(Inv),
            ["aes_keys_found"] = (engine.Aes.Count + own.Count).ToString(Inv), ["xts_pairs_found"] = attr.Pairs.ToString(Inv),
            ["rsa_keys_found"] = engine.Rsa.Count.ToString(Inv), ["keys_confirmed"] = confirmed.ToString(Inv), ["keys_attributed"] = recovered.Count(r => r.ExportKind != "rsa").ToString(Inv),
            ["unattributed_aes_count"] = unattributed.Count.ToString(Inv), ["unattributed_export_file"] = uaExport.Rel,
            ["own_key_drops"] = own.Count.ToString(Inv), ["wordlist_echo_drops"] = patterns.WordlistEchoDrops.ToString(Inv), ["keyword_list_echo_drops"] = patterns.KeywordListEchoDrops.ToString(Inv), ["hash_list_drops"] = patterns.HashListDrops.ToString(Inv), ["header_only_key_drops"] = patterns.HeaderOnlyKeyDrops.ToString(Inv),
            ["pattern_values"] = patterns.Hits.Count.ToString(Inv), ["keywords_loaded"] = patterns.KeywordCount.ToString(Inv),
            ["pattern_scope"] = ctx.LabMode ? "seed phrases, wallet keys, private key blocks, operator keywords, URLs and email addresses" : "seed phrases, wallet keys, private key blocks and operator keywords",
            ["volumes_tried_for_proof"] = sources.Count == 0 ? null : string.Join("; ", sources.Select(s => s.Label)),
            ["volumes_opened_for_proof"] = attr.ProofReads.ToString(Inv), ["luks_devices_checked"] = attr.LuksDevices.ToString(Inv), ["bitlocker_volumes_checked"] = attr.BitLockerVolumes.ToString(Inv), ["container_files_tried"] = attr.ContainersTried.ToString(Inv),
            ["ceilings"] = string.Join("; ", ceilings), ["secrets_redacted"] = redact ? "true" : "false",
            ["dump_sha256"] = dumpSha256, ["dump_relative_path"] = rel, ["record_count"] = "1",
        }));

        fp.Record(FootprintKind.Other, moduleId,
            $"Memory key scan finished in {clock.Elapsed.TotalSeconds:N1} s ({(stats.BytesScanned > 0 ? stats.Seconds / (stats.BytesScanned / 1073741824.0) : 0):N1} s per GB): {engine.Aes.Count + own.Count:N0} AES key schedules, {engine.Rsa.Count:N0} RSA private keys, " +
            $"{confirmed:N0} key{(confirmed == 1 ? "" : "s")} proven against the selected volume, {unattributed.Count:N0} unattributed. {stats.ZeroBytesSkipped / 1048576.0:N0} MiB of zero pages were skipped.");
        fp.Record(FootprintKind.Other, moduleId,
            $"Self-echo suppression: {own.Count} of this program's own AES key{(own.Count == 1 ? "" : "s")} dropped by fingerprint (never printed), {patterns.WordlistEchoDrops} BIP-39 wordlist run{(patterns.WordlistEchoDrops == 1 ? "" : "s")} and {patterns.KeywordListEchoDrops} keyword-list echo{(patterns.KeywordListEchoDrops == 1 ? "" : "es")}, {patterns.HashListDrops} line{(patterns.HashListDrops == 1 ? "" : "s")} of 64-digit hash lists and {patterns.HeaderOnlyKeyDrops} private key header{(patterns.HeaderOnlyKeyDrops == 1 ? "" : "s")} with no key body dropped. A rule that dropped none still ran.");
        if (attr.ProofReads < sources.Count)
            fp.Record(FootprintKind.Other, moduleId, $"{sources.Count - attr.ProofReads} of {sources.Count} volume{(sources.Count == 1 ? "" : "s")} selected for key proof could not be opened for reading, so keys could not be proven against {(sources.Count - attr.ProofReads == 1 ? "it" : "them")}.");
        fp.Record(FootprintKind.Other, moduleId, sources.Count == 0
            ? $"No volume was available to prove keys against ({(sourceNote.Length > 0 ? sourceNote : "no encrypted layer or container file was found on the selected volume")}). Keys stay unproven."
            : $"Trial decryption read a few sectors (read-only, decrypted in memory, nothing mounted or written) from {sources.Count} source{(sources.Count == 1 ? "" : "s")} on the selected volume: {string.Join(", ", sources.Select(s => s.Label))}.");
        fp.Record(FootprintKind.Other, moduleId, "Not searched: Serpent, Twofish, Camellia and cascaded volumes; VeraCrypt RAM encryption hides keys; YARA over memory was not run; URLs and email addresses are collected only in Lab Mode.");
        if (redact)
            fp.Record(FootprintKind.Other, moduleId, "--redact-secrets was set: recovered key, seed phrase, wallet key and private key values are masked in this report and no keys folder was written. A masked key cannot open evidence.");
        return facts;
    }

    private static string Hex(long v) => "0x" + v.ToString("X", Inv);

    private static string Mask(string s) => s.Length <= 8 ? "****" : $"{s[..4]}…{s[^4..]} ({s.Length} characters, middle withheld)";

    private static async Task<double> MeasureReadRateAsync(string path, CancellationToken ct)
    {
        try
        {
            await using var fs = Common.ReadOnlyOpen.Open(path);
            var buf = new byte[4 * 1024 * 1024];
            long total = 0, limit = Math.Min(fs.Length, 256L * 1024 * 1024);
            var sw = Stopwatch.StartNew();
            while (total < limit)
            {
                var n = await fs.ReadAsync(buf, ct);
                if (n <= 0) break;
                total += n;
            }
            return total / Math.Max(sw.Elapsed.TotalSeconds, 0.001);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    private static List<(string List, bool WholeWord, IReadOnlyList<string> Lines)> LoadKeywordLists(CollectionContext ctx, string moduleId)
    {
        var res = new List<(string, bool, IReadOnlyList<string>)>();
        var dir = Path.Combine(ctx.SidecarBaseDirectory, "keywords");
        if (!Directory.Exists(dir)) return res;
        foreach (var file in Directory.EnumerateFiles(dir, "*.txt").OrderBy(f => f, StringComparer.Ordinal))
        {
            var (name, whole, _) = KeywordListLoader.ParseKeywordStem(Path.GetFileNameWithoutExtension(file));
            var lines = KeywordListLoader.ReadLines(file);
            if (lines.Count > 0) res.Add((name, whole, lines));
        }
        ctx.Footprint.Record(FootprintKind.Other, moduleId, $"Memory pattern scan loaded {res.Count} operator keyword list{(res.Count == 1 ? "" : "s")} from the keywords folder of the tool media (read-only).");
        return res;
    }

    // Key files go only to <output>/keys/. Returns export path and SHA-256 by key fingerprint ("unattributed" for the AES list).
    private static Dictionary<string, (string Rel, string Sha)> WriteExports(CollectionContext ctx, string moduleId, List<RecoveredKey> keys, List<KeyAgg> unattributed, string dumpRel)
    {
        var map = new Dictionary<string, (string, string)>();
        if (keys.Count == 0 && unattributed.Count == 0) return map;
        var dir = Path.Combine(ctx.OutputDirectory, "keys");
        Directory.CreateDirectory(dir);
        var written = new List<string>();
        string Put(string name, byte[] data)
        {
            var path = Path.Combine(dir, name);
            File.WriteAllBytes(path, data);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            var sha = Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();
            written.Add($"keys/{name} (SHA-256 {sha})");
            return sha;
        }
        foreach (var k in keys)
        {
            var id = k.Fingerprint[7..15];
            var (name, data) = k.ExportKind switch
            {
                "bitlocker" => ($"bitlocker-{id}.fvek", BitConverter.GetBytes((ushort)(k.KeyBits == 128 ? 0x8004 : 0x8005)).Concat(k.Material).ToArray()),
                "luks" => ($"luks-{id}.key", k.Material),
                "dmcrypt" => ($"dmcrypt-{id}.key", k.Material),
                "veracrypt" => ($"veracrypt-{id}.key", k.Material),
                "rsa" => ($"rsa-{id}.pem", Encoding.ASCII.GetBytes(RsaFinder.ToPem(k.Material))),
                _ => ("", Array.Empty<byte>()),
            };
            if (name.Length == 0) continue;
            var sha = Put(name, data);
            map[k.Fingerprint] = ("keys/" + name, sha);
            if (k.ExportKind == "veracrypt")
                Put($"veracrypt-{id}.txt", Encoding.UTF8.GetBytes(
                    "Raw AES-XTS key pair (data key then tweak key) recovered from memory.\nOpen the container read-only at the lab with dm-crypt plain mode: " +
                    $"cryptsetup open --readonly --type plain --cipher aes-xts-plain64 --key-size {k.Material.Length * 8} --key-file veracrypt-{id}.key --offset 256 --skip 256 <container> <name>\n"));
        }
        if (unattributed.Count > 0)
        {
            var text = string.Join("\n", unattributed.Select(u => $"{Convert.ToHexString(u.Key).ToLowerInvariant()}  {string.Join("; ", u.Offsets.Select(Hex))}")) + "\n";
            var sha = Put("unattributed-aes-keys.txt", Encoding.ASCII.GetBytes(text));
            map["unattributed"] = ("keys/unattributed-aes-keys.txt", sha);
        }
        ctx.Footprint.Record(FootprintKind.Other, moduleId,
            $"Key files written to the keys folder of the report output (never the target): {string.Join(", ", written)}. This report folder now holds keys that decrypt evidence. Handle it as you would the evidence itself.");
        return map;
    }
}
