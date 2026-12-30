using System.Globalization;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Keyword Hits + Hash Matching — the first analyzer module (Gateway Review #4,
/// docs/decisions/keyword-hash.md, approved 2026-07-18, Option C + YARA/pre-packaged-DB rider).
/// Streaming: findings emit as each fact is processed, with live hit counters via
/// <see cref="ProgressBroadcaster"/> (§5 #2) — this method still returns one batched list because
/// nothing downstream (<see cref="ForenSight.Core.ScanRunner"/>) yet has a per-finding callback
/// sink, but every progress increment fires in real time as the corresponding fact is matched,
/// which is what actually drives a live counter.
///
/// Zero target access by construction — the only inputs are <see cref="AnalysisContext.Facts"/>
/// (already in the ephemeral store) and local USB sidecar list/hashset/rule files (never the
/// target, never the network). Severity: keyword/regex hit -> Medium; PII -> Medium, promoted to
/// High only after Step-2 checksum validation; known-bad hash hit -> per-set default (High
/// unless overridden); YARA rule hit -> High; known-good hash hit -> suppression, no finding.
/// Critical is never emitted here (§0.3) — CriticalFde and CriticalIoc belong to their own analyzers.
/// </summary>
public sealed class KeywordHashAnalyzerModule : IAnalyzerModule
{
    internal static bool IsDeletedFileFact(Fact f) =>
        f.ModuleId == "crossplatform.deletedfiles" && f.SubArtifact.EndsWith("(Deleted)", StringComparison.Ordinal);

    public string Id => "analyzers.keywordhash";
    public string DisplayName => "Keyword Matches";

    // Bounded excerpt length for a matched value landing in a finding's Fields — a user regex
    // list can carry a greedy pattern that spans a huge chunk of a large text field; capping here
    // is the "matched excerpts are length-capped" rule from the gateway (§4 Option C).
    private const int MaxExcerptLength = 256;
    private const int MaxKeyBlock = 65536;   // characters of a private key block carried on its finding

    // Extensions a YARA residue candidate must have — bounds the tier to the file classes the
    // curated rule set actually targets (executables/scripts/archives/documents), per §4A "a
    // scannable class (bounded by extension/magic + a size cap)". Widened
    // 2026-09-29 against Velociraptor/KAPE/
    // THOR/Loki/YARA-Forge/Outrider target coverage across Windows/macOS/Linux/cross-platform —
    // see that doc for the per-extension justification table. This allowlist is now ONE of three
    // ways a file becomes a candidate (see below): extension OR an extension/content-mismatch
    // risk_indicator OR a decoded executable/container `content_type` — never extension alone.
    private static readonly HashSet<string> YaraCandidateExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        // original set
        ".exe", ".dll", ".so", ".dylib", ".scr", ".bat", ".cmd", ".ps1", ".sh",
        ".py", ".js", ".vbs", ".jar", ".zip", ".7z", ".rar",
        ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".rtf",
        // Windows code/script
        ".sys", ".ocx", ".cpl", ".drv", ".efi", ".com", ".pif", ".msi", ".msp", ".msix", ".appx",
        ".hta", ".wsf", ".wsh", ".vbe", ".jse", ".psm1", ".psd1", ".xll", ".wll", ".lnk", ".chm",
        ".reg", ".inf", ".scf", ".url",
        // Office macro/OneNote/containers
        ".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".ppam", ".xlsb", ".one",
        ".iso", ".img", ".vhd", ".vhdx", ".cab", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst",
        ".arj", ".ace", ".lzh",
        // macOS
        ".command", ".tool", ".pkg", ".mpkg", ".dmg", ".kext", ".bundle", ".plugin", ".scpt",
        ".applescript", ".workflow", ".terminal", ".webloc", ".osax",
        // Linux
        ".elf", ".bin", ".run", ".appimage", ".deb", ".rpm", ".ko", ".desktop",
        // Cross-platform scripts/web
        ".php", ".pl", ".rb", ".lua", ".jsp", ".asp", ".aspx", ".html", ".htm", ".svg",
        ".mjs", ".cjs", ".wasm", ".apk", ".dex", ".class", ".war", ".ear", ".jnlp",
    };

    private const long MaxYaraCandidateSizeBytes = 64 * 1024 * 1024;

    // Software-provenance fields: the package maintainer / installer publisher / device vendor that
    // collectors copy verbatim out of dpkg, the Uninstall registry key and USB descriptors. The
    // BUILT-IN PII engine must not mine these — they name the software's author, never the suspect.
    // Verified on a real Ubuntu 26.04 host: all 1,515 dpkg packages carry
    // "ubuntu-devel-discuss@lists.ubuntu.com" as Maintainer, so scanning this field emitted 1,515
    // Medium-severity "PII Hit" findings — one per installed package, every one the same distro
    // mailing list. That is noise that buries a genuine hit, the exact harm the gateway's
    // false-positive discipline (§10.1) exists to prevent.
    //
    // Operator-supplied keyword and regex lists still scan these fields: an investigator who
    // deliberately searches for a vendor or an address must still find it. Only the built-in
    // "find the suspect's personal data" engine is held back.
    //
    // The hash fields are exempt for a different reason: they are values FORENSIGHT ITSELF computed,
    // never anything recovered from the target, so they cannot be the suspect's data by construction.
    // They also false-positive structurally. A legacy Bitcoin address is [13] followed by 25-34 base58
    // characters, and base58 omits 0/O/I/l — so ANY 32-char lowercase MD5 that starts with '1' or '3'
    // and happens to contain no '0' matches the address shape exactly. That is ~1.7% of all MD5s.
    // Measured on a real host: carving a 6 GB memory image produced 426 hashed files and 5 Medium
    // "pii:BitcoinAddress" findings, every one of them the fact's own md5 field, every one with
    // checksumValid=False. The rate is independent of the evidence, so it scales with the number of
    // hashed files in any scan — not just memory images.
    //
    // The NTFS record identifiers are exempt for the hash fields' reason, in its purest form: they are
    // NTFS's own internal bookkeeping numbers, decoded by ForenSight out of filesystem metadata, and
    // nothing a person ever typed. A USN is literally a record's byte offset within $UsnJrnl, so the
    // journal counts monotonically through the 10-digit range where the phone-number shape lives.
    // Measured on the real Windows 11 host: 97,398 of 97,522 PII findings on a full Lab sweep — 99.87%
    // of the entire PII artifact — were the `usn` column matched as PHONE_NUMBER, values like
    // "2634504872" that are consecutive journal offsets. The MFT entry/sequence numbers beside it are
    // the same class and reach the same digit count on a volume with enough records, so they are
    // exempted here too rather than waiting for a larger disk to reproduce the defect.
    private static readonly HashSet<string> PiiExemptFields = new(StringComparer.OrdinalIgnoreCase)
    {
        "publisher", "vendor", "maintainer", "signer",
        "md5", "sha256", "sha1", "hash", "imphash", "ssdeep",
        // Memory key scan (Gateway #29): digests, fingerprints and the key row's own hex are the artifact itself, never text to judge.
        "dump_sha256", "export_sha256", "key_fingerprint", "rsa_public_fingerprint", "key_hex",
        // Fields naming a FILE FORENSIGHT ITSELF READ OR BUILT, never content recovered from it.
        // Measured on the 2026-09-13 macOS sweep: 1,527 of 1,603 PII findings were "IMEIs" carved out
        // of source_log_files, which joins the FSEvents log paths a scan consumed — and an .fseventsd
        // log is named with 16 hex digits, so any run of them that happens to be all-numeric is a
        // 15-digit IMEI shape that passes Luhn by coincidence. Exactly the `usn` failure below, in a
        // field this module builds rather than one NTFS builds. liveness_checked_at is the absolute
        // path MacSpotlightCollector constructs to stat a record, same class.
        "source_log_files", "source_file", "liveness_checked_at",
        // source_doc_sha256 is the SHA-256 ContentExtraction.StampSourceDocSha256 puts on every fact
        // sharing a path — the SAME class as the "sha256" already listed above, and it slipped purely
        // because the NAME differs. Measured on the elevated M6C sweep: 9 findings, 7 of them HIGH,
        // including a pii:BitcoinAddress on "bc1d52ac781e7c12dc3cbce1194ba87d7e" — a digest whose first
        // three characters happen to be bech32's "bc1" prefix.
        "source_doc_sha256",
        // item_id is MacSpotlightCollector's Spotlight inode number in decimal (its sole emitter,
        // verified by grep). A volume inode is a 19-digit number that frequently begins with 4, which
        // is the Visa shape — and ~17% of them pass Luhn. Measured on M6C: 78 pii:CreditCard findings,
        // 13 of them promoted to HIGH, every one an inode. Exactly the `usn`/`record_number` failure
        // below, in a field a macOS collector builds rather than one NTFS builds.
        "item_id",
        // File Activity Timeline bulk rows carry NTFS record-number ranges; a 10-digit end reads as a phone number.
        "record_number_range",
        // Prefetch bookkeeping: the .pf file name carries a hash segment, not the person.
        "pf_file",
        "usn", "first_usn", "last_usn", "record_number", "parent_record", "parent_record_number",
        "sequence_number", "parent_sequence_number",
        "mft_entry_number", "mft_sequence_number",
        "parent_mft_entry_number", "parent_mft_sequence_number",
    };

    /// <summary>Greppable read-only view of <see cref="PiiExemptFields"/> for the regression test that
    /// asserts a field is exempt AT THE ENFORCEMENT SITE. A value-shape test alone let this defect ship
    /// once already — see PiiHexGuidCryptoTests.</summary>
    internal static IReadOnlyCollection<string> PiiExemptFieldNamesForTest => PiiExemptFields;

    /// <summary>
    /// Fields whose DECLARED PURPOSE is to hold one identifier type. Finding that type there is not
    /// a discovery — it is the column doing its job, and reporting it as a PII finding is circular.
    ///
    /// Measured on a real host: the ARP table's `mac` column produced three MAC_ADDRESS "findings"
    /// (one of them the VMware NAT gateway), and the auth log's `remote` and the audit log's `addr`
    /// produced eight IP_ADDRESS findings, three of which were Docker's own bridge network.
    ///
    /// PAIRWISE, not a blanket field exemption: an EMAIL turning up in a field meant to hold an IP
    /// is exactly the anomaly worth surfacing, so only the type the field is FOR is suppressed. And
    /// the same identifier stays a finding wherever it was not expected — an IP address typed into
    /// a shell command ("ssh root@203.0.113.44") is a person's act and is still reported.
    /// </summary>
    private static readonly Dictionary<string, PiiKind> FieldDeclaredKind = new(StringComparer.OrdinalIgnoreCase)
    {
        ["mac"] = PiiKind.MacAddress,
        ["mac_address"] = PiiKind.MacAddress,
        ["hardware_address"] = PiiKind.MacAddress,
        ["bssid"] = PiiKind.MacAddress,
        ["remote"] = PiiKind.IpAddress,
        ["remote_ip"] = PiiKind.IpAddress,
        ["remote_addr"] = PiiKind.IpAddress,
        ["remote_address"] = PiiKind.IpAddress,
        ["local_address"] = PiiKind.IpAddress,
        ["addr"] = PiiKind.IpAddress,
        ["address"] = PiiKind.IpAddress,
        ["ip"] = PiiKind.IpAddress,
        ["ip_address"] = PiiKind.IpAddress,
        ["gateway"] = PiiKind.IpAddress,
        ["dns_server"] = PiiKind.IpAddress,
    };

    private static readonly System.Text.RegularExpressions.Regex TokenRegistryPath = new(
        @"[/\\]BraveWallet[/\\]\d+(?:\.\d+)+[/\\]", System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private static readonly System.Text.RegularExpressions.Regex TokenIconName = new(
        @"^[1-9A-HJ-NP-Za-km-z]{32,44}\.(?:png|svg|webp)$", System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>True for a wallet address that names a public token: any address under the browser wallet's versioned component folder, or a pathless Solana mint used as an image file name. The user's own wallet data lives outside that folder.</summary>
    private static bool IsTokenRegistryAsset(Fact fact, string fieldName, string value, PiiKind kind)
    {
        if (kind is not (PiiKind.SolanaAddress or PiiKind.EthereumAddress or PiiKind.BitcoinAddress or PiiKind.TronAddress)) return false;
        var path = SourcePath(fact);
        try
        {
            if ((path is not null && TokenRegistryPath.IsMatch(path)) || TokenRegistryPath.IsMatch(value)) return true;
            return kind == PiiKind.SolanaAddress && path is null && fieldName == "file_name" && TokenIconName.IsMatch(value);
        }
        catch (System.Text.RegularExpressions.RegexMatchTimeoutException) { return false; }
    }

    /// <summary>True when this hit is the field reporting what it exists to report.</summary>
    internal static bool IsFieldsOwnIdentifier(string fieldName, PiiKind kind) =>
        FieldDeclaredKind.TryGetValue(fieldName, out var declared) && declared == kind;

    // Phone-scan fields that ARE the record's own key (a contact's number, a call's other party): the value is the identifier, not leaked PII.
    private static readonly Dictionary<(string Sub, string Field), PiiKind[]> PhoneOwnIdentifiers = new()
    {
        [("Contacts", "phone_numbers")] = new[] { PiiKind.Phone },
        [("Contacts", "emails")] = new[] { PiiKind.Email },
        [("Call Log", "counterpart")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Call Log", "counterpart_name")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Messages", "counterpart")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Messages", "counterpart_name")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("WhatsApp Calls", "counterpart")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("WhatsApp Calls", "counterpart_name")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("WhatsApp Messages", "counterpart")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("WhatsApp Messages", "counterpart_name")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Contact Interactions", "counterpart")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Contact Interactions", "counterpart_name")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Accounts", "account_name")] = new[] { PiiKind.Phone, PiiKind.Email },
        [("Device", "phone_number")] = new[] { PiiKind.Phone },
        [("Device", "imei")] = new[] { PiiKind.Imei },
        [("Device", "serial")] = new[] { PiiKind.Imei, PiiKind.Phone },
        [("Device", "identifier")] = new[] { PiiKind.Imei, PiiKind.Phone },
    };

    // WhatsApp roster/identifier list fields hold "Name (+number)" runs: concatenated digits also read as Aadhaar/card/IMEI, so those kinds are skipped too; notice_text stays scanned.
    private static readonly PiiKind[] RosterKinds = { PiiKind.Phone, PiiKind.Email, PiiKind.IndianAadhaar, PiiKind.CreditCard, PiiKind.Imei };
    private static readonly (string Sub, string[] Fields)[] WhatsAppRosterFields =
    {
        ("WhatsApp Group Events", new[] { "counterpart", "counterpart_name", "affected_members", "involved_members", "chat_name", "name_warning" }),
        ("WhatsApp Group Summary", new[] { "current_members", "former_members", "members_joined_or_added", "members_removed", "members_left", "group_created_by", "chat_name", "name_warning" }),
        ("WhatsApp Calls", new[] { "system_counterpart", "system_counterpart_name", "participants" }),
        ("WhatsApp Messages", new[] { "system_counterpart", "system_counterpart_name", "participants", "chat_name", "name_warning" }),
        ("Messages", new[] { "system_counterpart", "system_counterpart_name", "participants", "chat_name", "name_warning" }),
    };

    static KeywordHashAnalyzerModule()
    {
        foreach (var (sub, fields) in WhatsAppRosterFields)
            foreach (var f in fields)
                PhoneOwnIdentifiers[(sub, f)] = RosterKinds;
    }

    /// <summary>True for a mobile.* fact whose matched field is the record's own identifier; message bodies never qualify.</summary>
    internal static bool IsPhoneRecordIdentifier(Fact fact, string fieldName, PiiKind kind) =>
        fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal)
        && PhoneOwnIdentifiers.TryGetValue((fact.SubArtifact, fieldName), out var kinds) && Array.IndexOf(kinds, kind) >= 0;

    private const string YaraPrepKey = "keywordhash.yaraprep";
    private const string YaraOutcomeKey = "keywordhash.yaraoutcome";

    /// <summary>Everything about the YARA tier that does not depend on the facts: rules read once, counted and hashed, then compiled.</summary>
    private sealed record YaraPrep(int RuleCount, string? RulesSha256, YaraRunner.YaraCompiled Compiled);

    // Lab only: the 5,000-rule compile is fact-independent, so it overlaps collection instead of following it.
    public void Prepare(AnalysisContext context, CancellationToken cancellationToken = default)
    {
        if (!context.LabMode || context.ScanMemo is null || context.ScratchDirectory is null)
            return;
        var binary = ResolveYaraBinary(context);
        var rules = ResolveYaraRules(context);
        if (binary is null || rules is null)
            return;
        // Lazy so a racing second Prepare cannot start a second compile; .Value starts the Task now.
        _ = context.ScanMemo.GetOrAdd(YaraPrepKey, _ => new Lazy<object>(() => Task.Run(() => PrepareYaraAsync(context, binary, rules, atScanStart: true, cancellationToken)))).Value;
    }

    private async Task<YaraPrep> PrepareYaraAsync(AnalysisContext context, string binary, string rules, bool atScanStart, CancellationToken ct)
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        _ = context.SidecarDigests?.Get(binary); // warm the binary's digest alongside the compile; disclosure reads it later
        // Read before the compile child exists, so a read failure can never orphan a running compile.
        var (ruleCount, sha) = ReadRulesOnce(rules);
        if (sha is not null)
            context.SidecarDigests?.Prime(rules, sha);
        var readSeconds = clock.Elapsed.TotalSeconds;
        var compiled = await YaraRunner.CompileAsync(binary, rules, Id, context.Footprint, ct, context.ScratchDirectory!);
        var outcome = YaraRunner.DescribeCompileFailure(binary, rules, compiled);
        context.Footprint.Record(FootprintKind.Other, Id,
            $"YARA rules were prepared in {readSeconds + compiled.Seconds:0.0} s. Rules read+hash {readSeconds:0.0}s (one read of '{Path.GetFileName(rules)}'), rules compile {compiled.Seconds:0.0}s, " +
            (outcome is not null ? "the compile did not succeed (see the YARA entries for the reason)."
                : atScanStart
                    ? "compiled at scan start, alongside collection, whether or not a candidate turns up. A 'yr' child process may appear in live process tables; its process ID is in the YARA entries above."
                    : "compiled at analysis start (no scan-start preparation was available)."));
        return new YaraPrep(ruleCount, sha, compiled);
    }

    // One read of rules.yar feeds both the rule count and the SHA-256 (the count used to be a second read, the hash a third).
    private static (int RuleCount, string? Sha256) ReadRulesOnce(string rulesPath)
    {
        try
        {
            var bytes = File.ReadAllBytes(rulesPath);
            using var reader = new StreamReader(new MemoryStream(bytes), System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return (YaraRunner.CountRulesIn(reader.ReadToEnd()), Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (0, null);
        }
    }

    public async Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        var findings = new List<Fact>();
        // Collected during the field walk, resolved against the watchlist after it — so the chain
        // label and watchlist verdict are decided once per address rather than per field visit.
        var cryptoFindings = new List<(Fact Source, string FieldName, PiiHit Hit)>();
        var phase = System.Diagnostics.Stopwatch.StartNew();
        var timings = new List<string>();
        PiiPatterns.ShapeRun? shapeRun = null;
        try
        {
            var keywordLists = KeywordListLoader.LoadKeywordLists(context, Id);
            var regexLists = KeywordListLoader.LoadRegexLists(context, Id);
            timings.Add($"lists {phase.Elapsed.TotalSeconds:0.00}s");
            phase.Restart();
            var hashMatcher = HashMatcher.Load(context, Id, out var ownsHashMatcher);
            using var hashMatcherLifetime = ownsHashMatcher ? hashMatcher : null; // shared ones are ScanRunner's to dispose
            var cryptoWatchlist = CryptoWatchlist.Load(context, Id);
            shapeRun = PiiPatterns.BeginRun();
            var knownPublic = KnownPublicValues.Load(context, Id);
            var docNoise = NoiseClassifier.DocumentPathIsNoise(context.SidecarBaseDirectory);
            SidecarPaths.DiscloseUnsupportedSeize(context.Footprint, Id, context.SidecarBaseDirectory);
            var isPhoneScan = context.Facts.Any(f => f.ModuleId.StartsWith("mobile.", StringComparison.Ordinal));
            var phoneWatch = isPhoneScan ? PhoneWatchlist.Load(context, Id) : new PhoneWatchlist();
            var stalkerware = isPhoneScan ? StalkerwareList.Load(context, Id) : new StalkerwareList();
            var phoneIndicators = isPhoneScan ? PhoneIndicators.Load(context, Id) : new PhoneIndicators();
            var phoneIndicatorHits = 0;
            var stalkerwareSkipped = 0;
            var shutdownRows = new List<Fact>();
            var phoneFactsChecked = 0;
            cryptoWatchlist.AddWallets(phoneWatch.Wallets);
            var attachmentHashes = 0;
            var attachmentHits = 0;
            var phoneWatchHits = 0;
            var stalkerwareHits = 0;
            hashMatcher.DiscloseMemoryFootprint(context.Footprint, Id); // M2(b)
            timings.Add($"hashsets+crypto {phase.Elapsed.TotalSeconds:0.00}s");

            var suppressedCount = 0;
            var deletedNotYara = 0; // deleted-file rows kept out of path-based YARA candidacy
            var yaraCandidates = new List<(string Path, string Md5OrSha256, HashAlgoKind Algo, string? Sha256)>();
            // Extension/content-mismatch files that became YARA candidates — every one of these gets
            // its own "YARA Scan Result" fact after the tier runs, so a spoofed file's row shows a
            // verdict instead of silence.
            var mismatchCandidates = new Dictionary<string, string?>();
            // Mismatch files that never became a candidate at all (size cap, no hash algorithm) —
            // still disclosed, with the specific reason, rather than silently dropped.
            var mismatchNeverCandidate = new Dictionary<string, (string? Sha256, string Reason)>();
            var versionIpv4Skipped = 0;
            var declaredKindSkipped = 0;
            var tokenRegistrySkipped = 0;
            var phoneIdentifierSkipped = new System.Collections.Concurrent.ConcurrentDictionary<(string, string), int>();
            var guidFragmentsSkipped = 0;
            var vendorAddressesSkipped = 0;
            // One finding per distinct VALUE per source artifact, carrying every place it occurred (CLAUDE.md 2c).
            var hitGroups = new Dictionary<HitKey, HitAgg>();   // keyword, regex and PII hits alike: one fact per (value, kind, list, module, sub-artifact)

            // The matching itself is pure and was most of the analysis phase run serially, so it runs in
            // parallel first; everything order-dependent (dedupe, counters, findings) stays in the serial
            // loop below, in fact order, so the output is identical to a serial run. Identical inputs
            // (two-thirds of all field values repeat) are matched once and the result reused.
            var facts = context.Facts;
            var fieldMatches = new FieldMatch[facts.Count][];
            var matchMemo = new System.Collections.Concurrent.ConcurrentDictionary<(string, string, string), FieldMatch>();
            var exemptByField = new System.Collections.Concurrent.ConcurrentDictionary<string, int>(StringComparer.Ordinal); // exempt fields with nothing else to report: counted per field, not retained
            phase.Restart();

            // One work item per non-empty (fact, field), scheduled longest value first (huge raw-XML values start early); results land by item index so assembly stays in fact/field order.
            // Chunked by fact so the work-item arrays stay bounded on a million-fact store; each chunk drains before the next starts.
            const int ChunkFacts = 20_000;
            var unmatchedValues = new System.Collections.Concurrent.ConcurrentDictionary<string, int>(StringComparer.Ordinal);
            var itemFact = new List<int>();
            var itemField = new List<string>();
            var itemValue = new List<string>();
            var noOperatorLists = keywordLists.Count == 0 && regexLists.Count == 0;
            var cpuBefore = System.Diagnostics.Process.GetCurrentProcess().TotalProcessorTime;
            var itemTotal = 0L;
            var row = new List<FieldMatch>(4);
            for (var chunkStart = 0; chunkStart < facts.Count; chunkStart += ChunkFacts)
            {
                var chunkEnd = Math.Min(chunkStart + ChunkFacts, facts.Count);
                itemFact.Clear(); itemField.Clear(); itemValue.Clear();
                for (var i = chunkStart; i < chunkEnd; i++)
                {
                    foreach (var (fieldName, value) in facts[i].Fields)
                    {
                        if (string.IsNullOrEmpty(value) || fieldName == "same_content_as")   // a copy's pointer to its first copy: that path is matched on its own row
                            continue;
                        itemFact.Add(i);
                        itemField.Add(fieldName);
                        itemValue.Add(value);
                    }
                }
                var itemCount = itemFact.Count;
                itemTotal += itemCount;
                var schedule = new int[itemCount];
                var scheduleKey = new int[itemCount];
                for (var k = 0; k < itemCount; k++)
                {
                    schedule[k] = k;
                    scheduleKey[k] = -itemValue[k].Length;
                }
                Array.Sort(scheduleKey, schedule); // unstable is fine: results land by item index
                var slots = new FieldMatch?[itemCount];
                Parallel.ForEach(
                    System.Collections.Concurrent.Partitioner.Create(schedule, System.Collections.Concurrent.EnumerablePartitionerOptions.NoBuffering),
                    new ParallelOptions { CancellationToken = cancellationToken, MaxDegreeOfParallelism = context.WorkerCap ?? -1 }, k =>
                {
                    var fieldName = itemField[k];
                    var value = itemValue[k];
                    // A bare ISO timestamp cannot hold PII (proof: PiiTimestampFastPathTests); with no operator lists nothing else can match, so skip the memo too.
                    if (noOperatorLists && !PiiExemptFields.Contains(fieldName) && IsIsoTimestamp(value))
                        return;
                    var subArtifact = facts[itemFact[k]].SubArtifact;
                    // Values over the cap are effectively unique (0 repeats measured on 223k Spotlight blobs): memoising them only costs memory.
                    try
                    {
                        slots[k] = value.Length <= MaxMemoLength
                            ? matchMemo.GetOrAdd((fieldName, subArtifact, value), key => MatchField(key.Item1, key.Item2, key.Item3, keywordLists, regexLists))
                            : MatchField(fieldName, subArtifact, value, keywordLists, regexLists);
                    }
                    catch (Exception ex) when (ex is not (OperationCanceledException or OutOfMemoryException))   // one bad value never stops the other matches
                    {
                        unmatchedValues.AddOrUpdate($"{subArtifact} / {fieldName} ({ex.GetType().Name})", 1, (_, n) => n + 1);
                    }
                });

                var itemIndex = 0;
                for (var i = chunkStart; i < chunkEnd; i++)
                {
                    row.Clear();
                    for (; itemIndex < itemCount && itemFact[itemIndex] == i; itemIndex++)
                    {
                        if (slots[itemIndex] is not { } match || match.IsEmpty)
                            continue;
                        if (match.IsExemptOnly)
                            exemptByField.AddOrUpdate(itemField[itemIndex], 1, (_, n) => n + 1);
                        else
                            row.Add(match);
                    }
                    fieldMatches[i] = row.Count == 0 ? Array.Empty<FieldMatch>() : row.ToArray();
                }
            }
            if (!unmatchedValues.IsEmpty)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword Matches: {unmatchedValues.Values.Sum():N0} values could not be checked because of an error, so a match in them would be missing. Every other value was checked. " +
                    $"By artifact type and field: {string.Join("; ", unmatchedValues.OrderByDescending(p => p.Value).Take(20).Select(p => $"{p.Key} {p.Value:N0}"))}.");
            timings.Add($"parallel match {phase.Elapsed.TotalSeconds:0.00}s wall/{(System.Diagnostics.Process.GetCurrentProcess().TotalProcessorTime - cpuBefore).TotalSeconds:0.00}s process CPU over {itemTotal:N0} values in {facts.Count:N0} artifacts, longest first per {ChunkFacts:N0}-artifact chunk");
            phase.Restart();

            for (var factIndex = 0; factIndex < facts.Count; factIndex++)
            {
                var fact = facts[factIndex];
                cancellationToken.ThrowIfCancellationRequested();
                var findingsBefore = findings.Count;
                var userFile = fieldMatches[factIndex].Length > 0 && UserFilePaths.IsUserFile(fact, docNoise);   // one path test per fact, only when it has hits
                var outsideHome = userFile && !fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) && UserFilePaths.IsOutsideHome(SourcePath(fact));   // labelled, never called a user document

                // distinct whole-word terms of each list across this record's fields: 3+ lifts the rating (docs/manual/11-findings-and-severity.md R-L3)
                var hasMatches = fieldMatches[factIndex].Length > 0;
                var coTerms = hasMatches ? new int[keywordLists.Count] : Array.Empty<int>();
                for (var l = 0; l < coTerms.Length; l++)
                    if (keywordLists[l].WholeWord)
                        coTerms[l] = fieldMatches[factIndex].SelectMany(m => m.KeywordHits[l]).Select(h => h.MatchedValue.ToLowerInvariant()).Distinct().Count();
                var where = hasMatches ? WhereKey(fact, factIndex) : "";

                // ---- keyword/regex/PII text matching over every string field this fact carries ----
                foreach (var fm in fieldMatches[factIndex])
                {
                    var (fieldName, value, keywordHits, regexHits, piiMatches, skippedHere, vendorSkippedHere, versionIpHere) = fm;
                    for (var l = 0; l < keywordLists.Count; l++)
                    {
                        var list = keywordLists[l];
                        foreach (var hit in keywordHits[l])
                            {
                                var typed = fact.SubArtifact == "Search Terms" && fieldName == "term";   // what the person typed counts as their own act
                                var r = HitRater.RateList(false, list.Severity, list.WholeWord, hit.MatchedValue, value, hit.Offset, SourcePath(fact), userFile || typed, coTerms[l], outsideHome);
                                Track(hitGroups, findings, new HitKey("keyword", hit.MatchedValue.ToLowerInvariant(), fact.ModuleId, fact.SubArtifact, list.Name),
                                    fact, where, fieldName, value, hit.Offset, hit.MatchedValue.Length, r.Severity, r.Conf,
                                    () => BuildFinding(fact, fieldName, "keyword", list.Name, hit.MatchedValue, hit.Offset, value, r.Severity, list.Seize, r.Basis, r.Confidence), out _, userFile || typed);
                            }
                    }

                    for (var l = 0; l < regexLists.Count; l++)
                    {
                        var list = regexLists[l];
                        foreach (var hit in regexHits[l])
                            {
                                var typed = userFile || (fact.SubArtifact == "Search Terms" && fieldName == "term");
                                var r = HitRater.RateList(true, list.Severity, false, hit.MatchedValue, value, hit.Offset, SourcePath(fact), typed, 0, outsideHome);
                                Track(hitGroups, findings, new HitKey("regex", hit.MatchedValue.ToLowerInvariant(), fact.ModuleId, fact.SubArtifact, list.Name),
                                    fact, where, fieldName, value, hit.Offset, hit.MatchedValue.Length, r.Severity, r.Conf,
                                    () => BuildFinding(fact, fieldName, "regex", list.Name, hit.MatchedValue, hit.Offset, value, r.Severity, list.Seize, r.Basis, r.Confidence), out _, typed);
                            }
                    }

                    if (piiMatches is null)
                    {
                        exemptByField.AddOrUpdate(fieldName, 1, (_, n) => n + 1); // counted and disclosed below, never silent
                    }
                    else
                    {
                        var piiHits = piiMatches;
                        guidFragmentsSkipped += skippedHere;
                        vendorAddressesSkipped += vendorSkippedHere;
                        versionIpv4Skipped += versionIpHere;
                        foreach (var hit in piiHits)
                        {
                            // The column doing its job, not a finding — see FieldDeclaredKind.
                            if (IsFieldsOwnIdentifier(fieldName, hit.Kind))
                            {
                                declaredKindSkipped++;
                                continue;
                            }
                            if (IsPhoneRecordIdentifier(fact, fieldName, hit.Kind))
                            {
                                phoneIdentifierSkipped.AddOrUpdate((fact.SubArtifact, fieldName), 1, (_, n) => n + 1);
                                continue;
                            }
                            if (IsTokenRegistryAsset(fact, fieldName, value, hit.Kind))
                            {
                                tokenRegistrySkipped++;
                                continue;
                            }
                            var rating = HitRater.RatePii(hit, value, fieldName, SourcePath(fact), userFile, knownPublic.Contains(hit.MatchedValue), outsideHome);
                            var (severity, basis) = (rating.Severity, rating.Basis);
                            Track(hitGroups, findings, new HitKey($"pii:{hit.Kind}", NormValue(hit.Kind, hit.MatchedValue) + KeyBody(hit, value), fact.ModuleId, fact.SubArtifact, ""),
                                fact, where, fieldName, value, hit.Offset, hit.MatchedValue.Length, severity, rating.Conf,
                                () => BuildPiiFinding(fact, fieldName, hit, value, severity, basis, rating.Confidence), out _, userFile);

                            // A detected wallet address says a wallet exists. Whether it is one we are
                            // looking for is a different question, and only a watchlist answers it.
                            if (hit.Kind is PiiKind.BitcoinAddress or PiiKind.EthereumAddress)
                                cryptoFindings.Add((fact, fieldName, hit));
                        }
                    }
                }

                // ---- phone plain checks: attachment hashes, watchlist, stalkerware (single-record signals) ----
                if (fact.ModuleId.StartsWith("mobile.", StringComparison.Ordinal))
                {
                    if (hashMatcher.HasAnySets && fact.SubArtifact is "Messages" or "WhatsApp Messages"
                        && fact.Fields.TryGetValue("attachment_sha256", out var attSha) && !string.IsNullOrEmpty(attSha))
                    {
                        foreach (var sha in attSha.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        {
                            attachmentHashes++;
                            var r = hashMatcher.Match(sha);
                            if (r.Outcome == HashMatchOutcome.Suppressed) suppressedCount++;
                            else if (r.Outcome == HashMatchOutcome.KnownBad) { attachmentHits++; findings.Add(BuildAttachmentHashFinding(fact, sha, r)); }
                        }
                    }
                    if (phoneWatch.HasScannable)
                        foreach (var m in phoneWatch.MatchFact(fact)) { phoneWatchHits++; findings.Add(phoneWatch.BuildHit(Id, fact, m)); }
                    if (stalkerware.Check(Id, fact) is { } sw)
                    {
                        if (phoneIndicators.Runnable && phoneIndicators.HasAppId(sw.Fields.GetValueOrDefault("package"))) stalkerwareSkipped++; // the STIX feed reports this package already
                        else { stalkerwareHits++; findings.Add(sw); }
                    }
                    phoneFactsChecked++;
                                        if (phoneIndicators.Runnable)
                        foreach (var ih in phoneIndicators.Check(Id, fact)) { phoneIndicatorHits++; findings.Add(ih); }
                    if (fact.SubArtifact == "Shutdown Delays") shutdownRows.Add(fact);
                }

                // ---- hash matching: known-good suppression checked before known-bad (§4A); both
                // algorithms are evaluated (A2) so a sha256 known-bad can never silently override an
                // md5 known-good (or vice versa) without the conflict surfacing. ---------------------
                if (hashMatcher.HasAnySets)
                {
                    var verdict = hashMatcher.MatchFact(fact);
                    if (verdict.Conflict)
                    {
                        findings.Add(BuildHashFinding(fact, verdict));
                    }
                    else if (verdict.Outcome == HashMatchOutcome.Suppressed)
                    {
                        suppressedCount++;
                    }
                    else if (verdict.Outcome == HashMatchOutcome.KnownBad)
                    {
                        findings.Add(BuildHashFinding(fact, verdict));
                    }
                    else if (IsDeletedFileFact(fact))
                    {
                        deletedNotYara++; // its path names an object that no longer exists; a live file there is a different object
                    }
                    else if (fact.Fields.TryGetValue("path", out var path) && !string.IsNullOrEmpty(path)
                        && !Crossplatform.MftDeletedCollector.IsOrphanPath(path)) // placeholder path, nothing to scan
                    {
                        // Unresolved residue — a YARA candidate if it's a scannable class within cap.
                        // THREE independent ways in, none of them alone: the curated extension
                        // allowlist, OR the collector already flagged an extension/content mismatch
                        // (the file the pipeline itself is most suspicious of), OR the collector
                        // decoded an executable/container header regardless of extension (catches
                        // extensionless ELF/Mach-O — the norm on macOS/Linux, per the 2026-09-29 amendment).
                        var ext = Path.GetExtension(path);
                        var isMismatch = fact.Fields.GetValueOrDefault("risk_indicator") == InertFormatFilter.MismatchRiskIndicator;
                        var hasExecutableContentType = !string.IsNullOrEmpty(fact.Fields.GetValueOrDefault("content_type"));
                        var isCandidateClass = YaraCandidateExtensions.Contains(ext) || isMismatch || hasExecutableContentType;
                        var withinSizeCap = !fact.Fields.TryGetValue("size_bytes", out var sizeText)
                            || !long.TryParse(sizeText, out var size)
                            || size <= MaxYaraCandidateSizeBytes;

                        if (verdict.Algo is not null && isCandidateClass && withinSizeCap)
                        {
                            var hashField = verdict.Algo == HashAlgoKind.Sha256 ? fact.Fields["sha256"]! : fact.Fields["md5"]!;
                            yaraCandidates.Add((path, hashField, verdict.Algo.Value, fact.Fields.GetValueOrDefault("sha256")));
                            if (isMismatch)
                                mismatchCandidates[path] = fact.Fields.GetValueOrDefault("sha256");
                        }
                        else if (isMismatch)
                        {
                            mismatchNeverCandidate[path] = (fact.Fields.GetValueOrDefault("sha256"), !withinSizeCap
                                ? $"file exceeds the {MaxYaraCandidateSizeBytes / (1024 * 1024)}MB YARA candidate size cap"
                                : "no MD5/SHA256 was available on this fact to identify the file to YARA");
                        }
                    }
                }

                // NOT context.Progress.ReportItems(1) here: this fact was already counted once, by
                // the collector that produced it. ItemsProcessed is the GUI's "ARTIFACTS" hero metric
                // (and the CLI's items= progress line) — it means "how many facts exist", not "how
                // much analysis work has been done". Re-incrementing it here for every fact this
                // analyzer re-examines (which is EVERY collected fact, since this analyzer scores the
                // whole store) used to roughly double the counter on a scan that also ran Live IoC —
                // an operator watching the live count would see it climb well past the true final
                // fact count. ReportHits below is the correct signal for analysis progress.
                var newHits = findings.Count - findingsBefore;
                if (newHits > 0)
                    context.Progress.ReportHits(newHits);
            }

            timings.Add($"serial loop {phase.Elapsed.TotalSeconds:0.00}s");
            phase.Restart();
            CoalesceHits(findings, hitGroups, CopyPathsBySha(context.Facts), context);
            FoldSeedPhrases(findings, hitGroups);

            // ---- crypto address chain labelling + sanctioned/known-bad watchlist ------------------
            // Runs whether or not a watchlist is loaded: the CHAIN label is useful on its own (an
            // analyst gets a per-chain list instead of a pile of strings), and the disclosure below
            // has to distinguish "no address was on the list" from "no list was loaded".
            var distinctAddresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var watchlistHits = 0;

            // Collectors that already KNOW a field holds wallet addresses publish them explicitly
            // (Browser Wallet Extensions' eth_addresses/sol_addresses, Wallet Contents' address).
            // Those are checked directly rather than only through PiiEngine, because PiiEngine
            // detects Bitcoin and Ethereum shapes only — a Solana or Tron address on a sanctions list
            // would otherwise be silently excluded from the check while appearing in the report.
            foreach (var fact in context.Facts)
            {
                foreach (var fieldName in ExplicitAddressFields)
                {
                    if (!fact.Fields.TryGetValue(fieldName, out var value) || string.IsNullOrEmpty(value))
                        continue;
                    foreach (var address in value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        // PiiKind here is a carrier only — ChainLabel below decides the chain from the
                        // field name and the collector's own wallet_format, never from this value.
                        cryptoFindings.Add((fact, fieldName, new PiiHit(
                            PiiKind.BitcoinAddress, address, 0, ChecksumValid: false)));
                }
            }

            // PiiEngine already found addresses in these same fields, so the explicit-field pass above
            // re-adds values it had matched. Without this, one address on the list emits two hit facts
            // and watchlistHits contradicts the "N distinct address(es) found" line beside it.
            var emitted = new HashSet<(string, string, string)>();

            foreach (var (source, fieldName, hit) in cryptoFindings)
            {
                distinctAddresses.Add(hit.MatchedValue);
                if (!emitted.Add((source.ModuleId, source.SubArtifact, hit.MatchedValue)))
                    continue;
                var match = cryptoWatchlist.Match(hit.MatchedValue);
                if (match is null)
                    continue;
                watchlistHits++;
                findings.Add(new Fact(Id, "Crypto Address Watchlist Hit", FactClassification.ThreatAnomaly,
                    new Dictionary<string, string?>
                    {
                        ["sourceModuleId"] = source.ModuleId,
                        ["sourceSubArtifact"] = source.SubArtifact,
                        ["matchKind"] = "crypto-watchlist",
                        ["listName"] = match.Value.ListName,
                        ["seize_on_match"] = match.Value.Seize ? "true" : null,
                        ["fieldName"] = fieldName,
                        ["address"] = Truncate(hit.MatchedValue),
                        ["chain"] = ChainLabel(source, fieldName, hit),
                        ["checksumValid"] = ExplicitAddressFields.Contains(fieldName)
                            ? "not checked (address published by the collector, not shape-matched here)"
                            : hit.ChecksumValid.ToString(),
                        ["sourceRecoveredFrom"] = RecoveredProvenance(source),
                        ["summary"] = source.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) ? PhoneWatchlist.Summary(source.SubArtifact, fieldName, "crypto wallet") : null,
                    },
                    match.Value.Severity));
            }

            if (distinctAddresses.Count > 0 || cryptoWatchlist.HasAnyList)
            {
                context.Footprint.Record(FootprintKind.Other, Id, !cryptoWatchlist.HasAnyList
                    ? $"Crypto watchlist: {distinctAddresses.Count} distinct wallet {(distinctAddresses.Count == 1 ? "address was" : "addresses were")} detected and labelled by chain, but no address watchlist is loaded, so none was checked against a sanctions or known-bad list. No watchlist match in this report means not checked. Place one address per line under <sidecar>/crypto-addresses/ (for example the offline OFAC SDN crypto address list) to enable the check."
                    : $"Crypto watchlist: {cryptoWatchlist.Count:N0} watchlist addresses loaded; {distinctAddresses.Count} distinct addresses found in this scan; {watchlistHits} matched. Matching is exact and offline. No address was sent to a network or blockchain service, so a match gives no balance, transaction or clustering information.");
            }

            if (isPhoneScan)
            {
                var seedRecords = findings.Count(f => f.Fields.GetValueOrDefault("matchKind") == "pii:SeedPhrase" && (f.Fields.GetValueOrDefault("sourceModuleId") ?? "").StartsWith("mobile.", StringComparison.Ordinal));
                if (seedRecords > 0)
                    context.Footprint.Record(FootprintKind.Other, Id,
                        $"Seed phrase: {seedRecords:N0} phone {(seedRecords == 1 ? "artifact contains" : "artifacts contain")} a recovery phrase. The finding and the source artifact (Messages or another field) both keep the full phrase in facts.json, case.sqlite and report.html. Handle those outputs as a secret that can move funds.");
                context.Footprint.Record(FootprintKind.Other, Id,
                    "Seed phrase coverage: only recovery phrases written as text in collected Messages, WhatsApp, Notes and similar records are checked. A phrase held inside a wallet app is not reachable: it sits in the iPhone Keychain or Secure Enclave, the Android Keystore or the app's private storage, which a phone that is not jailbroken or rooted does not release. No seed phrase found means none was found in the text collected, not that no wallet is held.");
                context.Footprint.Record(FootprintKind.Other, Id, hashMatcher.HasAnySets
                    ? $"Phone attachment hashes: {attachmentHashes:N0} message-attachment SHA-256 values checked against the loaded hashsets; {attachmentHits} known-bad."
                    : "Phone attachment hashes: not run. No hashset is loaded on the sidecar, so message attachments were not checked. No match means not checked.");
                var androidPhone = context.Facts.Any(f => f.ModuleId == "mobile.android");
                var iosPhone = context.Facts.Any(f => f.ModuleId == "mobile.ios");
                var imeiNote = phoneWatch.ImeiCount == 0 ? "" :
                    $" {phoneWatch.ImeiCount} IMEI entr{(phoneWatch.ImeiCount == 1 ? "y" : "ies")}: " +
                    (iosPhone ? "checked against the iPhone Device artifact" : "") + (iosPhone && androidPhone ? "; " : "") +
                    (androidPhone ? "not checked on Android (the Android Device artifact has no IMEI)" : "") + ".";
                context.Footprint.Record(FootprintKind.Other, Id, phoneWatch.Present
                    ? $"Phone watchlist: {phoneWatch.Count:N0} entr{(phoneWatch.Count == 1 ? "y" : "ies")} loaded ({phoneWatch.Rejected} malformed lines ignored; {phoneWatch.RejectedWallets} wallet lines rejected, as only Bitcoin and Ethereum addresses can be matched); {phoneWatchHits} phone matches. Exact, offline match; no number was looked up anywhere.{imeiNote}"
                    : phoneWatch.ReadFailed
                        ? $"Phone watchlist: not run. <sidecar>/{PhoneWatchlist.Subdir}/{PhoneWatchlist.FileName} exists but could not be read (see the earlier line). No watchlist match means not checked."
                        : $"Phone watchlist: not run. <sidecar>/{PhoneWatchlist.Subdir}/{PhoneWatchlist.FileName} is absent. No watchlist match means not checked.");
                findings.AddRange(phoneIndicators.Heuristics(Id, shutdownRows));
                context.Footprint.Record(FootprintKind.Other, Id, phoneIndicators.Summary(phoneIndicatorHits, phoneFactsChecked));
                if (phoneIndicators.Runnable) context.Footprint.Record(FootprintKind.Other, Id, phoneIndicators.Coverage());
                if (stalkerwareSkipped > 0)
                    context.Footprint.Record(FootprintKind.Other, Id, $"Stalkerware list: {stalkerwareSkipped} package matches were not reported again because a STIX indicator bundle already names the same package ID.");
                context.Footprint.Record(FootprintKind.Other, Id, stalkerware.Present
                    ? $"Stalkerware list: {stalkerware.Entries} families, {stalkerware.PackageCount:N0} package names loaded; {stalkerwareHits} installed apps matched (Android packages only; iOS bundle IDs not checked). " +
                      $"The file's {stalkerware.Certificates:N0} certificate hashes were not matched because app signing certificates are not collected."
                    : stalkerware.ReadFailed
                        ? $"Stalkerware list: not run. <sidecar>/{StalkerwareList.Subdir}/{StalkerwareList.FileName} exists but could not be read (see the earlier line). No match means not checked (Android packages only; iOS bundle IDs not checked)."
                        : $"Stalkerware list: not run. <sidecar>/{StalkerwareList.Subdir}/{StalkerwareList.FileName} (Echap ioc.yaml, supplied by the operator) is absent. No match means not checked (Android packages only; iOS bundle IDs not checked).");
            }

            foreach (var ((sub, field), n) in phoneIdentifierSkipped.OrderBy(k => k.Key))
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: the built-in personal-data engine skipped {n:N0} {(n == 1 ? "match" : "matches")} in {sub} '{field}' on a phone scan. That field holds the record's own identifier (a contact's number or e-mail, a call's other party, the device's own number). Matches inside message bodies and every other field are still reported.");

            if (declaredKindSkipped > 0)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: the built-in personal-data engine skipped {declaredKindSkipped} {(declaredKindSkipped == 1 ? "match" : "matches")} where the identifier is the type its field exists to hold, such as a MAC address in the ARP table 'mac' column or an IP address in an auth record 'remote' or audit record 'addr' field. Only the type the field is for is skipped: an e-mail address in an IP field is still reported, and an IP address typed into a shell command is reported in full.");

            context.Footprint.Record(FootprintKind.Other, Id,
                $"Keyword/Hash: the built-in personal-data engine skipped {exemptByField.Values.Sum()} software-provenance or bookkeeping field values: {(exemptByField.IsEmpty ? "none" : string.Join(", ", exemptByField.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => kv.Key + "=" + kv.Value)))}. These name the software author or vendor, or hold file-system bookkeeping numbers; matching them gives one finding per installed package or a false phone or card match per record range. Operator-supplied keyword and pattern lists still scanned these fields in full.");

            context.Footprint.Record(FootprintKind.Other, Id,
                $"Keyword/Hash: {versionIpv4Skipped:N0} IPv4-shaped values in version fields were not reported as IP addresses.");

            if (tokenRegistrySkipped > 0)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: {tokenRegistrySkipped:N0} wallet-address-shaped values in browser-wallet token registries or token icon file names were not reported.");

            if (shapeRun is { Count: > 0 })
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: {shapeRun.Count:N0} values were not reported because their shape matched a counter, version, hash suffix or encoded blob: card-length digit runs failing Luhn, unlabelled passport-shaped tokens, version-numbered names and wallet-shaped runs inside base64.");

            if (vendorAddressesSkipped > 0)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: the built-in personal-data engine skipped {vendorAddressesSkipped:N0} e-mail-shaped values that are vendor metadata: a distribution mailing list (a 'lists.' domain label) or a role mailbox (noreply, postmaster, abuse). On one Linux scan, 61 of 356 e-mail matches were of this kind, for example 'ubuntu-devel-discuss@lists.ubuntu.com' repeated 50 times from package metadata. The rule applies to what the string is, not where it was found. Vendor domains are not skipped: an address of a person at '@canonical.com' is still reported, as are extension IDs of the form '<name>@ubuntu.com' inside journald message text.");
            }

            if (guidFragmentsSkipped > 0)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: the built-in personal-data engine skipped {guidFragmentsSkipped} phone or card candidates that were parts of a GUID-shaped value (for example an event-log provider ID), in any field. Operator-supplied keyword and pattern lists still scanned these values in full.");
            }

            if (deletedNotYara > 0)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: {deletedNotYara:N0} deleted-file {(deletedNotYara == 1 ? "artifact" : "artifacts")} (crossplatform.deletedfiles, artifact types ending '(Deleted)') were not offered to YARA by path. A deleted entry's path names an object that no longer exists, so opening it would scan whatever live file now sits at that path and could change its access time. Their recovered content hashes were still matched against the hashsets above. YARA over deleted content belongs to the carving pipeline, which reads the raw surface.");

            if (suppressedCount > 0)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: known-good suppression matched {suppressedCount} fact{(suppressedCount == 1 ? "" : "s")}. No finding was raised for them; they are counted here (Known-Good Suppression).");
            }

            timings.Add($"coalesce+crypto+disclosures {phase.Elapsed.TotalSeconds:0.00}s");
            phase.Restart();

            // ---- YARA tier — Lab Mode only, unresolved residue only, sidecar-provisioned only -------
            // Lab gate (2026-08-06): YARA is full-content pattern matching over file BODIES — the
            // "heavy analysis meant to run later at HQ, not on-scene" that CLAUDE.md reserves for Lab
            // Mode, and what this gateway's own §4A means by "YARA-last, never the bottleneck".
            // Ungated it was the bottleneck: the tier switches itself on the moment a yara binary
            // appears in the sidecar, so provisioning one would have silently slowed every Live
            // Triage run. Disclosed below, never silently dropped — a Live run says why it skipped.
            if (yaraCandidates.Count > 0 && !context.LabMode)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: {yaraCandidates.Count} {(yaraCandidates.Count == 1 ? "file was" : "files were")} not scanned with YARA. The hash tiers left {(yaraCandidates.Count == 1 ? "it" : "them")} unresolved and {(yaraCandidates.Count == 1 ? "it is a YARA candidate" : "they are YARA candidates")}, but the YARA tier runs in Lab Mode only (full-content rule matching is too slow for on-scene triage), so they were not scanned. Re-run with --lab to scan them.");
            }
            else if (context.LabMode)
            {
                // Always disclosed in Lab mode, "0 candidates" included (2026-09-29 amendment) — a
                // silent skip here is exactly the shape of the bug that motivated it: "YARA found
                // nothing" and "YARA never ran" must never look the same in the footprint.
                if (yaraCandidates.Count == 0)
                {
                    context.Footprint.Record(FootprintKind.Other, Id,
                        "YARA: 0 candidate(s). No artifact left unresolved by the hash tiers matched the extension allowlist, had an extension or content mismatch, or decoded to an executable or container header. The hash and keyword and personal-data tiers still ran in full.");
                    if (context.ScanMemo is not null && context.ScanMemo.TryGetValue(YaraPrepKey, out var unusedPrep) && unusedPrep.Value is Task<YaraPrep> unusedTask)
                    {
                        // The binary ran, so its digest is disclosed like any other YARA run; the compile outcome is recorded when the compile finishes
                        // (a parked Task, so ScanRunner's drain guarantees the line exists before footprint.json is written) - analysis never waits for it.
                        var unusedBinary = ResolveYaraBinary(context);
                        var unusedRules = ResolveYaraRules(context);
                        if (unusedBinary is not null && unusedRules is not null)
                        {
                            DiscloseYaraSidecar(context, unusedBinary, unusedRules);
                            _ = context.ScanMemo.GetOrAdd(YaraOutcomeKey, _ => new Lazy<object>(() => unusedTask.ContinueWith(t =>
                            {
                                var failure = t.IsCompletedSuccessfully ? YaraRunner.DescribeCompileFailure(unusedBinary, unusedRules, t.Result.Compiled) : null;
                                context.Footprint.Record(FootprintKind.Other, Id,
                                    t.IsCompletedSuccessfully
                                        ? failure ?? "YARA: the rules were compiled at scan start, alongside collection, but no candidate needed them."
                                        : $"YARA: the scan-start rules compile did not complete ({t.Exception?.GetBaseException().GetType().Name ?? "cancelled"}). No candidate needed it.");
                            }, TaskScheduler.Default))).Value;
                        }
                    }
                }
                else
                {
                    var yaraBinary = ResolveYaraBinary(context);
                    var rulesFile = ResolveYaraRules(context);
                    var allCandidatePaths = yaraCandidates.Select(c => c.Path).Distinct().ToList();
                    var yaraLeaderOf = YaraLeaderOf(yaraCandidates);
                    var distinctCandidatePaths = allCandidatePaths.Where(p => !yaraLeaderOf.ContainsKey(p)).ToList();

                    if (context.ScratchDirectory is null && yaraBinary is not null && rulesFile is not null)
                    {
                        // No run scratch root (an in-process harness, not a scan): never fall back to the host's temp folder.
                        context.Footprint.Record(FootprintKind.Other, Id,
                            "YARA: tier skipped. No scratch folder was supplied for the compiled rules (the analyser ran outside a scan). Compiled rules are never written to the host's temp folder.");
                    }
                    else if (yaraBinary is not null && rulesFile is not null && context.ScratchDirectory is not null)
                    {
                        DiscloseYaraSidecar(context, yaraBinary, rulesFile); // M2(c)

                        // Prepared at scan start (Prepare) when this runs inside a scan; otherwise prepared now.
                        var waitClock = System.Diagnostics.Stopwatch.StartNew();
                        var prep = context.ScanMemo is not null && context.ScanMemo.TryGetValue(YaraPrepKey, out var preparing) && preparing.Value is Task<YaraPrep> started
                            ? await started
                            : await PrepareYaraAsync(context, yaraBinary, rulesFile, atScanStart: false, cancellationToken);
                        timings.Add($"YARA prep wait {waitClock.Elapsed.TotalSeconds:0.00}s");
                        var ruleCount = prep.RuleCount;
                        var rulesetSha256 = prep.RulesSha256;

                        // Every candidate is scanned — the old 200-per-run cap silently dropped #201+.
                        // ScanCompiledAsync invokes yara-x per file over the compiled rules, because its CLI takes
                        // exactly one target path, so batching argv here would be wrong (see YaraRunner).
                        var scanResult = await YaraRunner.ScanCompiledAsync(
                            yaraBinary, rulesFile, prep.Compiled, distinctCandidatePaths, Id, context.Footprint, cancellationToken, context.ScratchDirectory, useScanList: true, lanes: context.Workers);
                        var postClock = System.Diagnostics.Stopwatch.StartNew();
                        var leaderHits = scanResult.Hits.ToLookup(h => h.FilePath);
                        var allHits = scanResult.Hits.ToList();
                        var scannedPaths = new HashSet<string>(scanResult.ScannedPaths, StringComparer.Ordinal);
                        foreach (var (copyPath, leaderPath) in yaraLeaderOf)
                        {
                            if (!scanResult.ScannedPaths.Contains(leaderPath)) continue;
                            scannedPaths.Add(copyPath);
                            foreach (var h in leaderHits[leaderPath]) allHits.Add(h with { FilePath = copyPath });
                        }
                        var hitsByPath = allHits.ToLookup(h => h.FilePath);
                        var matchedPaths = new HashSet<string>(allHits.Select(h => h.FilePath));
                        foreach (var hit in allHits)
                        {
                            findings.Add(BuildYaraFinding(hit));
                            context.Progress.ReportHits(1);
                        }

                        var scannedCount = scannedPaths.Count;
                        var matchedCount = matchedPaths.Count;
                        var noMatchCount = scannedCount - matchedCount;
                        var errorCount = allCandidatePaths.Count - scannedCount;
                        context.Footprint.Record(FootprintKind.Other, Id,
                            $"YARA: {allCandidatePaths.Count} candidate(s){(yaraLeaderOf.Count == 0 ? "" : $" ({yaraLeaderOf.Count:N0} byte-identical to another candidate: scanned once through it, the verdict applied to each copy's own path)")}, {scannedCount} scanned, " +
                            $"{matchedCount} matched, {noMatchCount} scanned with no rule matched, {errorCount} " +
                            "not scanned (invocation did not complete for that file), against " +
                            $"{ruleCount} loaded {(ruleCount == 1 ? "rule" : "rules")}.");

                        // Per-file YARA verdict for every extension/content-mismatch file that became a
                        // candidate — so THAT row shows a verdict rather than silence (the motivating
                        // case: a Mach-O named invoice.jpg is the file YARA should look at most).
                        foreach (var (path, sha256) in mismatchCandidates)
                        {
                            if (matchedPaths.Contains(path))
                            {
                                var rules = string.Join(", ", hitsByPath[path].Select(h => h.RuleName).Distinct());
                                findings.Add(BuildYaraOutcomeFinding(path, sha256, $"Matched: {rules}", Severity.High, rulesetSha256));
                            }
                            else if (scannedPaths.Contains(path))
                            {
                                findings.Add(BuildYaraOutcomeFinding(path, sha256,
                                    $"Scanned — no rule matched ({ruleCount} {(ruleCount == 1 ? "rule" : "rules")})", Severity.Medium, rulesetSha256));
                            }
                            else
                            {
                                findings.Add(BuildYaraOutcomeFinding(path, sha256,
                                    "Not scanned: the YARA run did not complete for this file (see the YARA entries in the Scan Activity Log)",
                                    Severity.Medium, rulesetSha256));
                            }
                        }
                        timings.Add($"YARA post-scan {postClock.Elapsed.TotalSeconds:0.00}s");
                    }
                    else
                    {
                        context.Footprint.Record(FootprintKind.Other, Id,
                            $"Keyword/Hash: {yaraCandidates.Count} {(yaraCandidates.Count == 1 ? "file was" : "files were")} unresolved by the hash tiers and would have been YARA candidates, but no yara binary/rules were found under the sidecar 'yara/' or 'yara-rules/' folders. YARA tier skipped.");
                        // The unconditional counts line (§8.3 of the plan doc) — written even in this
                        // "binary absent" shape, so "0 scanned" always has a stated reason beside it.
                        context.Footprint.Record(FootprintKind.Other, Id,
                            $"YARA: {allCandidatePaths.Count} candidate(s), 0 scanned, 0 matched, " +
                            $"0 scanned with no rule matched, {allCandidatePaths.Count} not scanned " +
                            "(no yara binary/rules on the sidecar).");

                        foreach (var (path, sha256) in mismatchCandidates)
                            findings.Add(BuildYaraOutcomeFinding(path, sha256,
                                "Not scanned: no YARA program or rules are on the sidecar", Severity.Medium, rulesetSha256: null));
                    }
                }

                // Mismatch files that never became a candidate at all (size cap, no hash) — disclosed
                // with the specific reason rather than silently absent from every YARA-related view.
                foreach (var (path, (sha256, reason)) in mismatchNeverCandidate)
                    findings.Add(BuildYaraOutcomeFinding(path, sha256, $"Not scanned: {reason}", Severity.Medium, rulesetSha256: null));
            }

            return findings;
        }
        finally
        {
            shapeRun?.Dispose();
            // Written even when a later phase throws, so the phases that ran are still timed.
            context.Footprint.Record(FootprintKind.Other, Id, "Keyword and hash matching took this long by phase. Keyword/Hash timing: " + string.Join("; ", timings) + ".");
        }
    }

    /// <summary>Finds the sidecar yara-x CLI. "yr" is what VirusTotal's own release archives
    /// contain, so it is preferred; "yara" stays accepted for a hand-renamed binary, and the
    /// per-RID names are accepted too because the release assets are per-platform and an operator
    /// provisioning all four onto one stick has to keep them apart. Architecture is checked, not
    /// guessed: the x86_64 macOS build runs on Apple Silicon under Rosetta, so picking it when an
    /// arm64 build sits beside it would silently take the slow path.</summary>
    internal static string? ResolveYaraBinary(AnalysisContext context)
    {
        var dir = SidecarPaths.YaraBinaryDir(context);
        var arm = RuntimeInformation.ProcessArchitecture is Architecture.Arm64;
        string[] candidates =
            OperatingSystem.IsWindows() ? new[] { "yr.exe", "yara.exe" }
            : OperatingSystem.IsMacOS() ? new[] { "yr", "yara", arm ? "yara-macOS-arm64" : "yara-macOS-x86_64" }
            : new[] { "yr", "yara", arm ? "yara-linux-aarch64" : "yara-linux-x86_64" };

        foreach (var name in candidates)
        {
            var path = Path.Combine(dir, name);
            if (File.Exists(path))
                return path;
        }
        return null;
    }

    private static string? ResolveYaraRules(AnalysisContext context)
    {
        var dir = SidecarPaths.YaraRulesDir(context);
        var compiled = Path.Combine(dir, "rules.yar");
        return File.Exists(compiled) ? compiled : null;
    }

    // M2(c) — the binary/rules-present disclosure path was latent (nothing called it since no
    // real yara sidecar exists in this repo yet) but must be wired for when one does: chain-of-
    // custody reproducibility needs the exact rules/binary version that ran, not just that "a"
    // YARA tier ran (gateway §0.2/§5 #3 "every loaded file's name + SHA-256 -> footprint log").
    // Instance method (not static) so it can use Id, same as the BuildXFinding helpers below.
    private void DiscloseYaraSidecar(AnalysisContext context, string yaraBinaryPath, string rulesPath)
    {
        SidecarPaths.DisclosureLoad(context, Id, "YARA binary", yaraBinaryPath, entryCount: 1);
        SidecarPaths.DisclosureLoad(context, Id, "YARA rules file", rulesPath, entryCount: 1);
    }

    private static string? RecoveredProvenance(Fact source) =>
        source.Fields.TryGetValue("recovered_from", out var from) && from is not null
            ? $"{from} — from a recovered deleted record; its columns and identity are reconstructed."
            : null;

    private Fact BuildFinding(Fact source, string fieldName, string matchKind, string listName, string matchedValue, int offset, string sourceText, Severity severity, bool seize, string basis, string confidence) =>
        new(Id, matchKind == "keyword" ? "Keyword Hit" : "Regex Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = matchKind,
                ["listName"] = listName,
                ["path"] = SourcePath(source),
                ["fieldName"] = fieldName,
                ["matchedValue"] = Truncate(matchedValue),
                ["offset"] = offset >= 0 ? offset.ToString(CultureInfo.InvariantCulture) : null,
                ["contextSnippet"] = ContextSnippet(sourceText, offset, matchedValue.Length),
                ["sourceRecoveredFrom"] = RecoveredProvenance(source),
                ["seize_on_match"] = seize ? "true" : null,
                ["severity_basis"] = basis,
                ["confidence"] = confidence,
            },
            severity);

    /// <summary>Fields a collector publishes knowing they hold wallet addresses, semicolon-joined.</summary>
    private static readonly string[] ExplicitAddressFields = { "eth_addresses", "sol_addresses", "address" };

    /// <summary>Chain for a watchlist hit. A collector that named the field after its chain is
    /// more authoritative than inferring from the address form.</summary>
    private static string ChainLabel(Fact source, string fieldName, PiiHit hit) => fieldName switch
    {
        "sol_addresses" => "Solana",
        "eth_addresses" => "Ethereum / EVM-compatible",
        // The generic "address" field is emitted by WalletFileParser for several wallet formats.
        // Its sibling wallet_format states the chain authoritatively; inferring from the address
        // shape instead reported every Ethereum keystore address as Bitcoin.
        "address" => source.Fields.GetValueOrDefault("wallet_format") switch
        {
            "ethereum_keystore" => "Ethereum / EVM-compatible",
            { } format when format.Length > 0 => $"declared by collector as '{format}'",
            _ => "unknown (declared by collector, not derived from the address)",
        },
        _ => CryptoWatchlist.ChainOf(hit.Kind, hit.MatchedValue),
    };

    /// <summary>One matched value in one source artifact: the same normalised value, kind, list, module and sub-artifact, wherever it was seen (a file, a pathless record, any field). Two hits sharing this are one finding seen several times (CLAUDE.md 2c); every place stays on it.</summary>
    private readonly record struct HitKey(string Kind, string Value, string ModuleId, string SubArtifact, string List);

    /// <summary>One place a value was seen: a file content (sha: key), a path, or a pathless record (fact:i).</summary>
    private sealed class Place
    {
        public string? Path, Record;
        public int N;
        public Severity Sev;
        public readonly SortedSet<int> Pages = new();
        public readonly List<(string At, string Field, int Offset, int Page, Severity Sev, string? Snippet)> Occ = new();
    }

    private sealed class HitAgg
    {
        public int Index, Count;
        public Severity Sev;
        public HitConf Conf;
        public Fact? Source;   // the fact the headline occurrence came from
        public string? Shown, ShownWhere;   // path and place of the occurrence the surviving finding was built from
        public readonly List<string> Paths = new();   // every distinct path, in order, uncapped
        public readonly HashSet<string> Seen = new(StringComparer.Ordinal);
        public readonly Dictionary<string, Place> Places = new(StringComparer.Ordinal);
        public readonly List<string> Scored = new();   // paths whose own occurrence was Medium+ (feeds the noise rescue)
        public readonly HashSet<string> ScoredSet = new(StringComparer.Ordinal);
        public bool User;   // the headline occurrence was the person's own file or typed term
        public bool HeadText;   // the headline occurrence was in the document's text, not its file name
        public string? UserTextPath;   // first user file whose own text held the value (the verdict reads this, not the headline)
        public readonly Dictionary<string, Severity> PathSev = new(StringComparer.Ordinal);   // strongest severity per path
    }

    private const int MaxOccurrences = 25;   // per place

    // A record with neither content hash nor path is its own place, so pathless rows (search terms) never pool scan-wide.
    private static string WhereKey(Fact f, int factIndex) =>
        f.Fields.TryGetValue("source_doc_sha256", out var sha) && !string.IsNullOrEmpty(sha) ? "sha:" + sha : SourcePath(f) ?? "fact:" + factIndex.ToString(CultureInfo.InvariantCulture);

    // The id a pathless record is named by in the report ("item_id 189312980"); null when it has none.
    private static string? RecordRef(Fact f)
    {
        foreach (var k in new[] { "record_id", "item_id", "url" })
            if (f.Fields.TryGetValue(k, out var v) && !string.IsNullOrEmpty(v)) return $"{k} {v}";
        return null;
    }

    private static string NormValue(PiiKind kind, string v) => kind switch
    {
        PiiKind.Email or PiiKind.UpiId => v.ToLowerInvariant(),
        PiiKind.Phone or PiiKind.CreditCard or PiiKind.IndianAadhaar or PiiKind.Imei or PiiKind.SimIccid => new string(v.Where(char.IsDigit).ToArray()),
        PiiKind.Iban => new string(v.Where(c => !char.IsWhiteSpace(c)).ToArray()).ToUpperInvariant(),
        _ => v,   // wallet addresses and keys are case-significant
    };

    /// <summary>1-based PDF page of an offset in extracted text_content (ContentExtraction puts a form feed before each page); 0 when unknown.</summary>
    private static int PageOf(Fact f, string fieldName, string text, int offset)
    {
        if (fieldName != "text_content" || offset < 0 || f.Fields.GetValueOrDefault("format") != "pdf") return 0;
        var n = 0; var end = Math.Min(offset, text.Length);
        for (var i = text.IndexOf('\f'); i >= 0 && i < end; i = text.IndexOf('\f', i + 1)) n++;
        return n;
    }

    /// <summary>Record one occurrence. The first makes the finding; a later one is counted in its place, and replaces the headline only when stronger (severity, then confidence, then a user file over a non-user one); the group's severity is its strongest occurrence, never a sum.</summary>
    private static HitAgg Track(Dictionary<HitKey, HitAgg> groups, List<Fact> findings, HitKey key, Fact src, string where, string fieldName, string text,
        int offset, int length, Severity sev, HitConf conf, Func<Fact> build, out bool first, bool user = false)
    {
        var path = SourcePath(src);
        first = !groups.TryGetValue(key, out var g);
        if (first)
        {
            groups[key] = g = new HitAgg { Source = src, Index = findings.Count, Sev = sev, Conf = conf, Shown = path, ShownWhere = where, User = user, HeadText = fieldName == "text_content" };
            findings.Add(build());
        }
        else if (sev > g.Sev || (sev == g.Sev && (conf > g.Conf || (conf == g.Conf && ((user && !g.User) || (user == g.User && fieldName == "text_content" && !g.HeadText))))))
        {
            g.Sev = sev; g.Conf = conf; g.Source = src; g.Shown = path; g.ShownWhere = where; g.User = user; g.HeadText = fieldName == "text_content";
            findings[g.Index] = build();
        }
        if (path is not null)
        {
            if (g.Seen.Add(path)) g.Paths.Add(path);
            if (sev >= Severity.Medium && g.ScoredSet.Add(path)) g.Scored.Add(path);
            if (!g.PathSev.TryGetValue(path, out var ps) || sev > ps) g.PathSev[path] = sev;
            if (user && g.UserTextPath is null && fieldName == "text_content" && src.SubArtifact is "Document Content" or "Phone Documents") g.UserTextPath = path;
        }
        if (!g.Places.TryGetValue(where, out var place))
            g.Places[where] = place = new Place { Path = path, Record = path is null ? RecordRef(src) : null };
        else if (path is not null && path != place.Path) return g;   // a byte-identical copy elsewhere: its path is listed, its occurrences are the same ones
        g.Count++; place.N++;
        if (sev > place.Sev) place.Sev = sev;
        var page = PageOf(src, fieldName, text, offset);
        if (page > 0) place.Pages.Add(page);
        if (place.N <= MaxOccurrences) place.Occ.Add((path ?? place.Record ?? "record", fieldName, offset, page, sev, ContextSnippet(text, offset, length)));
        return g;
    }

    /// <summary>Copy path -> first path of the same SHA-256 (byte-identical, so one YARA verdict serves both); MD5-only candidates are never folded, MD5 collides.</summary>
    internal static Dictionary<string, string> YaraLeaderOf(IEnumerable<(string Path, string Md5OrSha256, HashAlgoKind Algo, string? Sha256)> candidates)
    {
        var leaderOf = new Dictionary<string, string>(StringComparer.Ordinal);
        var first = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var c in candidates)
            if (JoinKeys.Sha256(c.Sha256) is { } sha && !first.TryAdd(sha, c.Path) && first[sha] != c.Path)
                leaderOf[c.Path] = first[sha];
        return leaderOf;
    }

    /// <summary>SHA-256 -> paths of the byte-identical copies Content Extraction did not re-read (its light rows), in fact order.</summary>
    private static Dictionary<string, List<string>> CopyPathsBySha(IReadOnlyList<Fact> facts)
    {
        var map = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var f in facts)
        {
            if (f.SubArtifact is not ("Document Content" or "Phone Documents") || !f.Fields.ContainsKey("same_content_as")) continue;
            if (f.Fields.GetValueOrDefault("source_doc_sha256") is not { Length: > 0 } sha || SourcePath(f) is not { } path) continue;
            if (!map.TryGetValue(sha, out var list)) map[sha] = list = new List<string>();
            list.Add(path);
        }
        return map;
    }

    /// <summary>Compact page list: 1,2,3,7 becomes "1–3, 7".</summary>
    internal static string CompactPages(IEnumerable<int> pages)
    {
        var parts = new List<string>(); int? a = null, b = null;
        void Flush() { if (a is { } x) parts.Add(x == b ? $"{x}" : $"{x}–{b}"); }
        foreach (var p in pages) { if (b is { } y && p == y + 1) b = p; else { Flush(); a = b = p; } }
        Flush();
        return string.Join(", ", parts);
    }

    /// <summary>Stamp each aggregated hit with occurrenceCount, pages, firstPage, occurrences (JSON, one entry per place, the first 25 per place), pathCount, alsoFoundAt (every other path, uncapped), scoredAt, recordCount and records, then disclose the collapse.
    ///
    /// Why: one value recurring (an email on 40 photos, a number in 382 Spotlight records, the same document saved in three folders) used to be one row per file, record and field, and hits are cap-exempt so nothing downstream could trim them.
    /// Nothing is dismissed: every place the value was seen stays on the one finding, and the strongest occurrence sets the severity.
    /// occurrenceCount is left off a hit that occurred once, so its presence always means "this repeated".</summary>
    private void CoalesceHits(List<Fact> findings, Dictionary<HitKey, HitAgg> groups, Dictionary<string, List<string>> copyPaths, AnalysisContext context)
    {
        var collapsed = 0; var copies = 0;
        foreach (var (key, g) in groups)
        {
            // Content Extraction reads one file per content: its copies carry no text, so a hit in that text is also a hit at each copy's path.
            if (key.SubArtifact is "Document Content" or "Phone Documents")
                foreach (var (where, place) in g.Places)
                    if (where.StartsWith("sha:", StringComparison.Ordinal) && copyPaths.TryGetValue(where[4..], out var copyList))
                        foreach (var copyPath in copyList)
                        {
                            if (g.Seen.Add(copyPath)) g.Paths.Add(copyPath);
                            if (place.Sev >= Severity.Medium && g.ScoredSet.Add(copyPath)) g.Scored.Add(copyPath);
                            if (!g.PathSev.TryGetValue(copyPath, out var cs) || place.Sev > cs) g.PathSev[copyPath] = place.Sev;
                        }
            var others = g.Paths.Where(p => p != g.Shown).ToList();
            var records = g.Places.Values.Where(p => p.Path is null).ToList();
            if (g.Count <= 1 && others.Count == 0 && g.UserTextPath is null && (g.ShownWhere is null || g.Places[g.ShownWhere].Pages.Count == 0)) continue;
            collapsed += g.Count - 1; copies += others.Count;
            var fields = new Dictionary<string, string?>(findings[g.Index].Fields);
            if (g.Count > 1) fields["occurrenceCount"] = g.Count.ToString(CultureInfo.InvariantCulture);
            if (g.Places[g.ShownWhere!].Pages is { Count: > 0 } pages) { fields["pages"] = CompactPages(pages); fields["firstPage"] = pages.Min.ToString(CultureInfo.InvariantCulture); }
            if (g.Count > 1)
                fields["occurrences"] = System.Text.Json.JsonSerializer.Serialize(g.Places.Values.SelectMany(pl => pl.Occ).Select(o => new { at = o.At, field = o.Field, offset = o.Offset, page = o.Page > 0 ? o.Page : (int?)null, sev = o.Sev.ToString(), snippet = o.Snippet }));
            if (others.Count > 0)
            {
                fields["pathCount"] = g.Seen.Count.ToString(CultureInfo.InvariantCulture);
                fields["alsoFoundAt"] = string.Join("; ", others);
                fields["alsoFoundSev"] = string.Join(",", others.Select(p => g.PathSev.GetValueOrDefault(p, Severity.Low)));   // parallel to alsoFoundAt: each path's own strongest severity
            }
            if (g.UserTextPath is not null) fields["userTextPath"] = g.UserTextPath;
            if (g.Scored.Where(p => p != g.Shown).ToList() is { Count: > 0 } scored) fields["scoredAt"] = string.Join("; ", scored);
            if (records.Count > 0)
            {
                fields["recordCount"] = records.Count.ToString(CultureInfo.InvariantCulture);
                if (records.Where(r => r.Record is not null).Select(r => r.Record!).ToList() is { Count: > 0 } ids) fields["records"] = string.Join("; ", ids);
            }
            findings[g.Index] = findings[g.Index] with { Fields = fields };
        }

        if (collapsed > 0 || copies > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Keyword, Regex and PII hits: {groups.Count:N0} finding{(groups.Count == 1 ? "" : "s")} reported, one per distinct value per artifact — {collapsed + groups.Count:N0} occurrence(s) across {groups.Values.Sum(g => g.Places.Count):N0} place(s) are carried on them as 'occurrenceCount' (with pages and the first {MaxOccurrences} occurrences per place as 'occurrences'), every file in 'alsoFoundAt' ({copies:N0} other path{(copies == 1 ? "" : "s")}, uncapped) and every pathless record in 'recordCount'/'records'. " +
                "Every place a value was seen is listed on its one finding, and the strongest occurrence sets the severity.");
    }

    private static readonly string[] SeedTimeFields = { "timestamp_utc", "modified_utc", "created_utc", "sent_utc", "date_utc" };

    /// <summary>Every private key file starts with the same header line, so the body after it tells two keys apart; empty for any other kind.</summary>
    internal static string KeyBody(PiiHit hit, string text)
    {
        var from = hit.Offset + hit.MatchedValue.Length;
        return hit.Kind == PiiKind.PrivateKeyBlock && hit.Offset >= 0 && from < text.Length ? text.Substring(from, Math.Min(400, text.Length - from)) : "";
    }

    /// <summary>The complete value where matchedValue holds only part of it: a private key from its header to its END line, or a value past the excerpt limit; null otherwise.</summary>
    internal static string? FullValue(PiiHit hit, string text)
    {
        if (hit.Kind != PiiKind.PrivateKeyBlock) return hit.MatchedValue.Length > MaxExcerptLength ? hit.MatchedValue : null;
        if (hit.Offset < 0) return null;
        var body = hit.Offset + hit.MatchedValue.Length;
        var end = body < text.Length ? text.IndexOf("-----END ", body, Math.Min(MaxKeyBlock, text.Length - body), StringComparison.Ordinal) : -1;
        if (end <= body) return null;
        var close = text.IndexOf("-----", end + 9, Math.Min(64, text.Length - end - 9), StringComparison.Ordinal);
        return text[hit.Offset..(close < 0 ? end : close + 5)];
    }

    /// <summary>Folds every checksum-valid seed-phrase hit into one "Seed Phrases" row per distinct phrase across the scan (replacing its per-artifact PII Hits, so nothing counts twice); every place is on alsoFoundAt.</summary>
    private static void FoldSeedPhrases(List<Fact> findings, Dictionary<HitKey, HitAgg> groups)
    {
        var byPhrase = groups.Where(kv => kv.Key.Kind == "pii:SeedPhrase" && findings[kv.Value.Index].Fields.GetValueOrDefault("checksumValid") == "True")
            .GroupBy(kv => string.Join(' ', kv.Key.Value.Split(MnemonicWhitespace, StringSplitOptions.RemoveEmptyEntries).Select(w => w.Trim(',', ';', '.', '"', '\'').ToLowerInvariant()))).ToList();
        if (byPhrase.Count == 0) return;
        var drop = new HashSet<int>();
        var rows = new List<Fact>();
        foreach (var grp in byPhrase)
        {
            var head = grp.OrderByDescending(kv => kv.Value.Sev).ThenBy(kv => kv.Value.Index).First();
            var places = new List<string>();
            foreach (var (key, g) in grp)
            {
                drop.Add(g.Index);
                foreach (var pl in g.Places.Values)
                {
                    var at = pl.Path ?? $"{key.SubArtifact} {pl.Record}".TrimEnd();
                    var label = pl.Path is null ? at : $"{at} ({key.SubArtifact})";
                    if (!places.Contains(label)) places.Add(label);
                }
                foreach (var path in g.Paths)
                    if (!places.Any(x => x.StartsWith(path, StringComparison.Ordinal))) places.Add($"{path} ({key.SubArtifact})");
            }
            var src = head.Value.Source!;
            var f = new Dictionary<string, string?>(findings[head.Value.Index].Fields)
            {
                ["phraseId"] = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(grp.Key)))[..16].ToLowerInvariant(),
                ["wordCount"] = grp.Key.Split(' ').Length.ToString(CultureInfo.InvariantCulture),
                ["occurrenceCount"] = grp.Sum(kv => kv.Value.Count).ToString(CultureInfo.InvariantCulture),
                ["locationCount"] = places.Count.ToString(CultureInfo.InvariantCulture),
                ["sourceApp"] = src.SubArtifact switch { "WhatsApp Messages" => "WhatsApp", "Notes" => "Notes", "Messages" => "Messages", "Memory Pattern Hits" => "RAM capture", var other => other },
                ["timestamp_utc"] = SeedTimeFields.Select(k => src.Fields.GetValueOrDefault(k)).FirstOrDefault(v => !string.IsNullOrEmpty(v)),
                ["alsoFoundAt"] = places.Count > 1 ? string.Join("; ", places.Skip(1)) : null,
                ["pathCount"] = null, ["alsoFoundSev"] = null, ["occurrences"] = null, ["records"] = null, ["recordCount"] = null,
                ["summary"] = "A recovery phrase that passes the BIP-39 checksum. The full phrase is shown.",
            };
            rows.Add(new Fact(findings[head.Value.Index].ModuleId, "Seed Phrases", FactClassification.ThreatAnomaly, f, grp.Max(kv => kv.Value.Sev)));
        }
        foreach (var i in drop.OrderDescending()) findings.RemoveAt(i);
        findings.AddRange(rows);
    }

    private static readonly char[] MnemonicWhitespace = { ' ', '\t', '\r', '\n' };

    // Every PII value, seed phrases included, is shown in full — the tool surfaces what it collects.
    private Fact BuildPiiFinding(Fact source, string fieldName, PiiHit hit, string sourceText, Severity severity, string basis, string confidence) =>
        BuildPiiFindingCore(source, fieldName, hit, sourceText, severity, basis, confidence);

    private Fact BuildPiiFindingCore(Fact source, string fieldName, PiiHit hit, string sourceText, Severity severity, string basis, string confidence) =>
        new(Id, "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                // Column order is what an examiner reads: WHERE it was found, WHAT kind of identifier
                // it is, and the value itself right beside its type — reading "Email" and then
                // hunting five columns right for the address is a needless eye-jump.
                ["path"] = SourcePath(source),
                ["entityType"] = PiiEngine.PresidioEntityName(hit.Kind),
                ["matchedValue"] = Truncate(hit.MatchedValue),
                ["fullValue"] = FullValue(hit, sourceText),
                ["matchKind"] = $"pii:{hit.Kind}",
                ["fieldName"] = fieldName,
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["offset"] = hit.Offset >= 0 ? hit.Offset.ToString(CultureInfo.InvariantCulture) : null,
                ["matchLength"] = hit.MatchedValue.Length.ToString(CultureInfo.InvariantCulture), // the report re-marks offset..offset+length in the source text
                ["record_id"] = source.ModuleId.StartsWith("mobile.", StringComparison.Ordinal) ? source.Fields.GetValueOrDefault("record_id") : null,
                ["contextSnippet"] = ContextSnippet(sourceText, hit.Offset, hit.MatchedValue.Length),
                ["checksumValid"] = hit.ChecksumValid.ToString(),
                ["severity_basis"] = basis,
                ["confidence"] = confidence,
                ["confidenceTier"] = ConfidenceTier(hit, sourceText),
                ["sourceRecoveredFrom"] = RecoveredProvenance(source),
                // A 12-digit run failing Verhoeff is almost never an Aadhaar — measured on a real
                // sweep, 643 of 768 hits failed it, mostly timestamps and id fragments inside URLs.
                // Classified, never dropped: OCR can mangle a real number's check digit, so the row
                // stays in facts.json and sits one click away behind the report's noise toggle.
                [NoiseClassifier.NoiseClassField] = PiiNoise(hit, sourceText) is null ? null : NoiseClassifier.ClassSystemNoise,
                [NoiseClassifier.NoiseReasonField] = PiiNoise(hit, sourceText),
            },
            severity);

    private static string? PiiNoise(PiiHit hit, string sourceText) =>
        FailingAadhaar(hit) ? "Aadhaar check digit (Verhoeff) failed — the shape matched but the number is not valid" : HitRater.NoiseReason(hit, sourceText);

    /// <summary>An Aadhaar-shaped hit whose checksum does not validate.</summary>
    private static bool FailingAadhaar(PiiHit hit) =>
        hit.Kind == PiiKind.IndianAadhaar && !hit.ChecksumValid;

    private Fact BuildHashFinding(Fact source, HashVerdict verdict) => BuildHashFinding(AnalyzerId, source, verdict);

    private const string AnalyzerId = "analyzers.keywordhash";

    /// <summary>
    /// Hash Collected Files: matches digests taken after analysis against an already-loaded known-bad set. One finding per distinct file, read from
    /// <paramref name="files"/> (path read, both digests, the first artifact naming it, how many name it). A set that was not loaded is never loaded here.
    /// </summary>
    internal static List<Fact> MatchLateDigests(HashMatcher matcher, IEnumerable<(string Path, string Md5, string Sha256, Fact First, int NamedBy)> files)
    {
        var findings = new List<Fact>();
        foreach (var (path, md5, sha, first, namedBy) in files)
        {
            var probe = new Fact(first.ModuleId, first.SubArtifact, FactClassification.SystemContextMetric,
                new Dictionary<string, string?> { ["path"] = path, ["md5"] = md5, ["sha256"] = sha });
            var verdict = matcher.MatchFact(probe);
            if (!verdict.Conflict && verdict.Outcome != HashMatchOutcome.KnownBad)
                continue;
            var finding = BuildHashFinding(AnalyzerId, probe, verdict);
            var fields = new Dictionary<string, string?>(finding.Fields) { ["named_by_count"] = namedBy.ToString(), ["found_by"] = "Hash Collected Files" };
            findings.Add(finding with { Fields = fields });
        }
        return findings;
    }

    internal static Fact BuildHashFinding(string id, Fact source, HashVerdict verdict) =>
        new(id, verdict.Conflict ? "Hash Match (Conflict)" : "Hash Match", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = verdict.Conflict ? "hash-conflict" : "hash",
                ["listOrSet"] = verdict.SetName,
                ["path"] = source.Fields.GetValueOrDefault("path"),
                ["md5"] = source.Fields.GetValueOrDefault("md5"),
                ["sha256"] = source.Fields.GetValueOrDefault("sha256"),
                ["conflictNote"] = verdict.Note,
                ["seize_on_match"] = verdict.Seize ? "true" : null,
            },
            verdict.Severity ?? Severity.High);

    private Fact BuildAttachmentHashFinding(Fact source, string sha256, HashMatchResult r) =>
        new(Id, "Hash Match", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = "hash",
                ["listOrSet"] = r.SetName,
                ["seize_on_match"] = r.Seize ? "true" : null,
                ["sha256"] = sha256,
                ["record_id"] = source.Fields.GetValueOrDefault("record_id"),
                ["direction"] = source.Fields.GetValueOrDefault("direction"),
                ["counterpart"] = source.Fields.GetValueOrDefault("counterpart"),
                ["timestamp_utc"] = source.Fields.GetValueOrDefault("timestamp_utc"),
                ["summary"] = "A message attachment matches a known-bad hash",
            },
            r.Severity ?? Severity.High);

    private Fact BuildYaraFinding(YaraHit hit)
    {
        var fields = new Dictionary<string, string?>
        {
            ["matchKind"] = "yara",
            ["ruleName"] = hit.RuleName,
            ["path"] = hit.FilePath,
        };
        foreach (var (k, v) in hit.Meta)
            fields[$"meta.{k}"] = v;

        return new Fact(Id, "YARA Hit", FactClassification.ThreatAnomaly, fields, Severity.High);
    }

    /// <summary>
    /// One extension/content-mismatch file's YARA verdict — Matched/Scanned-no-match/Not-scanned —
    /// so its row carries a stated outcome instead of the mismatch sitting unexplained.
    /// Severity: a spoofed
    /// executable is already an anomaly by construction (the name lies about the content), so even
    /// an unconfirmed/no-match verdict stays Medium rather than dropping to nothing; a confirmed
    /// YARA rule match promotes to High, matching the plain "YARA Hit" finding's own severity — not
    /// a new promotion rule, the same content-match confirmation this analyzer already treats as
    /// High everywhere else.
    /// </summary>
    private Fact BuildYaraOutcomeFinding(string path, string? sha256, string outcome, Severity severity, string? rulesetSha256) =>
        new(Id, "YARA Scan Result", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["path"] = path,
                ["sha256"] = sha256,
                ["yara_outcome"] = outcome,
                ["ruleset_sha256"] = rulesetSha256,
            },
            severity);

    // Label words that legitimately sit beside each identifier type in a real document. Presence of
    // one inside the context window is the third confidence factor, mirroring Microsoft Purview's
    // published pattern / pattern+checksum / pattern+checksum+keyword model.
    internal static readonly Dictionary<PiiKind, string[]> ProximityKeywords = new()
    {
        [PiiKind.IndianAadhaar] = new[] { "aadhaar", "aadhar", "uidai", "uid", "आधार" },
        [PiiKind.CreditCard] = new[] { "card", "credit", "debit", "visa", "mastercard", "cvv", "expiry" },
        [PiiKind.UpiId] = new[] { "upi", "vpa", "paytm", "gpay", "phonepe" },
        [PiiKind.BitcoinAddress] = new[] { "btc", "bitcoin", "wallet", "address" },
        [PiiKind.EthereumAddress] = new[] { "eth", "ethereum", "wallet", "address" },
        [PiiKind.Phone] = new[] { "phone", "mobile", "contact", "tel", "whatsapp" },
        [PiiKind.Email] = new[] { "email", "e-mail", "mail" },
        [PiiKind.IndianPan] = new[] { "pan", "income tax", "permanent account" },
        [PiiKind.Ifsc] = new[] { "ifsc", "branch", "bank", "neft", "rtgs" },
        [PiiKind.BankAccount] = new[] { "account", "a/c", "bank", "beneficiary" },
        [PiiKind.Iban] = new[] { "iban", "beneficiary", "wire", "bank" },
        [PiiKind.SwiftBic] = new[] { "swift", "bic", "wire", "correspondent" },
        [PiiKind.Cvv] = new[] { "cvv", "card", "expiry", "security code" },
        [PiiKind.Passport] = new[] { "passport", "issued", "expiry", "nationality" },
        [PiiKind.SolanaAddress] = new[] { "sol", "solana", "wallet", "address", "phantom" },
        [PiiKind.TronAddress] = new[] { "trx", "tron", "wallet", "address", "usdt" },
        [PiiKind.MoneroAddress] = new[] { "xmr", "monero", "wallet", "address" },
        [PiiKind.SeedPhrase] = new[] { "seed", "mnemonic", "recovery", "backup", "phrase" },
        [PiiKind.Imei] = new[] { "imei", "device", "handset", "meid" },
        [PiiKind.SimIccid] = new[] { "iccid", "sim", "operator", "msisdn" },
        [PiiKind.Gstin] = new[] { "gst", "gstin", "invoice", "tax" },
        [PiiKind.GpsCoordinates] = new[] { "lat", "lon", "coordinates", "location", "gps" },
        [PiiKind.OnionAddress] = new[] { "tor", "onion", "hidden service", "darknet" },
        [PiiKind.TelegramHandle] = new[] { "telegram", "channel", "group", "join" },
    };

    /// <summary>
    /// How much this match is worth believing, as three published factors: the pattern matched, a
    /// checksum confirmed it, and a label word sits next to it. PURELY INFORMATIONAL (user-locked
    /// Q3) — it is a badge, never a filter. A low tier NEVER suppresses a finding, because a silent
    /// confidence-based drop is the forensic-completeness risk Gateway #4 ("counted, never silently
    /// dropped") and Gateway #19 both already rejected. OCR misreads a digit often enough that a
    /// failing checksum is frequently a real identifier, not a false one.
    /// </summary>
    private static string ConfidenceTier(PiiHit hit, string sourceText)
    {
        var nearby = HasProximityContext(hit, sourceText);
        return (hit.ChecksumValid, nearby) switch
        {
            (true, true) => "pattern+checksum+context",
            (true, false) => "pattern+checksum",
            (false, true) => "pattern+context",
            (false, false) => "pattern",
        };
    }

    // Hoisted out of ConfidenceTier so the severity decision below can reuse the same keyword-window
    // check instead of re-scanning for label words a second time.
    private static bool HasProximityContext(PiiHit hit, string sourceText)
    {
        if (!ProximityKeywords.TryGetValue(hit.Kind, out var words))
            return false;
        var window = ContextSnippet(sourceText, hit.Offset, hit.MatchedValue.Length) ?? "";
        return words.Any(w => window.Contains(w, StringComparison.OrdinalIgnoreCase));
    }

    // Field names that carry the artifact's own filesystem path, most authoritative first. "path"
    // alone matches what BuildHashFinding/BuildYaraFinding already emit; the rest let hits from
    // collectors that name the field differently stay traceable too.
    private static readonly string[] SourcePathFields =
    {
        "path", "file_path", "full_path", "source_file", "original_path", "image_path",
    };

    /// <summary>
    /// The path of the artifact a hit came from. Without this a finding is UNTRACEABLE — the report
    /// could say "justin@ridgewell.name is an email" with nothing to say WHICH file it was in, which
    /// makes it useless as evidence. <c>BuildHashFinding</c> and <c>BuildYaraFinding</c> in this same
    /// class already emitted <c>path</c>; the keyword/regex/PII builders simply never did, so this
    /// closes an inconsistency rather than adding a new concept. It affects EVERY module's hits, not
    /// just content extraction — content extraction merely raised the hit volume enough to notice.
    /// </summary>
    private static string? SourcePath(Fact source)
    {
        foreach (var field in SourcePathFields)
            if (source.Fields.TryGetValue(field, out var value) && !string.IsNullOrWhiteSpace(value))
                return value;
        return null;
    }

    // Characters of surrounding text kept on each side of a match (user-locked at 80). Enough to
    // show an investigator the label a value sits next to ("Aadhaar: <value>",
    // "aws_secret_access_key = <value>") without embedding the document body into the report a
    // second time. Autopsy's own convention is far tighter (~5 chars), which is unusable for
    // judging whether a match is real evidence or a test fixture.
    private const int ContextRadius = 80;

    /// <summary>
    /// The text immediately around a match, so a finding carries its own justification. A bare
    /// matched value cannot be assessed — "4111 1111 1111 1111" could be a real card or a test
    /// fixture, and the surrounding words are usually what settles it.
    ///
    /// Whitespace is collapsed so a snippet is one readable line rather than a fragment of document
    /// layout, and the result is bounded on both sides so this can never become a way to smuggle a
    /// whole document body into the report one hit at a time.
    /// </summary>
    internal static string? ContextSnippet(string sourceText, int offset, int matchLength)
    {
        if (string.IsNullOrEmpty(sourceText) || offset < 0 || offset > sourceText.Length)
            return null;

        var start = Math.Max(0, offset - ContextRadius);
        var end = Math.Min(sourceText.Length, offset + Math.Max(matchLength, 0) + ContextRadius);
        var slice = sourceText[start..end];

        var collapsed = WhitespaceRun.Replace(slice, " ").Trim();
        if (collapsed.Length == 0)
            return null;

        return (start > 0 ? "…" : "") + collapsed + (end < sourceText.Length ? "…" : "");
    }

    private static readonly Regex WhitespaceRun = new(@"\s+", RegexOptions.Compiled);

    private static string Truncate(string value) => value.Length <= MaxExcerptLength ? value : value[..MaxExcerptLength] + "…";

    // Above this length a value is matched without memoising (see the memo comment in AnalyzeAsync).
    private const int MaxMemoLength = 512;

    private static FieldMatch MatchField(string name, string sub, string text,
        IReadOnlyList<CompiledKeywordList> keywordLists, IReadOnlyList<CompiledRegexList> regexLists)
    {
        IReadOnlyList<KeywordHit>[] keywordHits = keywordLists.Count == 0 ? Array.Empty<IReadOnlyList<KeywordHit>>() : new IReadOnlyList<KeywordHit>[keywordLists.Count];
        IReadOnlyList<KeywordHit>[] regexHits = regexLists.Count == 0 ? Array.Empty<IReadOnlyList<KeywordHit>>() : new IReadOnlyList<KeywordHit>[regexLists.Count];
        var any = false;
        for (var l = 0; l < keywordHits.Length; l++)
            any |= (keywordHits[l] = keywordLists[l].FindMatches(text)).Count > 0;
        for (var l = 0; l < regexHits.Length; l++)
            any |= (regexHits[l] = regexLists[l].FindMatches(text)).Count > 0;
        IReadOnlyList<PiiHit>? piiHits = null;
        int skipped = 0, vendorSkipped = 0, versionIp = 0;
        if (!PiiExemptFields.Contains(name))
        {
            // Operator lists above already ran on this text; a bare ISO timestamp has nothing for the PII engine (PiiTimestampFastPathTests).
            if (IsIsoTimestamp(text))
            {
                if (!any)
                    return FieldMatch.Empty;
                piiHits = Array.Empty<PiiHit>();
            }
            else
            {
                piiHits = PiiEngine.FindMatches(name, text, sub, out skipped, out vendorSkipped, out versionIp);
                if (piiHits.Count == 0 && skipped == 0 && vendorSkipped == 0 && versionIp == 0 && !any)
                    return FieldMatch.Empty;
            }
        }
        else if (!any)
        {
            return FieldMatch.ExemptOnly;
        }
        return new FieldMatch(name, text, keywordHits, regexHits, piiHits, skipped, vendorSkipped, versionIp);
    }

    // ISO-8601 round-trip timestamp: no PII pattern matches in it (Email/Upi need '@', "+dd" is followed by ':' which no phone separator allows, digit-group patterns see only 2-4 digit groups) - proven by PiiTimestampFastPathTests.
    internal static bool IsIsoTimestamp(string s)
    {
        var n = s.Length;
        if (n < 19) return false;
        static bool D(char c) => (uint)(c - '0') <= 9;
        if (!(D(s[0]) && D(s[1]) && D(s[2]) && D(s[3]) && s[4] == '-' && D(s[5]) && D(s[6]) && s[7] == '-' && D(s[8]) && D(s[9]) && s[10] == 'T'
            && D(s[11]) && D(s[12]) && s[13] == ':' && D(s[14]) && D(s[15]) && s[16] == ':' && D(s[17]) && D(s[18])))
            return false;
        var i = 19;
        if (i < n && s[i] == '.')
        {
            var f = ++i;
            while (i < n && i - f < 7 && D(s[i])) i++;
            if (i == f) return false;
        }
        if (i == n) return true;
        if (n - i == 1) return s[i] == 'Z';
        return n - i == 6 && (s[i] == '+' || s[i] == '-') && D(s[i + 1]) && D(s[i + 2]) && s[i + 3] == ':' && D(s[i + 4]) && D(s[i + 5]);
    }

    // A class (not a struct): memo entries share two singletons for the ~99% of values that have nothing to report.
    private sealed record FieldMatch(
        string FieldName, string Value, IReadOnlyList<KeywordHit>[] KeywordHits, IReadOnlyList<KeywordHit>[] RegexHits,
        IReadOnlyList<PiiHit>? PiiHits, int GuidFragmentsSkipped, int VendorAddressesSkipped, int VersionIpv4Skipped = 0)
    {
        public static readonly FieldMatch Empty = new("", "", Array.Empty<IReadOnlyList<KeywordHit>>(), Array.Empty<IReadOnlyList<KeywordHit>>(), Array.Empty<PiiHit>(), 0, 0);
        public static readonly FieldMatch ExemptOnly = new("", "", Array.Empty<IReadOnlyList<KeywordHit>>(), Array.Empty<IReadOnlyList<KeywordHit>>(), null, 0, 0);
        public bool IsEmpty => ReferenceEquals(this, Empty);
        public bool IsExemptOnly => ReferenceEquals(this, ExemptOnly);
    }
}
