using System.Net;
using System.Net.Sockets;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>One parsed <c>ioc/c2-ips/</c> line — a CIDR (<see cref="Cidr"/>) or an exact IP,
/// optionally pinned to one <see cref="Port"/> ("ip:port"/"[ipv6]:port" form).</summary>
internal readonly record struct C2IpRule(IPNetwork? Cidr, IPAddress? ExactIp, int? Port);

/// <summary>
/// The Live IoC severity layer — the analyzer half of Gateway Review #6
/// (docs/gateways/live-ioc.md, USER-APPROVED 2026-07-19, Option C, Q1–Q7 locked in its §6).
/// Runs entirely over facts <c>crossplatform.liveioc</c> already collected (never touches the
/// target — §0.1 collector/analyzer split). Reuses the Gateway #4 hash-matching engine
/// (<see cref="HashMatcher"/>) against the SAME <c>hashsets/known-bad</c>/<c>known-good</c>
/// sidecar folders the file engine uses (a malicious hash is a malicious hash whether found on
/// disk or as a running process image — the smaller, honest design vs. a duplicate
/// <c>ioc/hashsets/</c> folder), a new <c>ioc/</c> sidecar for C2 IPs/domains/filename patterns,
/// and the Gateway #5 encryptor-process signature dictionary as one more process-signature
/// indicator source. Severity mapping (gateway §6 locks):
///  • process-image hash ∈ known-bad, OR socket remote endpoint ∈ a C2 indicator, OR a persistence
///    target matching an indicator/evasion path → <see cref="Severity.High"/>.
///  • the SAME known-bad process is CURRENTLY RUNNING, or the C2 connection state is ESTABLISHED
///    → <see cref="Severity.CriticalIoc"/> (Q3 lock) plus a §8 "image RAM now" cue.
///  • heuristic-only signals (path evasion, magic/extension mismatch, double extension, a
///    suspicious listener/remote port) → <see cref="Severity.Medium"/>, explicitly labeled
///    heuristic; two independent heuristic signals on the same binary-integrity subject promote
///    to High (gateway §4) — a known-bad hash match already forces High/Critical on its own, so no
///    separate promotion path is needed for the hash case.
///  • image hash ∈ known-good → suppressed, counted, never silently dropped.
/// <see cref="Severity.CriticalFde"/> is never emitted
/// here (§0.3/§6 Q3 boundaries hold).
/// </summary>
public sealed class LiveIocAnalyzer : IAnalyzerModule
{
    public string Id => "analyzers.liveioc";
    public string DisplayName => "Threat Signals";

    private const string LiveIocModuleId = "crossplatform.liveioc";

    /// <summary>The Live/IoC module's own persistence pass — a live snapshot deliberately scoped
    /// away from the OS baseline. The OS Artifacts modules emit a separate, wider on-disk
    /// persistence catalog under a different sub-artifact name; this analyzer scores only the
    /// module it is filtered to, but the names must stay distinct in the report.</summary>
    private const string PersistenceSubArtifact = "Persistence (Live Snapshot)";

    // Path-evasion launch-dir/target markers (gateway §4: "/tmp|Public|Temp launchDir"). A small,
    // curated, case-insensitive substring list — same "curated table, not an exhaustive path-shape
    // classifier" philosophy as BinaryIntegrityScan's magic-number table.
    private static readonly string[] EvasionMarkers =
    {
        "/tmp/", "/private/tmp/", "\\temp\\", "\\appdata\\local\\temp\\", "\\users\\public\\", "/public/",
    };

    // Signature labels BinaryIntegrityScan emits for a recognized executable/script header —
    // string-coupled to that class's private table via the Fact field contract (the same
    // loose coupling every analyzer already has with its collector's field shapes).
    private static readonly HashSet<string> ExecutableSignatures = new(StringComparer.Ordinal)
    {
        "PE (MZ)", "ELF", "Mach-O 32-bit (BE)", "Mach-O 32-bit (LE)", "Mach-O 64-bit (BE)",
        "Mach-O 64-bit (LE)", "Mach-O Universal (fat)", "Mach-O Universal 64 (fat)", "Script (#!)",
    };

    private static readonly HashSet<string> PlausibleExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "", ".exe", ".dll", ".sys", ".scr", ".so", ".dylib", ".bin", ".out", ".app",
        ".sh", ".bash", ".command", ".ps1", ".bat", ".cmd",
    };

    /// <summary>
    /// Extensions that name a KNOWN non-executable file type. An executable header is only a
    /// disguise when it wears one of these — and this must be an ALLOWLIST, not "anything not in
    /// <see cref="PlausibleExecutableExtensions"/>", which is the form the rule previously took.
    ///
    /// That form over-flagged badly on a real macOS host, because macOS names binaries with
    /// reverse-DNS identifiers and version suffixes whose last dot-segment is not an extension at
    /// all: com.apple.dock.<b>extra</b>, com.adobe.acc.installer.<b>v2</b>, versions/2.1.<b>209</b>,
    /// com.slatedigital.…helper.<b>tool</b>. The existing "extension-shaped" length guard passed
    /// every one of them, so five ordinary Apple/vendor binaries were flagged as disguised
    /// executables — noise that trains an investigator to ignore the signal that matters.
    /// Requiring a known type means an unrecognised trailing segment is read as "not an extension",
    /// which is what it is.
    /// </summary>
    private static readonly HashSet<string> KnownNonExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".odt", ".ods", ".pages",
        ".txt", ".csv", ".log", ".md", ".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".plist",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".heic", ".svg", ".ico",
        ".mp3", ".wav", ".flac", ".aac", ".m4a", ".mp4", ".mov", ".avi", ".mkv", ".wmv", ".webm",
        ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso", ".dmg",
        ".html", ".htm", ".css", ".eml", ".msg", ".vcf", ".ics", ".epub", ".sqlite", ".db",
    };

    // Curated backdoor/malware-associated ports (gateway §4 "listener on non-standard port" /
    // "non-RFC1918 remote on unusual port"). NOT the full IANA registry — a small, high-signal
    // denylist. ponytail: upgrade to a real well-known-ports allowlist (flag anything NOT in it)
    // if this curated list proves too narrow in practice; the narrow list is the deliberately
    // conservative choice for v1 given the PII-flood false-positive lesson from the prior round
    // (docs/RESUME-HERE.md) — better to under-flag than to repeat that mistake here.
    private static readonly HashSet<int> SuspiciousPorts = new()
    {
        21, 23, 1234, 1337, 4444, 5555, 6666, 6667, 6668, 6669, 8888, 9001, 9999, 12345, 31337, 54321,
    };

    private const int MaxExcerptLength = 256;

    /// <summary>Fields on a persistence row that hold a command an attacker chose. `target` is the
    /// launched program, `hook_snippet_first_4kb` the shell-profile body, `entry` a cron line.</summary>
    private static readonly string[] PersistenceBehaviourFields =
        { "target", "hook_snippet_first_4kb", "entry", "program_arguments", "actions" };

    private static readonly string[] ProcessBehaviourFields = { "cmdline" };

    /// <summary>A MAC legitimately holding several addresses: the all-zero/broadcast placeholders an
    /// ARP cache uses for unresolved and multicast entries, which are shared by construction and
    /// would otherwise fire the duplicate-MAC rule on every host.</summary>
    private static readonly HashSet<string> NonUniqueMacs = new(StringComparer.OrdinalIgnoreCase)
    {
        "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "(incomplete)",
    };

    private const string ConnectedDevicesSubArtifact = "Connected Devices (ARP)";

    public Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        var liveIocFacts = context.Facts.Where(f => f.ModuleId == LiveIocModuleId).ToList();
        if (liveIocFacts.Count == 0)
            return Task.FromResult<IReadOnlyList<Fact>>(Array.Empty<Fact>());

        var findings = new List<Fact>();

        // Bullet 1: REUSE the Gateway #4 hash engine against the shared hashsets/known-bad|good
        // folders — never a separate ioc/hashsets/ tree (see the class doc's "smaller honest
        // design" note).
        var hashMatcher = HashMatcher.Load(context, Id, out var ownsHashMatcher);
        using var hashMatcherLifetime = ownsHashMatcher ? hashMatcher : null; // shared ones are ScanRunner's to dispose
        hashMatcher.DiscloseMemoryFootprint(context.Footprint, Id);

        var c2Ips = LoadC2IpRules(context);
        var c2Domains = LoadTextIndicatorList(context, SidecarPaths.IocC2DomainsDir(context), "C2 domain list");
        var filenamePatterns = LoadTextIndicatorList(context, SidecarPaths.IocFilenamePatternsDir(context), "filename pattern list");
        var encryptorNames = LoadEncryptorDictionary(context);

        // "currently running" cross-reference (Q3): every image path this run's own process
        // snapshot actually saw, so a known-bad hash on that SAME path escalates to CriticalIoc.
        var runningImages = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in liveIocFacts)
            if (f.SubArtifact == "Process Snapshot" && f.Fields.GetValueOrDefault("image") is { Length: > 0 } img)
                runningImages.Add(img);

        var suppressedCount = 0;

        foreach (var fact in liveIocFacts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var before = findings.Count;

            switch (fact.SubArtifact)
            {
                case "Binary Integrity":
                    var (biFinding, suppressed) = ScoreBinaryIntegrity(fact, hashMatcher, runningImages);
                    if (biFinding is not null)
                        findings.Add(biFinding);
                    if (suppressed)
                        suppressedCount++;
                    break;

                case PersistenceSubArtifact:
                    if (ScorePersistenceEvasion(fact) is { } persistenceFinding)
                        findings.Add(persistenceFinding);
                    if (ScoreBehaviour(fact, PersistenceBehaviourFields) is { } persistenceBehaviour)
                        findings.Add(persistenceBehaviour);
                    break;

                case "Network Connections":
                    if (ScoreNetworkConnection(fact, c2Ips) is { } socketFinding)
                        findings.Add(socketFinding);
                    break;

                case "Process Snapshot":
                    // "Reuse Gateway #5's encryptor-process dictionary for the process-signature
                    // match" — an independent corroborating signal from Live IoC's OWN process
                    // enumeration (never the same finding as crossplatform.encryption's
                    // CriticalFde "Running Encryptor Process" — that stays that module's alone).
                    if (ScoreEncryptorSignature(fact, encryptorNames) is { } encFinding)
                        findings.Add(encFinding);
                    if (ScoreBehaviour(fact, ProcessBehaviourFields) is { } processBehaviour)
                        findings.Add(processBehaviour);
                    break;
            }

            // Domain + filename-pattern indicator matching: scanned across every text field of
            // every liveioc fact, same "one pass over every field" idiom KeywordHashAnalyzerModule
            // already uses — the only fact types genuinely carrying domain/filename-shaped
            // strings (cmdline, shell-profile snippet, persistence target/name) vary per OS/
            // sub-artifact, so a broad field scan is simpler and more honest than hand-picking
            // one field per sub-artifact and silently missing the rest.
            foreach (var (fieldName, value) in fact.Fields)
            {
                if (string.IsNullOrEmpty(value))
                    continue;
                foreach (var list in c2Domains)
                    foreach (var hit in list.FindMatches(value))
                        findings.Add(BuildIndicatorFinding(fact, "C2 Domain Match", fieldName, "c2-domain", list.Name, hit.MatchedValue));
                foreach (var list in filenamePatterns)
                    foreach (var hit in list.FindMatches(value))
                        findings.Add(BuildIndicatorFinding(fact, "IoC Filename Match", fieldName, "filename-pattern", list.Name, hit.MatchedValue));
            }

            // NOT context.Progress.ReportItems(1) — same reasoning as KeywordHashAnalyzerModule:
            // this fact was already counted once by crossplatform.liveioc's own collector.
            // ItemsProcessed is the "how many facts exist" counter (the GUI's ARTIFACTS metric);
            // re-counting an already-collected fact here inflates it past the true total.
            var newHits = findings.Count - before;
            if (newHits > 0)
                context.Progress.ReportHits(newHits);
        }

        // Cross-FACT passes: a rule whose subject is a RELATIONSHIP between rows cannot be scored
        // inside the per-fact loop above, because no single row carries the conflict.
        findings.AddRange(ScoreDuplicateMacAddresses(liveIocFacts));

        if (suppressedCount > 0)
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Live/IoC: known-good hash suppression matched {suppressedCount} process-image/persistence-" +
                "target candidate(s) — no finding emitted for those (counted, never silently dropped).");

        return Task.FromResult<IReadOnlyList<Fact>>(findings);
    }

    // ---- Binary Integrity: hash-first, heuristics on the residue ----------------------------

    private (Fact? Finding, bool Suppressed) ScoreBinaryIntegrity(Fact fact, HashMatcher hashMatcher, IReadOnlySet<string> runningImages)
    {
        var path = fact.Fields.GetValueOrDefault("path");
        var verdict = hashMatcher.MatchFact(fact);

        if (verdict.Conflict || verdict.Outcome == HashMatchOutcome.KnownBad)
        {
            var isRunning = path is not null && runningImages.Contains(path);
            var severity = isRunning ? Severity.CriticalIoc : (verdict.Severity ?? Severity.High);
            return (BuildHashFinding(fact, verdict, severity, isRunning), false);
        }
        if (verdict.Outcome == HashMatchOutcome.Suppressed)
            return (null, true);

        // No hash verdict (no sets loaded, or hash didn't match anything) — heuristic residue.
        var signals = new List<string>();
        if (path is not null && IsEvasionPath(path))
            signals.Add("running-process/persistence image launched from an evasion path (/tmp, Public, Temp)");
        if (IsMagicExtensionMismatch(fact))
            signals.Add("file header signature does not match its declared extension");
        if (DescribeExtensionSpoof(fact) is { } spoof)
            signals.Add(spoof);
        if (path is not null && HasSuspiciousDoubleExtension(path))
            signals.Add("double extension (disguise pattern, e.g. invoice.pdf.exe)");

        if (signals.Count == 0)
            return (null, false);

        // Gateway §4: two independent heuristic signals on the SAME subject may promote Medium ->
        // High. (A known-bad hash match already forces High/Critical above, so that combination
        // needs no separate promotion path here.)
        var severityLevel = signals.Count >= 2 ? Severity.High : Severity.Medium;
        return (BuildHeuristicFinding(fact, "Binary Integrity Heuristic", path, signals, severityLevel), false);
    }

    /// <summary>A dot-separated segment this tool actually recognises as a file extension — either
    /// an executable one or a known non-executable type. Deliberately a lookup rather than the old
    /// "short and alphanumeric" shape test: `extra`, `tool`, `v2` and `209` all pass a shape test
    /// and none of them is an extension (see <see cref="KnownNonExecutableExtensions"/>).</summary>
    private static bool IsKnownExtension(string segment)
    {
        var dotted = "." + segment;
        return KnownNonExecutableExtensions.Contains(dotted)
            || (segment.Length > 0 && PlausibleExecutableExtensions.Contains(dotted));
    }

    /// <summary>
    /// Real false-positive class caught during the end-to-end macOS verification run: macOS
    /// system binaries are routinely named with reverse-DNS bundle identifiers
    /// (e.g. "com.apple.cmio.registerassistantservice") — <see cref="Path.GetExtension"/> reads
    /// the LAST dot-segment as a (very long, word-shaped) "extension", which both
    /// <see cref="IsMagicExtensionMismatch"/> and a naive "3+ dot-segments" double-extension check
    /// (BinaryIntegrityScan's own collector-side signal) flood on across nearly every Apple XPC
    /// service/driver-extension path. Both checks here require the relevant trailing segment(s) to
    /// be short and alphanumeric — extension-SHAPED — before treating them as a real extension, so
    /// a long reverse-DNS word segment is correctly read as "not an extension" rather than a
    /// disguise pattern. "invoice.pdf.exe" (pdf/exe, both extension-shaped) still fires;
    /// "com.apple.cmio.registerassistantservice" (a 25-char word) does not.
    /// </summary>
    private static bool HasSuspiciousDoubleExtension(string path)
    {
        var parts = Path.GetFileName(path).Split('.', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 3 && IsKnownExtension(parts[^1]) && IsKnownExtension(parts[^2]);
    }

    /// <summary>
    /// Extensions whose format DEFINES a fixed magic number, mapped to the header family a
    /// non-corrupt file with that extension must have. This is the other half of extension
    /// spoofing: <see cref="IsMagicExtensionMismatch"/> catches an executable header wearing a
    /// harmless extension ("invoice.pdf" that is really a PE), this catches the reverse — a file
    /// DECLARING itself an executable whose header says it is something else, or nothing at all.
    /// A ".exe" that does not start with MZ cannot be loaded by Windows as an executable, so it is
    /// either mislabelled, corrupt, or a container disguised as a binary.
    ///
    /// Extensions with no fixed magic are deliberately absent: a ".sh"/".bat"/".ps1"/".cmd" is
    /// plain text and legitimately has no recognized header, so demanding one would flag every
    /// shell script on the machine.
    /// </summary>
    private static readonly Dictionary<string, string[]> ExtensionRequiredHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        [".exe"] = new[] { "PE (MZ)" },
        [".dll"] = new[] { "PE (MZ)" },
        [".sys"] = new[] { "PE (MZ)" },
        [".scr"] = new[] { "PE (MZ)" },
        [".so"] = new[] { "ELF" },
        [".dylib"] = new[] { "Mach-O 32-bit (BE)", "Mach-O 32-bit (LE)", "Mach-O 64-bit (BE)", "Mach-O 64-bit (LE)", "Mach-O Universal (fat)", "Mach-O Universal 64 (fat)" },
    };

    /// <summary>The extension-spoofing signal, phrased for the report, or null when the declared
    /// extension and the header agree (or the extension makes no promise about the header).</summary>
    private static string? DescribeExtensionSpoof(Fact fact)
    {
        var ext = fact.Fields.GetValueOrDefault("declared_extension");
        if (string.IsNullOrEmpty(ext) || !ExtensionRequiredHeaders.TryGetValue(ext, out var expected))
            return null;

        var signature = fact.Fields.GetValueOrDefault("header_signature");
        if (string.IsNullOrEmpty(signature) || expected.Contains(signature, StringComparer.Ordinal))
            return null;

        return signature == "unrecognized"
            ? $"declared extension '{ext}' requires a {expected[0]} header, but the file's first bytes match no known executable format"
            : $"declared extension '{ext}' requires a {expected[0]} header, but the file's first bytes are {signature}";
    }

    private static bool IsMagicExtensionMismatch(Fact fact)
    {
        var signature = fact.Fields.GetValueOrDefault("header_signature");
        if (signature is null || !ExecutableSignatures.Contains(signature))
            return false;
        var ext = fact.Fields.GetValueOrDefault("declared_extension") ?? "";
        if (ext.Length == 0)
            return false; // no extension at all — the common, unremarkable case for Unix/macOS binaries

        // An executable header is a disguise only when it wears an extension that names a KNOWN
        // non-executable type. An unrecognised trailing segment is a bundle-identifier or version
        // fragment, not a claim about the file's type, and asserting a contradiction with it
        // produced five false positives on a real host — see KnownNonExecutableExtensions.
        return KnownNonExecutableExtensions.Contains(ext);
    }

    // ---- Persistence: evasion-path -> High directly (indicator matches ride the broad field scan) --

    private Fact? ScorePersistenceEvasion(Fact fact)
    {
        var target = fact.Fields.GetValueOrDefault("target");
        var launchDir = fact.Fields.GetValueOrDefault("launch_dir");
        var evasive = (target is not null && IsEvasionPath(target)) || (launchDir is not null && IsEvasionPath(launchDir));
        if (!evasive)
            return null;

        // Gateway §4: "Persistence IoC (...) target matches an indicator or launches from an
        // evasion path -> High" — directly High (not the Medium heuristic tier the generic
        // running-process evasion check uses) since an attacker-controlled persistence entry
        // launching from Temp/Public is a stronger signal than a coincidentally-placed process.
        return BuildHeuristicFinding(fact, "Persistence Path Evasion", target ?? launchDir,
            new[] { "persistence target/launch directory is an evasion path (/tmp, Public, Temp)" }, Severity.High);
    }

    // ---- Network Connections: C2 indicator first, curated-port heuristics on the residue ----

    private Fact? ScoreNetworkConnection(Fact fact, IReadOnlyList<C2IpRule> c2Ips)
    {
        var state = fact.Fields.GetValueOrDefault("state");
        var established = string.Equals(state, "ESTABLISHED", StringComparison.OrdinalIgnoreCase);
        var (remoteIp, remotePort) = ParseEndpoint(fact.Fields.GetValueOrDefault("remote_address"));

        if (remoteIp is not null && c2Ips.Any(r => MatchesC2(r, remoteIp, remotePort)))
        {
            var severity = established ? Severity.CriticalIoc : Severity.High;
            return BuildC2Finding(fact, severity, established);
        }

        var (_, localPort) = ParseEndpoint(fact.Fields.GetValueOrDefault("local_address"));
        if (string.Equals(state, "LISTEN", StringComparison.OrdinalIgnoreCase) && localPort is { } lp && SuspiciousPorts.Contains(lp))
            return BuildHeuristicFinding(fact, "Suspicious Listener Port", fact.Fields.GetValueOrDefault("local_address"),
                new[] { $"listening on curated suspicious port {lp}" }, Severity.Medium);

        if (remoteIp is not null && !IsPrivateOrLocal(remoteIp) && remotePort is { } rp && SuspiciousPorts.Contains(rp))
            return BuildHeuristicFinding(fact, "Suspicious Remote Endpoint", fact.Fields.GetValueOrDefault("remote_address"),
                new[] { $"connection to a non-private endpoint on curated suspicious port {rp}" }, Severity.Medium);

        return null;
    }

    // ---- Process Snapshot: Gateway #5 encryptor-process dictionary reuse --------------------

    private Fact? ScoreEncryptorSignature(Fact fact, IReadOnlySet<string> encryptorNames)
    {
        var image = fact.Fields.GetValueOrDefault("image");
        if (string.IsNullOrEmpty(image))
            return null;
        var baseName = Path.GetFileNameWithoutExtension(image).ToLowerInvariant();
        if (!encryptorNames.Contains(baseName))
            return null;

        // Medium, not one of the three explicitly-named High triggers (known-bad hash / C2
        // endpoint / persistence indicator) — a running encryptor visible independently via Live
        // IoC's own process enumeration is corroborating context, not itself a confirmed FDE
        // verdict; crossplatform.encryption's EncryptionSeverityAnalyzer owns the CriticalFde
        // "Running Encryptor Process" finding for the SAME dictionary so this never duplicates it.
        return BuildHeuristicFinding(fact, "Encryptor Signature Cross-Check", image,
            new[] { $"process image matches a known encryptor-process signature '{baseName}'" }, Severity.Medium);
    }

    // ---- local behaviour heuristics (hidden exec/download, reverse shell, utility shadowing) --

    /// <summary>Runs the offline <see cref="BehaviourRules"/> over the command-bearing fields of one
    /// fact and emits at most ONE finding for it, listing every signal — a persistence entry that
    /// downloads and evals is one suspicious entry, not two findings competing in the report.</summary>
    private Fact? ScoreBehaviour(Fact fact, IReadOnlyList<string> fields)
    {
        var signals = new List<string>();
        var strong = false;
        string? subject = null, target = null;

        foreach (var field in fields)
        {
            var value = fact.Fields.GetValueOrDefault(field);
            foreach (var rule in BehaviourRules.Match(value))
            {
                signals.Add($"{rule.Category}: {rule.Description} (field '{field}')");
                strong |= rule.StrongOnItsOwn;
                subject ??= Truncate(value!);
                target ??= JoinKeys.CommandTarget(value);   // from the whole command, so a destination past the excerpt still joins
            }
        }

        if (signals.Count == 0)
            return null;

        // Gateway §4's own promotion shape: heuristics are Medium, and two independent signals on
        // one subject promote to High. A rule marked strong on its own (a /dev/tcp reverse shell,
        // an encoded PowerShell command) reaches High alone — those patterns have essentially no
        // benign reading in a persistence entry, unlike a lone `curl -s -o`.
        var severity = strong || signals.Count >= 2 ? Severity.High : Severity.Medium;
        var finding = BuildHeuristicFinding(fact, "Suspicious Command Behaviour",
            subject ?? fact.Fields.GetValueOrDefault("name"), signals, severity);
        return target is null ? finding : finding with { Fields = new Dictionary<string, string?>(finding.Fields) { ["download_target"] = target } };
    }

    // ---- Connected Devices: one MAC claiming several addresses (ARP-spoofing shape) -----------

    /// <summary>
    /// Flags a MAC address that the host's neighbour table maps to more than one distinct IP. That
    /// is the observable shape of ARP cache poisoning — the attacker answers for several addresses
    /// from one NIC — but it is emphatically not proof of it: a router doing proxy ARP, a gateway
    /// holding a secondary address, a multi-homed host and a NAT box all produce the same table.
    /// Medium, and the finding says all of that rather than announcing an attack.
    /// </summary>
    private IReadOnlyList<Fact> ScoreDuplicateMacAddresses(IReadOnlyList<Fact> facts)
    {
        var byMac = new Dictionary<string, (Fact First, SortedSet<string> Ips)>(StringComparer.OrdinalIgnoreCase);
        foreach (var fact in facts)
        {
            if (fact.SubArtifact != ConnectedDevicesSubArtifact)
                continue;
            var mac = fact.Fields.GetValueOrDefault("mac");
            var ip = fact.Fields.GetValueOrDefault("ip");
            if (string.IsNullOrWhiteSpace(mac) || string.IsNullOrWhiteSpace(ip) || NonUniqueMacs.Contains(mac))
                continue;

            if (!byMac.TryGetValue(mac, out var entry))
                byMac[mac] = entry = (fact, new SortedSet<string>(StringComparer.Ordinal));
            entry.Ips.Add(ip);
        }

        var findings = new List<Fact>();
        foreach (var (mac, (first, ips)) in byMac)
        {
            if (ips.Count < 2)
                continue;
            findings.Add(new Fact(Id, "Duplicate MAC Address", FactClassification.ThreatAnomaly,
                new Dictionary<string, string?>
                {
                    ["sourceModuleId"] = first.ModuleId,
                    ["sourceSubArtifact"] = first.SubArtifact,
                    ["matchKind"] = "heuristic",
                    ["mac"] = mac,
                    ["manufacturer"] = first.Fields.GetValueOrDefault("manufacturer"),
                    ["ip_count"] = ips.Count.ToString(),
                    ["ip_addresses"] = Truncate(string.Join(", ", ips)),
                    ["note"] = "This host's neighbour (ARP) table maps ONE hardware address to " +
                               $"{ips.Count} different IP addresses. That is the shape ARP cache poisoning " +
                               "takes — one machine answering for several addresses so traffic to them is " +
                               "routed through it — and it is worth checking. It is NOT proof of an attack: " +
                               "a router doing proxy ARP, a gateway holding a secondary address, a " +
                               "multi-homed host, a NAT device and a virtualisation bridge all produce " +
                               "exactly this table legitimately. Compare against the manufacturer and the " +
                               "expected network layout before drawing a conclusion.",
                },
                Severity.Medium));
        }
        return findings;
    }

    // ---- sidecar loaders ----------------------------------------------------------------------

    private IReadOnlyList<C2IpRule> LoadC2IpRules(AnalysisContext context)
    {
        var rules = new List<C2IpRule>();
        foreach (var file in SidecarPaths.ListFiles(SidecarPaths.IocC2IpsDir(context)))
        {
            if (!file.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                continue;

            var read = EncryptionSidecar.ReadCappedLines(file); // 1MB/10k-line bound (Gateway #5 L4 precedent)
            if (read is null)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Live/IoC: c2 IP list '{Path.GetFileName(file)}' exceeded the 1MB sidecar cap — NOT loaded.");
                continue;
            }

            var (rawLines, truncated) = read.Value;
            var added = 0;
            foreach (var raw in rawLines)
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;
                // A malformed/hostile line simply fails to parse and is skipped — never throws.
                if (ParseC2IpLine(line) is { } rule)
                {
                    rules.Add(rule);
                    added++;
                }
            }
            if (added > 0)
                SidecarPaths.DisclosureLoad(context, Id, "c2 IP list", file, added);
            if (truncated)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Live/IoC: c2 IP list '{Path.GetFileName(file)}' hit the 10,000-line cap — truncated.");
        }
        return rules;
    }

    private IReadOnlyList<CompiledKeywordList> LoadTextIndicatorList(AnalysisContext context, string dir, string kind)
    {
        var lists = new List<CompiledKeywordList>();
        foreach (var file in SidecarPaths.ListFiles(dir))
        {
            if (!file.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                continue;

            var read = EncryptionSidecar.ReadCappedLines(file);
            if (read is null)
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Live/IoC: {kind} '{Path.GetFileName(file)}' exceeded the 1MB sidecar cap — NOT loaded.");
                continue;
            }

            var (rawLines, truncated) = read.Value;
            var lines = rawLines.Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
            if (lines.Count == 0)
                continue;

            // Substring mode (not whole-word): "evil.com" should also match "www.evil.com" /
            // "download-evil.com.exe" — the same reasoning KeywordListLoader's ".substr" mode
            // documents. Every line is Regex.Escape'd inside CompiledKeywordList.Compile, so a
            // hostile line containing regex metacharacters is matched as a literal, never
            // interpreted — safe against a hostile indicator file by construction.
            lists.Add(CompiledKeywordList.Compile(Path.GetFileNameWithoutExtension(file), lines, wholeWord: false, Severity.High));
            SidecarPaths.DisclosureLoad(context, Id, kind, file, lines.Count);
            if (truncated)
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Live/IoC: {kind} '{Path.GetFileName(file)}' hit the 10,000-line cap — truncated.");
        }
        return lists;
    }

    private IReadOnlySet<string> LoadEncryptorDictionary(AnalysisContext context)
    {
        var load = EncryptorProcessScan.LoadMergedDictionary(context.SidecarBaseDirectory);
        if (load.ExceededCap)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Live/IoC: encryptor-process dictionary '{Path.GetFileName(load.FilePath)}' exceeded the 1MB " +
                "sidecar cap — NOT loaded; built-in defaults only.");
        }
        else if (load.FilePath is not null)
        {
            SidecarPaths.DisclosureLoad(context, Id, "encryptor-process dictionary", load.FilePath, load.AddedFromFile);
        }
        return load.Names;
    }

    // ---- pure parsing/matching helpers ---------------------------------------------------------

    internal static C2IpRule? ParseC2IpLine(string line)
    {
        if (line.Contains('/'))
            return IPNetwork.TryParse(line, out var net) ? new C2IpRule(net, null, null) : null;

        if (line.StartsWith('['))
        {
            var close = line.IndexOf(']');
            if (close < 0)
                return null;
            var host = line[1..close];
            var rest = line[(close + 1)..];
            int? bracketPort = rest.StartsWith(':') && int.TryParse(rest[1..], out var bp) ? bp : null;
            return IPAddress.TryParse(host, out var bracketIp) ? new C2IpRule(null, bracketIp, bracketPort) : null;
        }

        var lastColon = line.LastIndexOf(':');
        if (lastColon > 0 && int.TryParse(line[(lastColon + 1)..], out var p) && line[..lastColon].Contains('.'))
            return IPAddress.TryParse(line[..lastColon], out var ip) ? new C2IpRule(null, ip, p) : null;

        return IPAddress.TryParse(line, out var plainIp) ? new C2IpRule(null, plainIp, null) : null;
    }

    internal static bool MatchesC2(C2IpRule rule, IPAddress host, int? port)
    {
        if (rule.Cidr is { } net)
            return net.Contains(host);
        if (rule.ExactIp is { } ip)
            return ip.Equals(host) && (rule.Port is null || rule.Port == port);
        return false;
    }

    /// <summary>Parses a socket endpoint field into (host, port). Handles the colon form every OS
    /// collector emits ("1.2.3.4:443", Windows/Linux/lsof), the bracketed IPv6 form
    /// ("[fe80::1]:443"), and the macOS `netstat -anv` disclosed-fallback dotted form
    /// ("172.20.10.3.55976" — no colon, last dot segment is the port, Q6). Returns (null, null) on
    /// anything it can't parse — never throws on untrusted target-derived text.</summary>
    internal static (IPAddress? Ip, int? Port) ParseEndpoint(string? endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            return (null, null);
        var s = endpoint.Trim();

        if (s.StartsWith('['))
        {
            var close = s.IndexOf(']');
            if (close > 0)
            {
                var host = s[1..close];
                var rest = s[(close + 1)..];
                int? port = rest.StartsWith(':') && int.TryParse(rest[1..], out var p) ? p : null;
                return (IPAddress.TryParse(host, out var ip) ? ip : null, port);
            }
        }

        var lastColon = s.LastIndexOf(':');
        if (lastColon > 0 && int.TryParse(s[(lastColon + 1)..], out var p2) && IPAddress.TryParse(s[..lastColon], out var ip2))
            return (ip2, p2);

        var lastDot = s.LastIndexOf('.');
        if (lastDot > 0 && int.TryParse(s[(lastDot + 1)..], out var p3) && IPAddress.TryParse(s[..lastDot], out var ip3))
            return (ip3, p3);

        return (IPAddress.TryParse(s, out var ip4) ? ip4 : null, null);
    }

    internal static bool IsPrivateOrLocal(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip))
            return true;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
            return b[0] == 10
                || (b[0] == 172 && b[1] is >= 16 and <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254);
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) // fe80::/10 link-local
                || b[0] is 0xfc or 0xfd;                    // fc00::/7 unique-local
        return false;
    }

    private static bool IsEvasionPath(string path)
    {
        var p = path.ToLowerInvariant();
        return EvasionMarkers.Any(p.Contains);
    }

    // ---- finding builders -----------------------------------------------------------------------

    private Fact BuildHashFinding(Fact source, HashVerdict verdict, Severity severity, bool isRunning)
    {
        var note = severity == Severity.CriticalIoc
            ? RamCue("A known-bad process-image hash is CURRENTLY RUNNING on this system")
            : "A known-bad process-image hash was found (dormant/on-disk-only — not currently running).";

        return new Fact(Id, verdict.Conflict ? "Known-Bad Image (Conflict)" : "Known-Bad Process Image",
            FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = verdict.Conflict ? "hash-conflict" : "hash",
                ["listOrSet"] = verdict.SetName,
                ["path"] = source.Fields.GetValueOrDefault("path"),
                ["md5"] = source.Fields.GetValueOrDefault("md5"),
                ["sha256"] = source.Fields.GetValueOrDefault("sha256"),
                ["currently_running"] = isRunning ? "true" : "false",
                ["findingClass"] = severity == Severity.CriticalIoc ? "Critical-IoC" : severity.ToString(),
                ["conflictNote"] = verdict.Note,
                ["seize_on_match"] = verdict.Seize ? "true" : null,
                ["note"] = note,
            },
            severity);
    }

    private Fact BuildC2Finding(Fact source, Severity severity, bool established)
    {
        var note = severity == Severity.CriticalIoc
            ? RamCue("A live, ESTABLISHED connection to a known-bad C2 indicator was observed")
            : "A connection to a known-bad C2 indicator was observed (connection not currently ESTABLISHED).";

        return new Fact(Id, "C2 Endpoint Match", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = "c2-ip",
                ["protocol"] = source.Fields.GetValueOrDefault("protocol"),
                ["local_address"] = source.Fields.GetValueOrDefault("local_address"),
                ["remote_address"] = source.Fields.GetValueOrDefault("remote_address"),
                ["state"] = source.Fields.GetValueOrDefault("state"),
                ["pid"] = source.Fields.GetValueOrDefault("pid"),
                ["owner_command"] = source.Fields.GetValueOrDefault("owner_command"),
                ["established"] = established ? "true" : "false",
                ["findingClass"] = severity == Severity.CriticalIoc ? "Critical-IoC" : severity.ToString(),
                ["note"] = note,
            },
            severity);
    }

    private Fact BuildIndicatorFinding(Fact source, string label, string fieldName, string matchKind, string listName, string matchedValue) =>
        new(Id, label, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = matchKind,
                ["listName"] = listName,
                ["fieldName"] = fieldName,
                ["matchedValue"] = Truncate(matchedValue),
            },
            Severity.High);

    private Fact BuildHeuristicFinding(Fact source, string label, string? subject, IReadOnlyList<string> signals, Severity severity) =>
        new(Id, label, FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = "heuristic",
                ["subject"] = subject,
                ["signals"] = string.Join("; ", signals),
                ["note"] = "Heuristic — a pattern worth a look, not a confirmed match.",
            },
            severity);

    private static string RamCue(string headline) =>
        $"{headline} — Critical scene alert. If feasible, acquire RAM NOW — this volatile evidence " +
        "exists only while the machine stays live); keep the machine powered and seize accordingly. " +
        "Same urgency as a critical full-disk-encryption finding.";

    private static string Truncate(string value) => value.Length <= MaxExcerptLength ? value : value[..MaxExcerptLength] + "…";
}
