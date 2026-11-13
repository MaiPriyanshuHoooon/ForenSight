using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;
using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>One high-churn path rule (Resources/noise-rules.json). <see cref="Os"/> is a
/// <see cref="HostOs"/> name, or null/empty to apply on every OS. <see cref="Sub"/> is a
/// <see cref="Fact.SubArtifact"/> name, or null/empty to apply to every artifact.</summary>
public sealed record NoiseRule(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("os")] string? Os,
    [property: JsonPropertyName("glob")] string Glob,
    [property: JsonPropertyName("reason")] string Reason,
    /// <summary>Scopes the rule to ONE sub-artifact. Needed by step 8 of
    /// docs/PLAN-SYSTEM-NOISE-FILTERING.md §6: a user's own AppData\Local\{Microsoft,Google,Packages}
    /// is app state in a filesystem-metadata walk, but it is ALSO where the Edge and Chrome profiles,
    /// PSReadLine's console history and the Recent/LNK store live — so an unscoped path rule over it
    /// would hide the browser and shell-history modules' own findings. Null keeps the original
    /// every-artifact behaviour every shipped rule before it had.</summary>
    [property: JsonPropertyName("sub")] string? Sub = null,
    /// <summary>A glob that VETOES the rule: a path matching it is never classified by this rule even when <see cref="Glob"/> matches (a carve-out, for example crash reports inside a logs tree).</summary>
    [property: JsonPropertyName("except")] string? Except = null);

/// <summary>The rule file's root object.</summary>
public sealed record NoiseRuleSet(
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("rules")] List<NoiseRule> Rules);

/// <summary>
/// Gateway #19 (docs/gateways/triage-noise-reduction.md) noise CLASSIFIER.
///
/// The single most important thing about this type: **it never removes a fact.** It adds two fields
/// — <c>noise_class</c> and <c>noise_reason</c> — to facts that match a high-churn path rule or fall
/// outside an operator-supplied recency window. Collection is untouched and every classified fact is
/// still collected, so the malware/keyword pipeline reaches all of them.
///
/// What happens to a stamped fact AFTERWARDS is not this type's decision and has changed: under the
/// operator policy of 2026-09-13 (CLAUDE.md §2a) <c>ScanRunner.DropSystemNoise</c> REMOVES stamped
/// facts from both <c>facts.json</c> and <c>report.html</c> — they are not hidden behind a toggle any
/// more. A fact an analyzer scored Medium or above, and every Critical finding, is kept regardless.
/// That safety net is the reason to classify rather than hard-exclude at collection: a hard-exclude
/// has no such net, because the fact never exists to be scored. §0 of the gateway explains why suppressing at COLLECTION was rejected: hiding a
/// file in a high-churn directory is a known anti-forensics technique, and every tier-one tool
/// (KAPE, FTK/EnCase KFF) reduces volume by allowlisting scope or hash-proving known-good
/// (NOTE, 2026-09-13: OUTRIDER was named here too and has been removed. Its own documentation
/// supports known-BAD hash matching only — operator-supplied CSAM/VICS/CAID sets with a size
/// prefilter — and no known-good suppression. Do not re-add it without a citation.)
/// rather than by denylisting directories.
///
/// Rules are data, not constants (the UAC lesson, §2): an embedded JSON file, replaceable wholesale
/// by a <c>noise-rules.json</c> in the tool's sidecar directory. Which source was used is disclosed
/// in the footprint log on every run.
/// </summary>
public static class NoiseClassifier
{
    public const string NoiseClassField = "noise_class";
    public const string NoiseReasonField = "noise_reason";

    /// <summary>Value of <c>noise_class</c> for a high-churn path match.</summary>
    public const string ClassSystemChurn = "system-churn";

    /// <summary>Value of <c>noise_class</c> for a fact older than the <c>--since</c> window.</summary>
    public const string ClassStale = "stale";

    /// <summary>Value of <c>noise_class</c> for an extracted document body that carried no
    /// entity/PII/keyword/regex hit at all — see <see cref="ContentNoiseReason"/>.</summary>
    public const string ClassSystemNoise = "system-noise";

    /// <summary>Value of <c>noise_class</c> for an event whose account is one Windows created for
    /// itself rather than a person — see <see cref="PrincipalNoiseReason"/>.</summary>
    public const string ClassServicePrincipal = "service-principal";

    /// <summary>Value of <c>noise_class</c> for a timeline row that describes a FOLDER rather than a
    /// file — see <see cref="DirectoryRecordNoiseReason"/>.</summary>
    public const string ClassDirectoryRecord = "directory-record";

    /// <summary>Value of <c>noise_class</c> for a record that is an engine's own lifecycle bookkeeping
    /// rather than anything a person ran — see <see cref="EngineLifecycleNoiseReason"/>.</summary>
    public const string ClassEngineLifecycle = "engine-lifecycle";

    /// <summary>Value of <c>noise_class</c> for a Persistence (Live Snapshot) Service row whose binary
    /// resolves inside a stock system directory — see <see cref="PersistenceServiceNoiseReason"/>.</summary>
    public const string ClassStockServiceBinary = "stock-service-binary";

    /// <summary>Value of <c>noise_class</c> for a Scheduled Tasks row genuinely inside Task
    /// Scheduler's own <c>\Microsoft\</c> namespace with no masquerading signal — see
    /// <see cref="ScheduledTaskMicrosoftNoiseReason"/>.</summary>
    public const string ClassStockScheduledTask = "stock-scheduled-task";
    public const string ClassPhoneDaemon = "phone-system-daemon";
    public const string ClassPhoneStock = "phone-stock-binary";

    public const string RuleFileName = "noise-rules.json";
    private const string ResourceName = "ForenSight.Modules.Resources.noise-rules.json";

    // Field names that carry a filesystem path. A fact with none of these can never match a path
    // rule — deliberately a fixed list rather than "any field that looks like a path", so a rule
    // can never latch onto a free-text value that merely contains a slash.
    private static readonly string[] PathFields =
    {
        "path", "file_path", "full_path", "target_path", "image_path", "binary_path",
        "source_file", "directory", "parent_path", "original_path",
        "reconstructed_path", // Spotlight Store: without this no rule, including the global mac-caches one, could match a Spotlight row
    };

    // Field names that carry the timestamp a recency window is measured against, most authoritative
    // first (a file's own modified time beats a registry key's write time beats a generic stamp).
    //
    // The 'si_*' entries are why this list is surveyed rather than guessed: the $MFT deleted-entry
    // walk names its timestamps si_modified_utc/si_created_utc after the STANDARD_INFORMATION
    // attribute they come from, and it is by far the largest fact source (200,000 records on the
    // measured full-system run). Without them --since would have silently skipped the exact records
    // a recency filter exists to thin, and looked like it was working.
    private static readonly string[] TimeFields =
    {
        "si_modified_utc", "modified_utc", "last_modified_utc", "last_modified", "mtime",
        "si_created_utc", "created_utc", "date_created_utc", "date_added_utc",
        "si_mft_changed_utc", "key_last_write_utc", "deletion_time_utc", "deleted_utc",
        "last_run_utc", "visit_time_utc", "last_visit_utc", "visit_utc", "start_time_utc", "start_utc",
        "si_accessed_utc", "accessed_utc", "timestamp_utc", "timestamp", "event_time",
    };

    /// <summary>
    /// Classify (never remove) every fact. Returns a new list in the same order: unmatched facts are
    /// returned unchanged by reference, matched ones are copies carrying the two extra fields.
    /// </summary>
    /// <param name="facts">The complete post-analysis fact set.</param>
    /// <param name="hostOs">Only rules for this OS (or OS-agnostic rules) are applied.</param>
    /// <param name="staleBefore">Facts timestamped before this instant are classed <c>stale</c>.
    /// Null (the default — <c>--since</c> is opt-in) disables recency classification entirely.</param>
    public static IReadOnlyList<Fact> Classify(
        IReadOnlyList<Fact> facts, HostOs hostOs, DateTimeOffset? staleBefore,
        string sidecarBaseDirectory, FootprintLog footprint, int maxDegree = -1) // -1 = TPL default; the scan passes its --workers cap
    {
        var (ruleSet, source) = LoadRules(sidecarBaseDirectory);
        var applicable = ruleSet.Rules
            .Where(r => string.IsNullOrWhiteSpace(r.Os) || string.Equals(r.Os, hostOs.ToString(), StringComparison.OrdinalIgnoreCase))
            .Select(CompiledRule.Compile)
            .ToList();

        var pathsWithFindings = PathsWithFindings(facts);

        var result = new List<Fact>(facts.Count);
        var churnCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        var contentNoiseCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        var principalCount = 0;
        var directoryCount = 0;
        var lifecycleCount = 0;
        var stockServiceCount = 0;
        var stockScheduledTaskCount = 0;
        var phoneDaemonCount = 0;
        var phoneStockCount = 0;
        var staleCount = 0;
        var spotlightAppStateCounts = new Dictionary<string, int>(StringComparer.Ordinal);

        // Each fact's verdict is a pure function of the fact, so verdicts are computed in parallel and
        // tallied below in fact order — identical output to a one-at-a-time loop, on every core.
        var verdicts = new (Fact Result, NoiseKind Kind, string? Key)[facts.Count];
        Parallel.For(0, facts.Count, new ParallelOptions { MaxDegreeOfParallelism = maxDegree }, i => verdicts[i] = Decide(facts[i], applicable, pathsWithFindings, staleBefore));

        foreach (var (fact, kind, key) in verdicts)
        {
            result.Add(fact);
            switch (kind)
            {
                case NoiseKind.Churn: churnCounts[key!] = churnCounts.GetValueOrDefault(key!) + 1; break;
                case NoiseKind.Principal: principalCount++; break;
                case NoiseKind.Directory: directoryCount++; break;
                case NoiseKind.Lifecycle: lifecycleCount++; break;
                case NoiseKind.StockService: stockServiceCount++; break;
                case NoiseKind.StockTask: stockScheduledTaskCount++; break;
                case NoiseKind.PhoneDaemon: phoneDaemonCount++; break;
                case NoiseKind.PhoneStock: phoneStockCount++; break;
                case NoiseKind.Content: contentNoiseCounts[key!] = contentNoiseCounts.GetValueOrDefault(key!) + 1; break;
                case NoiseKind.Stale: staleCount++; break;
                case NoiseKind.SpotlightAppState: spotlightAppStateCounts[key!] = spotlightAppStateCounts.GetValueOrDefault(key!) + 1; break;
            }
        }

        // Only when the classifier saw Spotlight rows (zero counts stay visible then) or D1 removed something; a scan without either says nothing.
        if (spotlightAppStateCounts.Count > 0 || contentNoiseCounts.ContainsKey(DocumentMachineryNoise.Code_) || facts.Any(f => f.SubArtifact == "Spotlight Store"))
            footprint.Record(FootprintKind.Other, "analyzers",
                $"Noise classification, Spotlight Store: {spotlightAppStateCounts.GetValueOrDefault(SpotlightAppStateNoise.PathedCode)} row(s) '{SpotlightAppStateNoise.PathedCode}' " +
                $"(app-private file under ~/Library, /Library/Audio or /Library/Application Support with no interaction attribute), {spotlightAppStateCounts.GetValueOrDefault(SpotlightAppStateNoise.UnpathedCode)} row(s) '{SpotlightAppStateNoise.UnpathedCode}' " +
                "(parent chain unresolved, same gate; operator decision 2026-11-14). Interaction attributes that keep a row: last opened, open count, opened dates, where-from, downloaded, tags, comment, shared, Finder flags, Finder label, risk indicator, indexed-but-deleted. " +
                "Keep-lists named: executables, scripts, app bundles, dylibs, plists, zip/dmg/pkg/7z/rar/tar/gz/bz2/xz archives and disk containers, key and vault files (kdbx, kdb, pem, p12, pfx, key, ovpn, asc, gpg, pgp, wallet, wallet.dat), dot-files; carve-out folders: Mobile Documents, Messages, Mail, CloudStorage, Group Containers, Containers/*/Data/{Documents,Downloads,Desktop}, MobileSync, ScreenRecordings, Scripts, Services, Fonts, Keychains, LaunchAgents, non-Apple Application Scripts, chatSessions, and the chat stores under Application Support (Skype, Microsoft Teams, zoom.us, Telegram, Signal, WhatsApp, discord, Slack). " +
                "CoreSpotlight rows (contacts, calls, messages, calendar) carry no path field and are never classified. A row an analyzer scored Medium or above is kept. " +
                $"Document Content machinery (D1, tool-managed trees, no hit only; password-protected and ciphertext bodies are never matched): {contentNoiseCounts.GetValueOrDefault(DocumentMachineryNoise.Code_)} row(s).");
        if (phoneDaemonCount > 0)
            footprint.Record(FootprintKind.Other, "analyzers",
                $"Noise classification: {phoneDaemonCount} iPhone Process Activity row(s) classified '{ClassPhoneDaemon}' - powerlog processes whose name also ran from a sealed stock path at capture (runs_at_stock_path=true) are OS daemons, not user acts. " +
                "They are removed from the output unless an analyzer scored a finding on the same process (a known-indicator match keeps its row); the indicator check reads every name before the drop.");
        if (phoneStockCount > 0)
            footprint.Record(FootprintKind.Other, "analyzers",
                $"Noise classification: {phoneStockCount} iPhone Running Processes row(s) classified '{ClassPhoneStock}' - the binary sits on Apple's Signed System Volume. " +
                "They are removed unless an analyzer scored a finding on the same process; third-party, unusual-path, no-path and jailbreak rows are never classified this way.");
        Disclose(footprint, source, applicable.Count, churnCounts, contentNoiseCounts, principalCount, directoryCount, lifecycleCount, stockServiceCount, stockScheduledTaskCount, staleCount, staleBefore, facts.Count,
            applicable.Where(r => r.Rule.Id.StartsWith(ZeroDisclosedPrefix, StringComparison.Ordinal)).Select(r => r.Rule.Id).ToList());
        return result;
    }

    private enum NoiseKind { None, Churn, Principal, Directory, Lifecycle, StockService, StockTask, PhoneDaemon, PhoneStock, Content, Stale, SpotlightAppState }

    /// <summary>Rules whose id starts with this are listed in the footprint even at zero matches, so a dead rule is visible (round-7 §14.7).</summary>
    private const string ZeroDisclosedPrefix = "mac-fsevents-";

    /// <summary>One fact's classification, first matching class wins. Pure: reads only its arguments.</summary>
    private static (Fact, NoiseKind, string?) Decide(
        Fact fact, IReadOnlyList<CompiledRule> applicable, HashSet<string> pathsWithFindings, DateTimeOffset? staleBefore)
    {
        // A fact an analyzer already flagged is never classified as noise. The severity floor in
        // ReportBudget protects it from the volume cap; this protects it from the toggle, so a
        // Medium+ finding in a temp directory cannot end up hidden by default.
        if (fact.Severity is not null and not Core.Severity.Low)
            return (fact, NoiseKind.None, null);

        if (MatchPathRule(fact, applicable) is { } matched)
            return (WithNoise(fact, ClassSystemChurn, matched.Reason), NoiseKind.Churn, matched.Rule.Id);
        if (PrincipalNoiseReason(fact) is { } principalReason)
            return (WithNoise(fact, ClassServicePrincipal, principalReason), NoiseKind.Principal, null);
        if (DirectoryRecordNoiseReason(fact) is { } directoryReason)
            return (WithNoise(fact, ClassDirectoryRecord, directoryReason), NoiseKind.Directory, null);
        if (SpotlightAppStateNoise.Code(fact) is { } spotlightCode)
            return (WithNoise(fact, SpotlightAppStateNoise.ClassName, SpotlightAppStateNoise.Reason(spotlightCode)), NoiseKind.SpotlightAppState, spotlightCode);
        if (EngineLifecycleNoiseReason(fact) is { } lifecycleReason)
            return (WithNoise(fact, ClassEngineLifecycle, lifecycleReason), NoiseKind.Lifecycle, null);
        if (PersistenceServiceNoiseReason(fact) is { } stockServiceReason)
            return (WithNoise(fact, ClassStockServiceBinary, stockServiceReason), NoiseKind.StockService, null);
        if (ScheduledTaskMicrosoftNoiseReason(fact) is { } stockTaskReason)
            return (WithNoise(fact, ClassStockScheduledTask, stockTaskReason), NoiseKind.StockTask, null);

        if (PhoneStockNoiseReason(fact) is { } stockBinaryReason)
            return (WithNoise(fact, ClassPhoneStock, stockBinaryReason), NoiseKind.PhoneStock, null);
        if (PhoneDaemonNoiseReason(fact) is { } daemonReason)
            return (WithNoise(fact, ClassPhoneDaemon, daemonReason), NoiseKind.PhoneDaemon, null);

        // Content noise runs AFTER the path rules, and only ever looks at extracted document
        // bodies so it can never touch another module's facts. A path rule that names the
        // directory ("Android resource value tables — UI theme declarations") tells an examiner
        // far more than "this OCR was unreadable", so where a rule exists it wins; this catches
        // everything else.
        // Every extracted body is stamped with whether anything matched IN it, noise or not, so
        // the report can offer it as an explicit chip rather than only as a hidden default.
        var marked = WithEntityHitMarker(fact, pathsWithFindings) ?? fact;
        if (ContentNoiseReason(fact, pathsWithFindings) is { } contentReason)
            return (WithNoise(marked, ClassSystemNoise, contentReason.Reason), NoiseKind.Content, contentReason.Code);
        if (DocumentMachineryNoise.Code(marked) is { } machinery)
            return (WithNoise(marked, ClassSystemNoise, machinery.Reason), NoiseKind.Content, machinery.Code);
        if (!ReferenceEquals(marked, fact))
            return (marked, NoiseKind.None, null);

        if (staleBefore is not null && IsOlderThan(fact, staleBefore.Value))
            return (WithNoise(fact, ClassStale,
                $"Timestamped before the --since cutoff of {staleBefore:u}. Classified only — the fact is " +
                "present in this report behind the noise toggle, and in facts.json in full."), NoiseKind.Stale, null);

        return (fact, NoiseKind.None, null);
    }

    /// <summary>iPhone ps row whose collector path_class is exactly "stock"; every other class (jailbreak, unusual, no path, third-party app) is never stamped.</summary>
    internal static string? PhoneStockNoiseReason(Fact fact) =>
        fact.ModuleId == "mobile.ios.sysdiagnose" && fact.SubArtifact == "Running Processes" && fact.Fields.GetValueOrDefault("path_class") == "stock"
            ? "[phone-stock-binary] The binary sits on Apple's Signed System Volume (stock path). Kept only if a finding scored the same process."
            : null;

    /// <summary>iPhone powerlog Process Activity row whose name also ran from a sealed stock path in ps.txt (runs_at_stock_path). Never keyed on bundle_id: the binary declares that itself.</summary>
    internal static string? PhoneDaemonNoiseReason(Fact fact) =>
        fact.ModuleId == "mobile.ios.sysdiagnose" && fact.SubArtifact == "Process Activity" && fact.Fields.GetValueOrDefault("runs_at_stock_path") == "true"
            ? "[phone-system-daemon] The same process name ran from a sealed stock path in the phone's process list at capture, so this is an OS daemon, not a user act. Kept only if a finding scored the same process."
            : null;

    /// <summary>The <c>crossplatform.contentextraction</c> module id, matched rather than imported
    /// so this analyzer keeps no compile-time dependency on a collector.</summary>
    private const string ContentExtractionModuleId = "crossplatform.contentextraction";

    /// <summary>
    /// Stamped on every extracted document body: did any entity/PII/keyword/regex hit come out of
    /// this file? Two values, so the report offers it as a one-click chip.
    ///
    /// It carries the SAME signal the noise rule below acts on, but as an explicit control rather
    /// than only as a hidden default. The noise toggle answers "show me what was hidden"; this chip
    /// answers "show me only the files something matched in", which is the cut an investigator makes
    /// deliberately. Stamped on every extracted body, classified noise included, so the two views
    /// agree.
    /// </summary>
    public const string EntityHitsField = "entity_hits";

    private static Fact? WithEntityHitMarker(Fact fact, HashSet<string> pathsWithFindings)
    {
        if (!string.Equals(fact.ModuleId, ContentExtractionModuleId, StringComparison.Ordinal))
            return null;
        if (!fact.Fields.TryGetValue("path", out var path) || string.IsNullOrWhiteSpace(path))
            return null;

        var fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal)
        {
            [EntityHitsField] = pathsWithFindings.Contains(path) ? "yes" : "none",
        };
        return fact with { Fields = fields };
    }

    /// <summary>
    /// Every artifact path that an analyzer finding points at. Built from the POST-analysis fact
    /// set, which is what makes the "did this file yield anything?" question answerable at all —
    /// a finding fact carries both <c>matchKind</c> (it is a hit, not an observation) and
    /// <c>path</c> (which artifact it came from).
    /// </summary>
    private static HashSet<string> PathsWithFindings(IReadOnlyList<Fact> facts)
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var fact in facts)
        {
            if (!fact.Fields.ContainsKey("matchKind"))
                continue;
            if (fact.Fields.TryGetValue("path", out var path) && !string.IsNullOrWhiteSpace(path))
                paths.Add(path);
            foreach (var copy in ScanRunner.AlsoFoundAtPaths(fact.Fields.GetValueOrDefault("alsoFoundAt")))
                paths.Add(copy);
        }
        // A byte-identical copy (a light row with no text of its own) has a hit exactly when its first copy, with the SAME digest, does.
        var leaderSha = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var fact in facts)
            if (fact.ModuleId == ContentExtractionModuleId && !Common.ContentExtraction.IsCopyFact(fact)
                && fact.Fields.GetValueOrDefault("path") is { Length: > 0 } p && paths.Contains(p) && fact.Fields.GetValueOrDefault("source_doc_sha256") is { Length: > 0 } sha)
                leaderSha.TryAdd(p, sha);
        foreach (var fact in facts)
            if (fact.Fields.TryGetValue("same_content_as", out var first) && !string.IsNullOrEmpty(first) && leaderSha.TryGetValue(first, out var sha)
                && string.Equals(sha, fact.Fields.GetValueOrDefault("source_doc_sha256"), StringComparison.OrdinalIgnoreCase)
                && fact.Fields.TryGetValue("path", out var copyPath) && !string.IsNullOrWhiteSpace(copyPath))
                paths.Add(copyPath);
        return paths;
    }

    /// <summary>
    /// Why an extracted document body is noise, or null if it is not.
    ///
    /// The operator's rule, restated in their own terms: KEEP WHAT IS FORENSICALLY RELEVANT. A file
    /// is relevant when the entity engine matched something in it — one of the identifier types in
    /// PiiPatterns.cs, an operator keyword, or an operator regex. A file that matched none of them
    /// is a poem, a lyrics screenshot, a wallpaper caption, and it goes behind the toggle.
    ///
    /// This was built, then softened, then restored on the operator's explicit instruction, so the
    /// tradeoff is recorded rather than rediscovered. Measured on a real 199-document sweep it hides
    /// 184 of them, and 81 of those carry more than 200 characters of perfectly readable text. That
    /// is the deliberate cost: a screenshot of a conversation that names no identifier is hidden by
    /// default. It is ONE CLICK away, the checkbox states its own count, and facts.json is complete —
    /// which is what makes the tradeoff affordable. If a case ever turns on unaddressed prose, the
    /// operator unticks the box.
    ///
    /// Two sub-cases get their own wording because an examiner most wants those named: OCR that is
    /// character soup rather than words, and a low-confidence transcription with almost nothing in
    /// it. Confidence alone is deliberately NOT one of them — measured on the same sweep, a bilingual
    /// Aadhaar card photographed on a phone came back at 69.9% and 78.7%, inside the range a naive
    /// threshold discards, carrying the cardholder's name, date of birth, address and a
    /// Verhoeff-valid number.
    ///
    /// This CLASSIFIES, exactly like every other rule in this file — it does not remove anything here.
    /// A fact any analyzer scored Medium or above never reaches this method at all (the caller's
    /// severity guard runs first), so a misjudged heuristic can only ever reach an UNSCORED row. Under
    /// the §2a policy the report stage then drops what this stamps, so the cost of a misjudgement is
    /// the row, not one click — which is exactly why the severity guard above is load-bearing.
    /// </summary>
    private static (string Code, string Reason)? ContentNoiseReason(Fact fact, HashSet<string> pathsWithFindings)
    {
        if (!string.Equals(fact.ModuleId, ContentExtractionModuleId, StringComparison.Ordinal))
            return null;

        // A body that could NOT be read is a coverage gap, not noise — the examiner must see where
        // the tool could not look, and a password-protected document is itself a concealment signal.
        // These rows no longer clutter the findings view either way: the report files them under
        // "Files With No Findings", separate from "Document Extraction" (see main.js).
        if (fact.Fields.TryGetValue("extraction_error", out var error) && !string.IsNullOrWhiteSpace(error))
            return null;

        // A binary/ciphertext blob is a finding in its own right (the key blob in a file named
        // passphrase.json is the whole point), so it is never classified as noise even though it
        // carries no text for a matcher to hit.
        if (fact.Fields.TryGetValue("content_class", out var contentClass) && !string.IsNullOrWhiteSpace(contentClass))
            return null;

        if (!fact.Fields.TryGetValue("path", out var path) || string.IsNullOrWhiteSpace(path))
            return null;
        // Anything an analyzer matched is evidence by definition, whatever it looks like.
        if (pathsWithFindings.Contains(path))
            return null;

        var text = fact.Fields.GetValueOrDefault("text_content");
        var isOcr = fact.Fields.GetValueOrDefault("extraction_method")?.StartsWith("ocr", StringComparison.OrdinalIgnoreCase) == true;

        if (isOcr && Common.ContentSanitizer.IsLowSignalOcr(text))
        {
            return ("gibberish-ocr",
                "OCR produced character fragments rather than words (short, mostly non-alphabetic tokens — " +
                "the \"te uN,\" shape), and no entity, PII, keyword or regex hit came out of the result. This is what " +
                "OCR of a photograph, a texture or a logo looks like, not a transcription of a document. " +
                "CLASSIFIED ONLY — the transcription is in facts.json in full and one click away here.");
        }

        if (isOcr
            && double.TryParse(fact.Fields.GetValueOrDefault("ocr_confidence"),
                System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var confidence)
            && confidence < Common.ContentSanitizer.LowOcrConfidenceThreshold
            && (text?.Trim().Length ?? 0) < MinCharsToKeepLowConfidenceOcr)
        {
            return ("low-confidence-ocr",
                $"OCR transcribed this image at a mean confidence of {confidence:F1}%, below the " +
                $"{Common.ContentSanitizer.LowOcrConfidenceThreshold:F0}% threshold, produced under " +
                $"{MinCharsToKeepLowConfidenceOcr} characters, and yielded no entity, PII, keyword or regex hit. " +
                "Too little text, transcribed too unreliably, to read as evidence. CLASSIFIED ONLY — the " +
                "transcription is in facts.json in full and one click away here.");
        }

        return ("no-signal",
            "This file was read successfully and yielded NO entity, PII, keyword or regex hit of any kind — " +
            "none of the identifier types the engine looks for, and none of the operator's own keyword or " +
            "regex lists. It is a document the sweep read rather than one it found something in. " +
            "CLASSIFIED ONLY — the extracted text is in facts.json in full, and the toggle above puts every " +
            "one of these rows back in the table in one click.");
    }

    /// <summary>A low-confidence transcription this long is still worth an investigator's eye — the
    /// misread characters are spread across enough real text to read past them. Below it there is
    /// nothing to read AND no reason to trust it.</summary>
    private const int MinCharsToKeepLowConfidenceOcr = 120;

    /// <summary>
    /// Why an event's account is OS background rather than a person, or null if it is not.
    /// docs/PLAN-SYSTEM-NOISE-FILTERING.md §4 "SID / principal filtering" and "logon-type scoping",
    /// both of which that plan requires be built as CLASSIFY, never as an exclude — a service
    /// installed by an ATTACKER also runs as SYSTEM, and a type-3 network logon can be lateral
    /// movement. Everything here stays in facts.json and is one click away in the report.
    ///
    /// The test is the PRINCIPAL, not the logon type. Type-based hiding was the obvious rule and it
    /// is wrong on real data: on the measured host all 2,062 type-3 (network) rows were the human
    /// user's own SSH sessions — the exact rows an examiner wants — while every one of the 1,035
    /// type-5 (service) rows already had an OS-created target account, so the principal test hides
    /// them without a type rule at all. The decoded logon type still rides along in the reason so the
    /// examiner reading a hidden row sees what kind of logon it was.
    ///
    /// A FAILED logon is never classified, whoever it names: a service account failing to authenticate
    /// is an anomaly, not background.
    /// </summary>
    private static string? PrincipalNoiseReason(Fact fact)
    {
        var sid = fact.Fields.GetValueOrDefault("data_TargetUserSid");
        var name = fact.Fields.GetValueOrDefault("data_TargetUserName");
        if (sid is null && name is null)
            return null;
        if (string.Equals(fact.Fields.GetValueOrDefault("audit_result"), "Audit Failure", StringComparison.Ordinal))
            return null;
        if (!Common.WindowsPrincipals.IsOsCreated(sid, name))
            return null;

        var kind = fact.Fields.GetValueOrDefault("account_type") ?? "an account Windows created for itself";
        var type = fact.Fields.GetValueOrDefault("logon_type");
        return $"The account this event names ({name ?? sid}) is {kind}" +
            (type is { Length: > 0 } ? $", logon type {type}" : string.Empty) +
            ". Windows creates these accounts and signs them in on its own - they record the machine talking " +
            "to itself, not a person using it. REMOVED from this run's output, not hidden: a service an ATTACKER " +
            "installed also runs under an account like this one, which is why a FAILED logon by such an " +
            "account is never classified at all, and why any row an analyzer scored Medium or above survives " +
            "this rule.";
    }

    /// <summary>The $MFT super-timeline's sub-artifact name — matched rather than imported, the same
    /// way <see cref="ContentExtractionModuleId"/> is, so this analyzer keeps no compile-time
    /// dependency on a collector.</summary>
    private const string TimelineSubArtifact = "File Activity Timeline";

    /// <summary>
    /// Step 9 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §6: 4,217 of the 10,142 File Activity Timeline
    /// rows on the measured Windows 11 host describe a FOLDER, not a file. A directory's timestamps
    /// move whenever anything inside it changes, so the row restates what its children already say.
    ///
    /// THE CARVE-OUT IS THE POINT. A folder inside a user's own profile — but not under AppData — stays
    /// visible, because there the folder NAME is evidence in its own right: an emptied folder called
    /// 'tax_2024' or 'seized_photos' has no children left to speak for it, and is exactly the row an
    /// examiner needs. Everywhere else the folder is bookkeeping.
    /// </summary>
    private static string? DirectoryRecordNoiseReason(Fact fact)
    {
        if (!string.Equals(fact.SubArtifact, TimelineSubArtifact, StringComparison.Ordinal))
            return null;
        if (!string.Equals(fact.Fields.GetValueOrDefault("is_directory"), "true", StringComparison.OrdinalIgnoreCase))
            return null;
        if (IsInsideUserProfile(fact.Fields.GetValueOrDefault("path")))
            return null;

        return "This row describes a FOLDER, not a file. A directory's timestamps move whenever anything " +
            "inside it is created, renamed or deleted, so it restates what its own children already report " +
            "in this same table. REMOVED from this run's output, not hidden. A folder inside a user's own profile " +
            "(outside AppData) is never classified at all — there the folder NAME is the evidence, and an " +
            "emptied folder has no children left to speak for it.";
    }

    /// <summary>True for a volume-relative NTFS path inside a user profile but outside that profile's
    /// AppData — <c>Users\alice\Desktop\case</c> yes, <c>Users\alice\AppData\Local\Packages</c> no.
    /// A null/unresolved path is FALSE and the record is treated as located nowhere in particular.</summary>
    private static bool IsInsideUserProfile(string? path)
    {
        if (string.IsNullOrEmpty(path))
            return false;
        var segments = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        return segments.Length >= 2
               && segments[0].Equals("Users", StringComparison.OrdinalIgnoreCase)
               && (segments.Length < 3 || !segments[2].Equals("AppData", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The classic <c>Windows PowerShell</c> channel's engine and provider lifecycle event
    /// ids. 400/403 are "engine state changed" at start and stop; 600 is a provider starting.</summary>
    private static readonly HashSet<string> PowerShellLifecycleEventIds = new(StringComparer.Ordinal) { "400", "403", "600" };

    /// <summary>
    /// Step 11 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §6, second half — the duplicate classic channel.
    ///
    /// The classic <c>Windows PowerShell</c> log records the SAME activity the modern
    /// <c>Microsoft-Windows-PowerShell/Operational</c> channel records as 4103/4104, in an older and
    /// far poorer format. Measured on the 2026-09-05 Windows 11 host: 1,080 of its 1,089 rows were
    /// event 400, "engine state is changed from None to Available" — a PowerShell session opening —
    /// and they carry no parsed EventData at all beyond an opaque blob. The command that was actually
    /// run is in the 4104 script blocks, which this same run collects and reassembles in full.
    ///
    /// SCOPED DELIBERATELY NARROWLY. Only the ENGINE and PROVIDER lifecycle ids are classified — 800
    /// (pipeline execution details) carries what ran and is never touched, nor is any 4103/4104. This
    /// is not "the classic channel is redundant"; it is "an engine starting is not something a person
    /// did", which is true whether or not the modern channel is enabled on the host.
    /// </summary>
    private static string? EngineLifecycleNoiseReason(Fact fact)
    {
        if (!string.Equals(fact.Fields.GetValueOrDefault("channel"), "Windows PowerShell", StringComparison.OrdinalIgnoreCase))
            return null;
        if (!PowerShellLifecycleEventIds.Contains(fact.Fields.GetValueOrDefault("event_id") ?? string.Empty))
            return null;

        return "The classic 'Windows PowerShell' channel's engine/provider lifecycle: the host started or " +
            "stopped a PowerShell engine, or loaded a provider. It records that a session EXISTED, never what " +
            "was run in it - the commands are in the Microsoft-Windows-PowerShell/Operational channel's 4103/" +
            "4104 script blocks, which this run collects and reassembles in full. CLASSIFIED ONLY, never " +
            "dropped: it is in facts.json in full and one click away here. Event 800 (pipeline execution " +
            "details), which DOES carry what ran, is never classified this way.";
    }

    /// <summary>The Persistence (Live Snapshot) sub-artifact's own name — matched rather than
    /// imported, the same way <see cref="TimelineSubArtifact"/> is.</summary>
    private const string PersistenceSubArtifact = "Persistence (Live Snapshot)";

    /// <summary>
    /// Step 13 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7, CORRECTED from the plan's own draft.
    ///
    /// The draft proposed hiding every <c>type: Service</c> row where
    /// <c>binary_path_outside_system_dirs == "False"</c> outright — 577 of 581 Service rows on the
    /// measured host. Tracing <c>WindowsLiveIocParsers.IsOutsideSystemDirs</c> (the collector's own
    /// implementation of that field) before implementing anything, per this task's own premise check:
    /// the field only tests whether the binary sits under the WHOLE <c>\Windows</c>,
    /// <c>\Program Files</c> or <c>\Program Files (x86)</c> trees. It does not know about the writable
    /// SUBTREES <c>NtfsCollectionScope.WindowsSubtrees</c>' own comments already name as
    /// suspect-reachable — <c>\Windows\Temp</c> and <c>\Windows\Tasks</c>. A service pointed at
    /// <c>C:\Windows\Temp\evil.exe</c> reads <c>False</c> from that field TODAY, and the plan's draft
    /// rule would have hidden it with no further check at all.
    ///
    /// This method reads the same field, but never hides a row whose target sits in one of those
    /// writable subtrees — reusing <see cref="Common.AuthenticodeVerifier.LooksUserWritable"/>, the
    /// SAME location test already applied to the masquerading risk_indicator signal elsewhere, rather
    /// than inventing a second one. Corrected condition: <c>False</c> AND NOT user-writable-by-location.
    /// On the measured host this changes nothing (none of the 577 "False" rows sit in a writable
    /// subtree), but it closes the gap for a real target where one does — see
    /// <c>PersistenceServiceNoiseTests.A_service_in_a_writable_Windows_subtree_is_never_classified</c>.
    ///
    /// <c>Registry Run Key</c> rows are never touched — a different <c>type</c> value entirely, and
    /// this collector emits no signature/risk_indicator for them to weigh against.
    /// </summary>
    private static string? PersistenceServiceNoiseReason(Fact fact)
    {
        if (!string.Equals(fact.SubArtifact, PersistenceSubArtifact, StringComparison.Ordinal))
            return null;
        if (!string.Equals(fact.Fields.GetValueOrDefault("type"), "Service", StringComparison.Ordinal))
            return null;
        if (!string.Equals(fact.Fields.GetValueOrDefault("binary_path_outside_system_dirs"), "False", StringComparison.Ordinal))
            return null;
        if (Common.AuthenticodeVerifier.LooksUserWritable(fact.Fields.GetValueOrDefault("target") ?? string.Empty))
            return null;

        return "This service's binary resolves inside \\Windows, \\Program Files or \\Program Files " +
            "(x86) — the stock install locations this Windows host itself uses for the entire service " +
            "list, not something a person configured. REMOVED from this run's output, not hidden. A binary " +
            "this collector's own field marks " +
            "OUTSIDE those trees, or one sitting in a user-writable subtree of \\Windows such as " +
            "\\Windows\\Temp or \\Windows\\Tasks even though it is nested under \\Windows, is never " +
            "classified this way — three Windows Defender platform binaries and one attack-simulation " +
            "row on the measured host are exactly this shape, and Registry Run Key rows are a " +
            "different type entirely and are never touched by this rule.";
    }

    /// <summary>True when every path segment of a Scheduled Tasks <c>task_name</c> is a genuine,
    /// unmodified Task Scheduler folder name — the first segment is exactly (case-insensitively)
    /// 'Microsoft', and no segment differs from its own trimmed form or is '.'/'..'.
    ///
    /// TIGHTENED from the plan's own draft, which proposed a plain
    /// <c>task_name.StartsWith(@"\Microsoft\")</c> check — per this task's own premise check before
    /// implementing anything. That check alone verifies nothing about Task Scheduler's OWN namespace
    /// beyond the first eight characters. A task stored as <c>\Microsoft\Windows \Defender\evil</c>
    /// (a trailing space on the 'Windows ' segment — NTFS permits a trailing-space directory name
    /// created through an extended-length path, though Explorer will not show one) or one whose stored
    /// name carries a literal '..' segment both satisfy a bare <c>StartsWith</c> and would have been
    /// hidden by the plan's draft alongside every real Microsoft task, AS LONG AS the binary also
    /// passed the signature/risk_indicator check below — this segment check is what stops the path
    /// itself from being the weak link. Measured against the real host: naive-prefix and this
    /// segment-verified count are IDENTICAL (231), so nothing genuine is rejected by tightening it.
    /// </summary>
    private static bool IsGenuineMicrosoftTaskPath(string? taskName)
    {
        if (string.IsNullOrEmpty(taskName))
            return false;
        var segments = taskName.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length < 2 || !string.Equals(segments[0], "Microsoft", StringComparison.OrdinalIgnoreCase))
            return false;
        return segments.All(s => s.Trim() == s && s is not ("." or ".."));
    }

    private static readonly HashSet<string> TrustedOrNaSignatureStatuses =
        new(StringComparer.Ordinal) { "Trusted", "NotApplicable" };

    /// <summary>
    /// Step 14 of docs/PLAN-SYSTEM-NOISE-FILTERING.md §7.7. 231 of 238 Scheduled Tasks rows on the
    /// measured host sit genuinely inside Task Scheduler's reserved <c>\Microsoft\</c> namespace — the
    /// same "distro-shipped, not user-installed" shape the Linux Installed Applications rewrite solved,
    /// transplanted onto Windows' own task-path convention.
    ///
    /// Two independent conditions must BOTH hold, and the second is why this is safe: a signature that
    /// is Trusted or has no Exec action to check at all (COM-handler-only maintenance tasks legitimately
    /// carry no binary), AND — critically — <c>risk_indicator</c> is null. <c>AuthenticodeVerifier</c>
    /// already flags a genuinely Microsoft-signed binary invoked from a user-writable location as
    /// masquerading even though it is validly signed (measured: 4 of the 90 Trusted \Microsoft\ tasks
    /// carry exactly this), so excluding by signature status alone would have hidden the one thing this
    /// collector already flags as suspicious. This rule only ever hides a Trusted/NotApplicable row that
    /// carries NO risk_indicator at all.
    /// </summary>
    private static string? ScheduledTaskMicrosoftNoiseReason(Fact fact)
    {
        if (!string.Equals(fact.SubArtifact, "Scheduled Tasks", StringComparison.Ordinal))
            return null;
        if (!IsGenuineMicrosoftTaskPath(fact.Fields.GetValueOrDefault("task_name")))
            return null;
        var signature = fact.Fields.GetValueOrDefault("signature_status");
        if (signature is null || !TrustedOrNaSignatureStatuses.Contains(signature))
            return null;
        if (!string.IsNullOrEmpty(fact.Fields.GetValueOrDefault("risk_indicator")))
            return null;

        return "This task's full path sits inside Task Scheduler's own reserved \\Microsoft\\ " +
            "namespace — Windows' own maintenance-task convention, the same shape the Linux Installed " +
            "Applications pass already solved for distro-shipped packages. Its binary signature is " +
            "Trusted (or the task has no Exec action to check at all), and this collector's own " +
            "masquerading check found nothing to flag. REMOVED from this run's output, not hidden. A task " +
            "with an Unreadable signature, or one " +
            "carrying ANY risk_indicator — a genuinely signed binary invoked from a user-writable " +
            "location is exactly what masquerading looks like even with a valid signature — is never " +
            "classified this way, whatever its path.";
    }

    private static Fact WithNoise(Fact fact, string noiseClass, string reason)
    {
        var fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal)
        {
            [NoiseClassField] = noiseClass,
            [NoiseReasonField] = reason,
        };
        return fact with { Fields = fields };
    }

    /// <summary>
    /// A rule plus, when its glob has the <c>**/literal/segments/**</c> shape every shipped rule
    /// uses, the two ordinal-ignore-case substring tests that are exactly equivalent to it. Compiled
    /// once per run rather than per fact: <see cref="GlobMatches"/> backtracks character by character
    /// through <c>char.ToLowerInvariant</c>, and at 39 rules x 10 path fields x 683k facts that
    /// measured 15-36 s of a full Windows Lab sweep on its own. Any other shape (a <c>*</c> or
    /// <c>?</c> in the middle, a suffix rule) keeps the general matcher — this is a fast path, not a
    /// replacement, and <c>NoiseGlobFastPathTests</c> holds the two to the same answers.
    /// </summary>
    /// <param name="Rule">The rule as loaded.</param>
    /// <param name="Contains">"/a/b/" — the glob's literal middle with its separators, or null when
    /// the glob is not of the fast-path shape.</param>
    /// <param name="Prefix">"a/b/" — the same without the leading separator, for a path that starts
    /// with the segment rather than containing it (the leading <c>**/</c> matches empty).</param>
    internal sealed record CompiledRule(NoiseRule Rule, string? Contains, string? Prefix)
    {
        /// <summary>The noise_reason this rule stamps. Constant per rule, so it is built once here
        /// rather than interpolated per matched fact — on a sweep where most facts match a churn
        /// rule that was 683k identical strings allocated for nothing.</summary>
        public string Reason { get; } = $"[{Rule.Id}] {Rule.Reason}";

        public static CompiledRule Compile(NoiseRule rule)
        {
            var glob = rule.Glob;
            // "**/x/**" is the shortest shape with a non-empty middle.
            // ASCII-only on purpose: the general matcher folds case with char.ToLowerInvariant and
            // the fast path with OrdinalIgnoreCase, and those two disagree on a few non-ASCII pairs.
            // Every shipped rule is an ASCII directory name; an operator rule that is not simply
            // keeps the general matcher rather than quietly classifying differently.
            if (glob.Length >= 7
                && glob.StartsWith("**/", StringComparison.Ordinal)
                && glob.EndsWith("/**", StringComparison.Ordinal)
                && glob.AsSpan(3, glob.Length - 6).IndexOfAny('*', '?') < 0
                && System.Text.Ascii.IsValid(glob.AsSpan(3, glob.Length - 6)))
                return new CompiledRule(rule, glob[2..^2], glob[3..^2]);
            return new CompiledRule(rule, null, null);
        }

        public bool Matches(string normalizedPath) =>
            Contains is null
                ? GlobMatches(Rule.Glob, normalizedPath)
                : normalizedPath.StartsWith(Prefix!, StringComparison.OrdinalIgnoreCase)
                  || normalizedPath.Contains(Contains, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True for a path the path rules would stamp as system churn were it an extracted document; only the rules of the path's own OS (by its shape) and the OS-agnostic ones apply.</summary>
    internal static Func<string, bool> DocumentPathIsNoise(string sidecarBaseDirectory)
    {
        var all = LoadRules(sidecarBaseDirectory).Set.Rules;
        var byOs = new Dictionary<HostOs, List<CompiledRule>>();
        foreach (var os in new[] { HostOs.Windows, HostOs.MacOS, HostOs.Linux })
            byOs[os] = all.Where(r => string.IsNullOrWhiteSpace(r.Os) || string.Equals(r.Os, os.ToString(), StringComparison.OrdinalIgnoreCase)).Select(CompiledRule.Compile).ToList();
        return p => MatchPathRule(new Fact(ContentExtractionModuleId, "Document Content", FactClassification.SystemContextMetric, new Dictionary<string, string?> { ["path"] = p }, null), byOs[PathOs(p)]) is not null;
    }

    /// <summary>The OS a path's shape belongs to: a drive letter, UNC or backslash is Windows; the macOS roots (/Users, /System, /Library, /Applications, /private, /Volumes) are macOS; anything else Linux.</summary>
    private static HostOs PathOs(string p) =>
        p.Contains('\\') || (p.Length > 1 && p[1] == ':') ? HostOs.Windows
        : p.StartsWith("/Users/", StringComparison.Ordinal) || p.StartsWith("/System/", StringComparison.Ordinal) || p.StartsWith("/Library/", StringComparison.Ordinal) || p.StartsWith("/Applications/", StringComparison.Ordinal) || p.StartsWith("/private/", StringComparison.Ordinal) || p.StartsWith("/Volumes/", StringComparison.Ordinal) ? HostOs.MacOS
        : HostOs.Linux;

    private static CompiledRule? MatchPathRule(Fact fact, IReadOnlyList<CompiledRule> rules)
    {
        // Unscoped rules stay off Spotlight rows until a real-path replay counts their hits under user folders (plan section 12 build status).
        var spotlight = string.Equals(fact.SubArtifact, "Spotlight Store", StringComparison.OrdinalIgnoreCase);
        foreach (var field in PathFields)
        {
            if (!fact.Fields.TryGetValue(field, out var value) || string.IsNullOrWhiteSpace(value))
                continue;
            var normalized = value.Replace('\\', '/');
            foreach (var rule in rules)
            {
                if (rule.Rule.Sub is { Length: > 0 } sub
                    && !string.Equals(sub, fact.SubArtifact, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (spotlight && string.IsNullOrEmpty(rule.Rule.Sub))
                    continue;
                if (rule.Matches(normalized) && !(rule.Rule.Except is { Length: > 0 } ex && GlobMatches(ex, normalized)))
                    return rule;
            }
        }
        return null;
    }

    /// <summary>
    /// Minimal, case-insensitive glob: <c>**</c> spans separators, <c>*</c> does not, <c>?</c> is one
    /// non-separator character. Deliberately not a regex compiled from the rule file — a rule file is
    /// operator-supplied data, and handing untrusted text to the regex engine is a ReDoS surface on
    /// a path that runs once per fact over a 200,000-fact set.
    /// </summary>
    internal static bool GlobMatches(string glob, string path)
    {
        return Match(glob.AsSpan(), path.AsSpan());

        static bool Match(ReadOnlySpan<char> g, ReadOnlySpan<char> p)
        {
            while (true)
            {
                if (g.IsEmpty)
                    return p.IsEmpty;

                if (g[0] == '*')
                {
                    var doubleStar = g.Length > 1 && g[1] == '*';
                    var rest = g[(doubleStar ? 2 : 1)..];
                    // Collapse a trailing separator after ** so "**/x" also matches a bare "x".
                    if (doubleStar && rest.Length > 0 && rest[0] == '/')
                    {
                        if (Match(rest[1..], p))
                            return true;
                    }
                    for (var i = 0; i <= p.Length; i++)
                    {
                        if (Match(rest, p[i..]))
                            return true;
                        // A single * must not cross a separator.
                        if (!doubleStar && i < p.Length && p[i] == '/')
                            return false;
                    }
                    return false;
                }

                if (p.IsEmpty)
                    return false;
                if (g[0] != '?' && char.ToLowerInvariant(g[0]) != char.ToLowerInvariant(p[0]))
                    return false;
                if (g[0] == '?' && p[0] == '/')
                    return false;
                g = g[1..];
                p = p[1..];
            }
        }
    }

    private static bool IsOlderThan(Fact fact, DateTimeOffset cutoff)
    {
        foreach (var field in TimeFields)
        {
            if (!fact.Fields.TryGetValue(field, out var value) || string.IsNullOrWhiteSpace(value))
                continue;
            if (DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out var parsed))
                // First parseable timestamp wins. A fact with NO parseable timestamp is never classed
                // stale: "we could not date it" must not read the same as "it is old".
                return parsed < cutoff;
        }
        return false;
    }

    internal static (NoiseRuleSet Set, string Source) LoadRules(string sidecarBaseDirectory)
    {
        var sidecar = Path.Combine(sidecarBaseDirectory, RuleFileName);
        try
        {
            if (File.Exists(sidecar))
            {
                var parsed = JsonSerializer.Deserialize(File.ReadAllText(sidecar), NoiseJsonContext.Default.NoiseRuleSet);
                if (parsed?.Rules is { Count: > 0 })
                    return (parsed, $"sidecar override '{sidecar}'");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // Fall through to the embedded set — a malformed override must not silently disable
            // classification, and must not take the run down either.
        }

        try
        {
            using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(ResourceName);
            if (stream is not null)
            {
                using var reader = new StreamReader(stream);
                var parsed = JsonSerializer.Deserialize(reader.ReadToEnd(), NoiseJsonContext.Default.NoiseRuleSet);
                if (parsed is not null)
                    return (parsed, "embedded default rule set");
            }
        }
        catch (JsonException)
        {
            // fall through
        }
        return (new NoiseRuleSet(0, new List<NoiseRule>()), "NO RULES LOADED");
    }

    private static void Disclose(
        FootprintLog footprint, string source, int ruleCount,
        Dictionary<string, int> churnCounts, Dictionary<string, int> contentNoiseCounts,
        int principalCount, int directoryCount, int lifecycleCount,
        int stockServiceCount, int stockScheduledTaskCount,
        int staleCount, DateTimeOffset? staleBefore, int totalFacts, IReadOnlyList<string> zeroDisclosed)
    {
        var churnTotal = churnCounts.Values.Sum();
        var perRule = churnCounts.Count == 0
            ? "none matched"
            : string.Join("; ", churnCounts.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}"));
        var zeroRules = zeroDisclosed.Where(id => !churnCounts.ContainsKey(id)).ToList();
        if (zeroRules.Count > 0)
            perRule += "; zero-match: " + string.Join(", ", zeroRules.Select(id => $"{id}=0"));

        footprint.Record(FootprintKind.Other, "analyzers",
            $"Noise classification (Gateway #19): {ruleCount} path rule(s) active from {source}. " +
            $"{churnTotal} of {totalFacts} fact(s) classified '{ClassSystemChurn}' (per rule: {perRule}); " +
            $"{contentNoiseCounts.Values.Sum()} extracted document body/bodies classified '{ClassSystemNoise}' " +
            $"(per reason: {(contentNoiseCounts.Count == 0 ? "none" : string.Join("; ", contentNoiseCounts.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}")))}) " +
            "— each of those was read successfully and matched NOTHING: no entity, PII, keyword or regex hit " +
            $"of any kind (they also carry '{EntityHitsField}=none', which the report offers as a filter chip). " +
            $"{principalCount} event(s) classified '{ClassServicePrincipal}' — the account they name is one " +
            "Windows created for itself (a well-known service SID, a per-service or virtual account, the " +
            "desktop/font-driver session principals, or the computer account), never a person; a FAILED " +
            "logon is never classified this way whoever it names. " +
            $"{directoryCount} file-activity row(s) classified '{ClassDirectoryRecord}' — the row describes a " +
            "FOLDER, whose timestamps move whenever any child changes, so it restates what its children " +
            "already report; a folder inside a user's own profile (outside AppData) is never classified " +
            "this way, because there the folder NAME is the evidence. " +
            $"{lifecycleCount} record(s) classified '{ClassEngineLifecycle}' — the classic 'Windows PowerShell' " +
            "channel's engine/provider lifecycle (400/403/600), which records that a session existed and never " +
            "what ran in it; event 800 and every 4103/4104 script block are never classified this way. " +
            $"{stockServiceCount} Persistence (Live Snapshot) row(s) classified '{ClassStockServiceBinary}' — " +
            "a Service whose binary the collector's own field marks INSIDE \\Windows, \\Program Files or " +
            "\\Program Files (x86); a binary in a user-writable subtree of \\Windows such as \\Windows\\Temp " +
            "or \\Windows\\Tasks is never classified this way even when nested under one of those trees, nor " +
            "is any Registry Run Key row. " +
            $"{stockScheduledTaskCount} Scheduled Tasks row(s) classified '{ClassStockScheduledTask}' — a task " +
            "genuinely inside Task Scheduler's own reserved \\Microsoft\\ namespace (every path segment " +
            "verified, not a bare string prefix) whose binary signature is Trusted or has no Exec action at " +
            "all, AND carries no masquerading risk_indicator; a task with an Unreadable signature or any " +
            "risk_indicator is never classified this way. " +
            $"{staleCount} classified '{ClassStale}'" +
            (staleBefore is null
                ? " (recency filter OFF — --since was not supplied, so no fact was classified by age)."
                : $" against a --since cutoff of {staleBefore:u}.") +
            " CLASSIFIED IS NOT REMOVED: every one of these facts is present in this report behind the " +
            "noise toggle, and present in facts.json in full. A fact an analyzer scored Medium or above " +
            "is never classified as noise at all. " +
            "WHAT THIS COUNT DOES NOT COVER, stated so a low churn count is not misread as a clean " +
            "machine. First, classification is not the only noise control: under Gateway #19 §6 some " +
            "artifacts are now DISMISSED AT COLLECTION and never become facts at all, so they cannot " +
            "appear here — each of those collectors discloses its own dismissed count separately in this " +
            "same log, and each is reversible from the CLI. Second, a path rule can only match a fact " +
            "that carries a FULL PATH: the $MFT timeline and deleted-entry walks now resolve their " +
            "records' parent chains and do emit one, but a deleted record whose parent directory was " +
            "itself deleted has no recoverable path and stays unreachable by any path rule, whatever its " +
            "real location was. The recency filter (--since), which reads their $STANDARD_INFORMATION " +
            "timestamps, is the control that still applies to those.");
    }
}

[JsonSourceGenerationOptions(PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(NoiseRuleSet))]
internal partial class NoiseJsonContext : JsonSerializerContext
{
}
