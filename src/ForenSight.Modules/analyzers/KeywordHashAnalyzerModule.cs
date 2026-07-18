using ForenSight.Core;

namespace ForenSight.Modules.Analyzers;

/// <summary>
/// Keyword Hits + Hash Matching — the first analyzer module (Gateway Review #4,
/// docs/gateways/keyword-hash.md, approved 2026-07-18, Option C + YARA/pre-packaged-DB rider).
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
/// Critical (CSAM) is never emitted here (§0.3) — reserved for the separately gated CSAM module.
/// </summary>
/// <summary>
/// The resolved cross-algorithm hash verdict for one fact (fix A2). <see cref="Conflict"/> true
/// means sha256 and md5 disagreed (one known-good, the other known-bad) — <see cref="Outcome"/>
/// is then always <see cref="HashMatchOutcome.KnownBad"/> and <see cref="SetName"/> is null
/// (deliberately: neither single set "owns" a conflicting verdict), with <see cref="Note"/>
/// carrying the human-readable "conflicting hashset verdicts (...)" explanation.
/// </summary>
internal readonly record struct HashVerdict(
    HashMatchOutcome Outcome,
    string? SetName,
    Severity? Severity,
    HashAlgoKind? Algo,
    bool Conflict,
    string? Note);

public sealed class KeywordHashAnalyzerModule : IAnalyzerModule
{
    public string Id => "analyzers.keywordhash";
    public string DisplayName => "Keyword Hits + Hash Matching";

    // Bounded excerpt length for a matched value landing in a finding's Fields — a user regex
    // list can carry a greedy pattern that spans a huge chunk of a large text field; capping here
    // is the "matched excerpts are length-capped" rule from the gateway (§4 Option C).
    private const int MaxExcerptLength = 256;

    // Extensions a YARA residue candidate must have — bounds the tier to the file classes the
    // curated rule set actually targets (executables/scripts/archives/documents), per §4A "a
    // scannable class (bounded by extension/magic + a size cap)".
    private static readonly HashSet<string> YaraCandidateExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".so", ".dylib", ".scr", ".bat", ".cmd", ".ps1", ".sh",
        ".py", ".js", ".vbs", ".jar", ".zip", ".7z", ".rar",
        ".doc", ".docx", ".xls", ".xlsx", ".pdf", ".rtf",
    };

    private const long MaxYaraCandidateSizeBytes = 64 * 1024 * 1024;
    private const int MaxYaraCandidatesPerBatch = 200; // amortize spawn cost without one unbounded invocation

    public async Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken)
    {
        var findings = new List<Fact>();
        var keywordLists = KeywordListLoader.LoadKeywordLists(context, Id);
        var regexLists = KeywordListLoader.LoadRegexLists(context, Id);
        using var hashMatcher = HashMatcher.Load(context, Id);
        hashMatcher.DiscloseMemoryFootprint(context.Footprint, Id); // M2(b)

        var suppressedCount = 0;
        var yaraCandidates = new List<(string Path, string Md5OrSha256, HashAlgoKind Algo)>();
        var yaraCandidatesDropped = 0;

        foreach (var fact in context.Facts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var findingsBefore = findings.Count;

            // ---- keyword/regex/PII text matching over every string field this fact carries ----
            foreach (var (fieldName, value) in fact.Fields)
            {
                if (string.IsNullOrEmpty(value))
                    continue;

                foreach (var list in keywordLists)
                {
                    foreach (var hit in list.FindMatches(value))
                        findings.Add(BuildFinding(fact, fieldName, "keyword", list.Name, hit.MatchedValue, list.Severity));
                }

                foreach (var list in regexLists)
                {
                    foreach (var hit in list.FindMatches(value))
                        findings.Add(BuildFinding(fact, fieldName, "regex", list.Name, hit.MatchedValue, list.Severity));
                }

                foreach (var hit in PiiEngine.FindMatches(value))
                {
                    var severity = hit.ChecksumValid ? Severity.High : Severity.Medium;
                    findings.Add(BuildPiiFinding(fact, fieldName, hit, severity));
                }
            }

            // ---- hash matching: known-good suppression checked before known-bad (§4A); both
            // algorithms are evaluated (A2) so a sha256 known-bad can never silently override an
            // md5 known-good (or vice versa) without the conflict surfacing. ---------------------
            if (hashMatcher.HasAnySets)
            {
                var verdict = MatchFactHashes(hashMatcher, fact);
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
                else if (fact.Fields.TryGetValue("path", out var path) && !string.IsNullOrEmpty(path))
                {
                    // Unresolved residue — a YARA candidate if it's a scannable class within cap.
                    var ext = Path.GetExtension(path);
                    var withinSizeCap = !fact.Fields.TryGetValue("size_bytes", out var sizeText)
                        || !long.TryParse(sizeText, out var size)
                        || size <= MaxYaraCandidateSizeBytes;
                    if (verdict.Algo is not null && YaraCandidateExtensions.Contains(ext) && withinSizeCap)
                    {
                        if (yaraCandidates.Count < MaxYaraCandidatesPerBatch)
                        {
                            var hashField = verdict.Algo == HashAlgoKind.Sha256 ? fact.Fields["sha256"]! : fact.Fields["md5"]!;
                            yaraCandidates.Add((path, hashField, verdict.Algo.Value));
                        }
                        else
                        {
                            yaraCandidatesDropped++; // M2(d) — counted, disclosed below, never silent
                        }
                    }
                }
            }

            context.Progress.ReportItems(1);
            var newHits = findings.Count - findingsBefore;
            if (newHits > 0)
                context.Progress.ReportHits(newHits);
        }

        if (suppressedCount > 0)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Keyword/Hash: known-good suppression matched {suppressedCount} fact(s) — no finding emitted for those (Planning.md §7 Known-Good Suppression: counted, never silently dropped).");
        }

        if (yaraCandidatesDropped > 0)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Keyword/Hash: {yaraCandidatesDropped} additional YARA candidate(s) exceeded the " +
                $"{MaxYaraCandidatesPerBatch}-per-run batch cap and were NOT scanned — this is a real coverage " +
                "gap for this run, not a silent one (§0.2 honest disclosure).");
        }

        // ---- YARA tier — only the unresolved residue, and only if the sidecar is provisioned ---
        if (yaraCandidates.Count > 0)
        {
            var yaraBinary = ResolveYaraBinary(context);
            var rulesFile = ResolveYaraRules(context);
            if (yaraBinary is not null && rulesFile is not null)
            {
                DiscloseYaraSidecar(context, yaraBinary, rulesFile); // M2(c)
                var hits = await YaraRunner.ScanAsync(
                    yaraBinary, rulesFile, yaraCandidates.Select(c => c.Path).Distinct().ToList(), Id, context.Footprint, cancellationToken);
                foreach (var hit in hits)
                {
                    var finding = BuildYaraFinding(hit);
                    findings.Add(finding);
                    context.Progress.ReportHits(1);
                }
            }
            else
            {
                context.Footprint.Record(FootprintKind.Other, Id,
                    $"Keyword/Hash: {yaraCandidates.Count} file(s) were unresolved by the hash tiers and would " +
                    "have been YARA candidates, but no yara binary/rules were found under the sidecar 'yara/' / " +
                    "'yara-rules/' folders — YARA tier skipped for this run.");
            }
        }

        return findings;
    }

    /// <summary>
    /// A2 (locked precedence, docs/gateways/keyword-hash.md §5): both algorithms present on a
    /// fact are ALWAYS evaluated — never short-circuit on the first hit. When exactly one
    /// algorithm has a verdict, that verdict wins. When both have a verdict and AGREE, SHA256
    /// takes precedence (the stronger, less collision-prone algorithm) for which named set gets
    /// credited. When both have a verdict and DISAGREE (one known-good, the other known-bad),
    /// neither is trusted silently — this is a <see cref="HashVerdict.Conflict"/>, always
    /// surfaced as a High finding so a human examiner adjudicates rather than the engine picking
    /// a side.
    /// </summary>
    private static HashVerdict MatchFactHashes(HashMatcher matcher, Fact fact)
    {
        fact.Fields.TryGetValue("sha256", out var sha256);
        fact.Fields.TryGetValue("md5", out var md5);
        var hasSha256 = !string.IsNullOrEmpty(sha256);
        var hasMd5 = !string.IsNullOrEmpty(md5);

        var sha256Result = hasSha256 ? matcher.Match(sha256!) : (HashMatchResult?)null;
        var md5Result = hasMd5 ? matcher.Match(md5!) : (HashMatchResult?)null;
        var availableAlgo = hasSha256 ? HashAlgoKind.Sha256 : hasMd5 ? HashAlgoKind.Md5 : (HashAlgoKind?)null;

        var sha256Hit = sha256Result is { Outcome: not HashMatchOutcome.NoMatch };
        var md5Hit = md5Result is { Outcome: not HashMatchOutcome.NoMatch };

        if (sha256Hit && md5Hit && sha256Result!.Value.Outcome != md5Result!.Value.Outcome)
        {
            var note = $"conflicting hashset verdicts (md5 {DescribeOutcome(md5Result.Value.Outcome)} / " +
                       $"sha256 {DescribeOutcome(sha256Result.Value.Outcome)})";
            return new HashVerdict(HashMatchOutcome.KnownBad, null, Severity.High, HashAlgoKind.Sha256, Conflict: true, note);
        }

        if (sha256Hit)
            return new HashVerdict(sha256Result!.Value.Outcome, sha256Result.Value.SetName, sha256Result.Value.Severity, HashAlgoKind.Sha256, false, null);
        if (md5Hit)
            return new HashVerdict(md5Result!.Value.Outcome, md5Result.Value.SetName, md5Result.Value.Severity, HashAlgoKind.Md5, false, null);

        return new HashVerdict(HashMatchOutcome.NoMatch, null, null, availableAlgo, false, null);
    }

    private static string DescribeOutcome(HashMatchOutcome outcome) => outcome switch
    {
        HashMatchOutcome.Suppressed => "known-good",
        HashMatchOutcome.KnownBad => "known-bad",
        _ => "no match",
    };

    private static string? ResolveYaraBinary(AnalysisContext context)
    {
        var dir = SidecarPaths.YaraBinaryDir(context);
        var name = OperatingSystem.IsWindows() ? "yara.exe" : "yara";
        var path = Path.Combine(dir, name);
        return File.Exists(path) ? path : null;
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

    private Fact BuildFinding(Fact source, string fieldName, string matchKind, string listName, string matchedValue, Severity severity) =>
        new(Id, matchKind == "keyword" ? "Keyword Hit" : "Regex Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = matchKind,
                ["listName"] = listName,
                ["fieldName"] = fieldName,
                ["matchedValue"] = Truncate(matchedValue),
            },
            severity);

    private Fact BuildPiiFinding(Fact source, string fieldName, PiiHit hit, Severity severity) =>
        new(Id, "PII Hit", FactClassification.ThreatAnomaly,
            new Dictionary<string, string?>
            {
                ["sourceModuleId"] = source.ModuleId,
                ["sourceSubArtifact"] = source.SubArtifact,
                ["matchKind"] = $"pii:{hit.Kind}",
                ["fieldName"] = fieldName,
                ["matchedValue"] = Truncate(hit.MatchedValue),
                ["checksumValid"] = hit.ChecksumValid.ToString(),
            },
            severity);

    private Fact BuildHashFinding(Fact source, HashVerdict verdict) =>
        new(Id, verdict.Conflict ? "Hash Match (Conflict)" : "Hash Match", FactClassification.ThreatAnomaly,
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
            },
            verdict.Severity ?? Severity.High);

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

    private static string Truncate(string value) => value.Length <= MaxExcerptLength ? value : value[..MaxExcerptLength] + "…";
}
