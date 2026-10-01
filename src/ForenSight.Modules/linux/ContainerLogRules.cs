using System.Text.RegularExpressions;
using ForenSight.Core;

namespace ForenSight.Modules.Linux;

/// <summary>
/// The collection rules for container stdout/stderr (Gateway #21 amendment, operator decision
/// 2026-09-02 — <c>docs/gateways/linux-container-log-volume-amendment.md</c>). This **formally
/// reverses Gateway #21 §7 Q1's "Lab = full logs"**: an unbounded container log read is no longer the
/// default in either tier.
///
/// WHY A CONTAINER LOG NEEDS ITS OWN RULE SHAPE. Every other dismissal rule in this codebase keys on a
/// field the record itself carries — a Windows event ID, journald's <c>_COMM</c>, a syslog producer, a
/// vendor file identity. A container log line carries none of that: it is
/// <c>{"log":"&lt;arbitrary string&gt;","stream":…,"time":…}</c>, a payload chosen by whatever the
/// image runs, so <c>heartbeat</c> and <c>POST /admin/upload.php 200</c> are structurally identical.
/// There is no producer to key on, so the rule has to key on the CONTENT — which is why this is an
/// explicit, enumerated, operator-approved allowlist rather than an inferred heuristic.
///
/// THE RULE, in one sentence: a log line is collected only if it matches an enumerated security
/// indicator below, and the matched rule's name is recorded on the fact.
///
/// WHAT THIS COSTS, stated plainly because it is the reason the amendment needed sign-off: the
/// keyword/PII/IoC analyzers run over COLLECTED facts, so a line no indicator matches is not merely
/// absent from the report — the matching engine never sees it. Nothing else in this tool reads
/// <c>/var/lib/docker</c>. <c>--all-container-logs</c> restores the unfiltered, uncapped read, and
/// every line's <c>source_file</c> plus the per-file <c>Container Log Summary</c> fact name exactly
/// where the complete log lives on the target so it can be recovered by hand.
///
/// WHAT IS DELIBERATELY NOT TOUCHED. Container identity, creation/start/finish/exit state, image
/// digest and reference, bind mounts, privilege and network posture, capabilities, volumes, the
/// writable upper layer and its whiteouts are collected in FULL and are unaffected by anything here.
/// They are the actor evidence and they are already bounded — five containers produced five facts on
/// the measured host. Only the unbounded artifact, the log body, is ruled.
/// </summary>
internal static class ContainerLogRules
{
    /// <summary>Default ceiling on COLLECTED lines per container log. Applied to the lines that
    /// matched an indicator, not to the raw file, so the budget is spent on security-relevant output
    /// rather than on whatever happened to be at the end of the file. Oldest matches drop first —
    /// the same "a log grows at the end, so a cap bites at the start" rule
    /// <c>UsnJrnlCollector.ReadCapped</c> and <c>LinuxTextLogReader</c> already apply.</summary>
    public const int DefaultMaxLinesPerContainer = 5_000;

    /// <summary>Upper bound on lines READ from one log file before rules run. Generous — the rules,
    /// not this, are what bounds the output — but a still-growing json-file log has no natural size
    /// and Docker's default driver applies no rotation limit unless one is configured.</summary>
    public const int MaxLinesScannedPerContainer = 500_000;

    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(200);

    private static Regex Rx(string pattern) => new(pattern,
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, MatchTimeout);

    /// <summary>One named security indicator. <paramref name="Name"/> is written onto every fact the
    /// rule keeps, so an examiner can always say which rule admitted a line and re-run the same rule
    /// against the original file.</summary>
    private sealed record Indicator(string Name, Regex Pattern, string Rationale);

    /// <summary>
    /// The enumerated allowlist. Ordered most-specific first, because the FIRST match names the fact —
    /// a line reading "sudo: authentication failure" should be labelled as the authentication failure
    /// it is, not caught by the broad error/fault sweep at the bottom.
    /// </summary>
    private static readonly Indicator[] Indicators =
    {
        // ---- credential material in output. Highest value: a secret in a log is both the finding
        // and the exposure, and it is the one category where the line itself is the evidence.
        new("secret-exposure",
            Rx(@"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE\s+KEY|" +
               @"\bAKIA[0-9A-Z]{16}\b|\bASIA[0-9A-Z]{16}\b|\bghp_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|" +
               // Both a leading AND a trailing sub-token, because real credential variables carry the
               // keyword in the MIDDLE: AWS_SECRET_ACCESS_KEY was missed on a real host by a rule that
               // anchored \bsecret\b, since '_' is a word character and there is no boundary there.
               @"\b[\w.-]*(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|apikey|" +
               @"access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret|credential)[\w.-]*\s*[=:]\s*\S|" +
               @"\bAuthorization\s*:\s*(?:Bearer|Basic)\s+\S"),
            "a credential, private key or bearer token printed into the container's own output"),

        // ---- authentication and authorization refusal. The classic account-attack trail.
        new("auth-failure",
            Rx(@"\bauthentication\s+(?:fail(?:ure|ed)?|error)|\bauth(?:entication)?\s+denied|" +
               @"\bfailed\s+password\b|\blogin\s+(?:fail(?:ed|ure)|incorrect)|\binvalid\s+(?:user|password|credentials|token|signature)\b|" +
               @"\bincorrect\s+password\b|\bbad\s+credentials\b|\bunauthori[sz]ed\b|\bforbidden\b|" +
               @"\bpermission\s+denied\b|\baccess\s+denied\b|\bpam_unix\b|\bpam_authenticate\b|" +
               // A BARE 401/403 is a three-digit number, not a status code. Found by probing the
               // ruleset against 200,000 synthetic lines: "LOGLINE-401" and "LOGLINE-403" were
               // being reported as authentication failures. Require the context a real log carries.
               @"\b(?:401|403)\s+(?:Unauthori[sz]ed|Forbidden)\b|\bstatus(?:[_-]?code)?\s*[=:]\s*(?:401|403)\b|" +
               @"\bHTTP/\d(?:\.\d)?""?\s+(?:401|403)\b|""\s+(?:401|403)\s+\d|" +
               @"\bAccessDenied\b|\bNotAuthorized\b"),
            "a rejected authentication or authorization decision"),

        // ---- privilege escalation. Inside a container these are what turns a foothold into root.
        new("privilege-escalation",
            Rx(@"\bsudo\b|\bsu:\s|\bsu\s+-\b|\bpkexec\b|\bdoas\b|\bsetuid\b|\bsetcap\b|" +
               @"\bchmod\s+(?:\+s|[0-7]?[2467][0-7]{3})\b|\buser(?:add|mod|del)\b|\badduser\b|\bgpasswd\b|\bpasswd\b|" +
               @"\buid=0\b|\beuid=0\b|\bCAP_(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_OVERRIDE|SETUID|NET_ADMIN)\b|" +
               @"--privileged\b|\bprivilege\s+escalation\b|/etc/(?:sudoers|shadow|passwd)\b"),
            "an attempt to acquire or grant privileges beyond the container's own user"),

        // ---- container escape. The break-out primitives, all of which are documented CVE routes.
        new("container-escape",
            Rx(@"/(?:var/)?run/docker\.sock|\bdocker\.sock\b|\bcontainerd\.sock\b|\bcrio\.sock\b|" +
               @"\brelease_agent\b|\bnotify_on_release\b|\bnsenter\b|\bunshare\b|\bchroot\b|\bpivot_root\b|" +
               @"/proc/(?:self|1)/(?:exe|environ|root|cgroup|mem)|/host(?:/|\b)|\bhostPID\b|\bhostNetwork\b|" +
               @"\bmount\s+(?:-t\s+)?(?:proc|sysfs|cgroup|overlay)\b|\bCVE-\d{4}-\d{4,}"),
            "a container break-out primitive: the runtime socket, a namespace escape, or a host mount"),

        // ---- interactive shell and remote-payload execution: the LOLBins an operator drops in.
        new("shell-execution",
            Rx(@"/bin/(?:ba|da|z|a|k)?sh\b|\b(?:ba|z|k|a)?sh\s+-[a-z]*[ci]\b|\bexecve\b|\bsystem\(\s*[""']|" +
               @"/dev/tcp/|\bmkfifo\b|\bsocat\b|\bncat\b|\bnc\s+-[a-z]*e\b|\bbash\s+-i\b|" +
               @"\b(?:python[0-9.]*\s+-c|perl\s+-e|ruby\s+-e|php\s+-r|node\s+-e)\b|" +
               @"\bbase64\s+(?:-d|--decode)\b|\b(?:curl|wget)\b|\bpowershell\b|\bInvoke-Expression\b|\beval\s*\("),
            "shell, interpreter or remote-payload execution inside the container"),

        // ---- web application attack surface. Docker's commonest workload is a web service, so this
        // is where a remote actor's actions actually land.
        new("web-attack",
            Rx(@"\b(?:GET|POST|PUT|DELETE|HEAD|PATCH)\s+[^\s""]*/(?:admin|upload|login|wp-admin|wp-login|" +
               @"phpmyadmin|pma|adminer|manager/html|actuator|console|shell|cmd|debug|solr|jenkins)\b|" +
               // Anchored to an actual request: a path merely CONTAINING /.ssh/ is not a web attack —
               // /root/.ssh/authorized_keys is persistence, and the persistence rule should name it.
               @"\b(?:GET|POST|PUT|HEAD|PATCH|DELETE)\s+\S*/\.(?:env|git/|aws/|ssh/|htpasswd)\b|" +
               @"\.\./\.\.|%2e%2e|%252e|\.\.%2f|" +
               @"\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|'\s*or\s*'|\bsleep\(\d|\bbenchmark\(|" +
               @"<script\b|javascript:|\bonerror\s*=|" +
               @"\b(?:sqlmap|nikto|nmap|dirbuster|gobuster|feroxbuster|wpscan|hydra|metasploit)\b|" +
               @"/cgi-bin/|\.php\?[^\s]*\b(?:cmd|exec|system|shell)=|\b(?:c99|r57|b374k|webshell)\b"),
            "a request against an administrative endpoint, or a recognised web-exploitation pattern"),

        // ---- persistence written from inside the container.
        new("persistence",
            Rx(@"\bcrontab\b|/etc/cron|/var/spool/cron|\bauthorized_keys\b|/etc/rc\.local|" +
               @"\bsystemctl\s+(?:enable|start|daemon-reload)\b|/etc/systemd/system|" +
               @"\bld\.so\.preload\b|\bLD_PRELOAD\b|/etc/ld\.so\.conf"),
            "a persistence mechanism being written or enabled"),

        // ---- staging and exfiltration channels.
        new("exfiltration",
            Rx(@"\b(?:scp|sftp|rsync|tftp)\b|\.onion\b|\btorsocks\b|\bngrok\b|" +
               @"\b(?:pastebin\.com|transfer\.sh|file\.io|0x0\.st|termbin\.com|requestbin|burpcollaborator|interact\.sh)\b|" +
               @"\bexfil(?:trat)?\w*\b|\btar\s+(?:-\w*c|\bcz)\w*\s"),
            "a transfer channel or paste service commonly used to move data off a host"),

        // ---- faults. Deliberately the BROADEST rule and deliberately LAST, so anything the specific
        // rules above already recognise is labelled by them instead. The operator asked for
        // error/failed/denied by name; they are kept whole-word so "0 errors" still matches but
        // "terrorist"/"unfailing" do not.
        new("error-fault",
            Rx(@"\berror\b|\berrors\b|\bfail(?:ed|ure|s)?\b|\bfatal\b|\bpanic\b|\bexception\b|\btraceback\b|" +
               @"\bsegfault\b|\bsegmentation\s+fault\b|\bcore\s+dumped\b|\bstack\s+trace\b|" +
               @"\bdenied\b|\brefused\b|\brejected\b|\bcritical\b|\bemerg(?:ency)?\b|\balert\b|" +
               @"\bOOM(?:Killed)?\b|\bout\s+of\s+memory\b|\bkilled\b|\bcrash(?:ed|loop)?\b|\b5\d{2}\s+(?:internal|error)"),
            "an error, fault or refusal — the broad sweep the operator asked for by name"),
    };

    /// <summary>
    /// Static operational no-ops: a line whose ENTIRE content is a liveness token or a bare
    /// counter-plus-filler. Anchored whole-line by design — a substring rule here would eat
    /// "healthcheck failed", which is a real finding.
    ///
    /// These are counted SEPARATELY from "matched no indicator" purely so the disclosure can say how
    /// much of a log was pure liveness chatter. They are checked AFTER the indicator pass, never
    /// before, so a noise-shaped line that also carries an indicator is still kept.
    /// </summary>
    private static readonly Regex[] OperationalNoise =
    {
        // Liveness tokens emitted on a timer. Measured on the project's own Ubuntu VM: 1,411
        // consecutive "heartbeat" lines from one container.
        Rx(@"^(?:heartbeat|ping|pong|ok|alive|ready|healthy|noop|idle|tick|\.)\.?$"),
        // Health-probe results that report success. A FAILING probe is not matched here, and is
        // picked up by auth-failure/error-fault above.
        Rx(@"^(?:health(?:\s*check)?|healthz|readiness|liveness|probe)\b[\s:=-]*(?:ok|pass(?:ed)?|healthy|up|200|true)?\.?$"),
        Rx(@"^(?:GET|HEAD)\s+/(?:health[a-z]*|readyz|livez|ping|status|metrics)\b[^\s]*\s.*\b(?:200|204)\b"),
        // A bare "<NAME>-<sequence> <single filler token>" line: an identifier, a counter, and one
        // unpunctuated word. Real application output carries a timestamp, a level, a colon or a
        // sentence; this shape is a generator. Observed as this project's own load-test fixture
        // ("LOGLINE-19999 padding-padding-padding-padding", 20,001 lines), which is what made the
        // shape visible — but the rule describes the shape, not the fixture.
        Rx(@"^[A-Za-z][\w.]*-\d+(?:\s+[\w.-]+)?$"),
    };

    // Pay each compiled regex's one-time JIT here so the 200ms hostile-input guard never fires on the JIT of a first real line under CPU load and silently drops it.
    static ContainerLogRules()
    {
        foreach (var rx in Indicators.Select(i => i.Pattern).Concat(OperationalNoise))
        {
            try { rx.IsMatch("warm-up"); }
            catch (RegexMatchTimeoutException) { }
        }
    }

    /// <summary>Why a line was not collected — kept apart so the footprint can distinguish "this log
    /// was liveness chatter" from "this log had content, none of it security-relevant".</summary>
    public enum Outcome { Kept, OperationalNoise, NoIndicator }

    /// <summary>Classify one log message. Indicators are evaluated FIRST: a line that looks like
    /// noise but carries an indicator ("healthcheck failed") is kept.</summary>
    public static Outcome Classify(string? message, out string? matchedRule)
    {
        matchedRule = null;
        if (string.IsNullOrWhiteSpace(message))
            return Outcome.OperationalNoise;

        foreach (var indicator in Indicators)
        {
            try
            {
                if (!indicator.Pattern.IsMatch(message))
                    continue;
            }
            catch (RegexMatchTimeoutException)
            {
                // Same posture as every other parser here: a hostile input degrades this ONE test,
                // it never aborts the walk. A line that times out is treated as unmatched by this
                // rule and still offered to the remaining ones.
                continue;
            }
            matchedRule = indicator.Name;
            return Outcome.Kept;
        }

        foreach (var noise in OperationalNoise)
        {
            try
            {
                if (noise.IsMatch(message.Trim()))
                    return Outcome.OperationalNoise;
            }
            catch (RegexMatchTimeoutException) { }
        }
        return Outcome.NoIndicator;
    }

    /// <summary>Every rule name and what it recognises — printed into the footprint so the ruleset an
    /// exhibit was produced under is stated in the exhibit, not just in the source.</summary>
    public static IEnumerable<(string Name, string Rationale)> Describe() =>
        Indicators.Select(i => (i.Name, i.Rationale));

    /// <summary>Per-log-file counts, so every file can state exactly what it contributed.</summary>
    public sealed class Tally
    {
        public int Scanned { get; private set; }
        public int Kept { get; private set; }
        public int NoiseDropped { get; private set; }
        public int NoIndicatorDropped { get; private set; }
        public int CappedOut { get; set; }
        public Dictionary<string, int> ByRule { get; } = new(StringComparer.Ordinal);

        public void Record(Outcome outcome, string? matchedRule)
        {
            Scanned++;
            switch (outcome)
            {
                case Outcome.Kept:
                    Kept++;
                    if (matchedRule is not null)
                        ByRule[matchedRule] = ByRule.GetValueOrDefault(matchedRule) + 1;
                    break;
                case Outcome.OperationalNoise: NoiseDropped++; break;
                default: NoIndicatorDropped++; break;
            }
        }

        /// <summary>The footprint sentence for one container's log.</summary>
        public string DescribeFile(string sub, string containerId, string logPath, long fileBytes, bool readTruncated)
        {
            var byRule = ByRule.Count == 0
                ? "no rule matched"
                : string.Join(", ", ByRule.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value:N0}"));

            return $"{sub}: container {containerId} — '{logPath}' ({fileBytes:N0} bytes on the target" +
                   (readTruncated ? $", of which only the newest {Scanned:N0} line(s) were read" : $", {Scanned:N0} line(s)") +
                   $"). {Kept:N0} line(s) collected: {byRule}. " +
                   $"{NoIndicatorDropped:N0} line(s) matched NO security indicator and {NoiseDropped:N0} were static " +
                   "operational chatter (liveness/health tokens, bare counter lines); neither is in facts.json." +
                   (CappedOut > 0
                       ? $" A further {CappedOut:N0} MATCHING line(s) exceeded the " +
                         $"{DefaultMaxLinesPerContainer:N0}-line per-container cap and were dropped OLDEST-FIRST, so " +
                         "this log's collected window is truncated at its start, not its end."
                       : string.Empty) +
                   " Container stdout/stderr is application output, not a record of an actor's action, so it is " +
                   "collected only where a rule says the line evidences one (Gateway #21 amendment, 2026-09-02). " +
                   "The complete log is at the path above on the target; --all-container-logs collects it in full.";
        }
    }

    /// <summary>The per-file metadata fact required by the amendment: the ORIGINAL file's shape and
    /// exactly what the rules did to it. One per container log, so it is bounded, and it is the record
    /// that lets an examiner go and fetch the full log by hand.</summary>
    public const string SummarySub = "Container Log Summary";

    public static Fact BuildSummaryFact(
        string moduleId, string runtime, string containerId, string logPath,
        long fileBytes, int totalLines, bool readTruncated, Tally tally, bool rulesApplied) =>
        new(moduleId, SummarySub, FactClassification.SystemContextMetric,
            new Dictionary<string, string?>
            {
                ["runtime"] = runtime,
                ["container_id"] = containerId,
                // The absolute path ON THE TARGET, so the complete log can be retrieved by hand.
                ["source_file"] = logPath,
                ["total_lines"] = totalLines.ToString(),
                ["size_bytes"] = fileBytes >= 0 ? fileBytes.ToString() : null,
                ["lines_scanned"] = tally.Scanned.ToString(),
                ["lines_collected"] = tally.Kept.ToString(),
                ["dropped_no_indicator"] = tally.NoIndicatorDropped.ToString(),
                ["dropped_operational_noise"] = tally.NoiseDropped.ToString(),
                ["dropped_over_cap"] = tally.CappedOut.ToString(),
                // True when ANYTHING about this log is not in the fact set — a read bound, a rule, or
                // the per-container cap. One flag an examiner can filter on.
                ["truncated"] = (readTruncated || tally.NoIndicatorDropped > 0 || tally.NoiseDropped > 0 || tally.CappedOut > 0)
                    ? "true" : "false",
                ["read_truncated"] = readTruncated ? "true" : "false",
                ["rules_applied"] = rulesApplied ? "true" : "false",
                ["matched_rules"] = tally.ByRule.Count == 0
                    ? null
                    : string.Join(";", tally.ByRule.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key}={kv.Value}")),
                ["max_lines_per_container"] = rulesApplied ? DefaultMaxLinesPerContainer.ToString() : null,
            });

    /// <summary>
    /// Run the ruleset over one log file's lines and return the lines to emit, newest-last.
    ///
    /// Rules are applied to EVERY readable line, and the cap is applied to what MATCHED — not to the
    /// raw file. That spends the per-container budget on security-relevant output instead of on
    /// whatever happened to sit at the end of the file, and it means an indicator 200,000 lines back
    /// is still found. The cap then drops the OLDEST matches, so the collected window is truncated at
    /// its start.
    /// </summary>
    /// <param name="messageOf">Pulls the human-readable message out of one raw line — the two runtimes
    /// wrap it differently (Docker JSON-lines vs. podman CRI), and the rules must see the message, not
    /// the wrapper.</param>
    public static List<(string Raw, string? MatchedRule)> Apply(
        IReadOnlyList<string> lines, Func<string, string?> messageOf, bool rulesApplied, Tally tally)
    {
        var kept = new List<(string Raw, string? MatchedRule)>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0)
                continue;

            if (!rulesApplied)
            {
                tally.Record(Outcome.Kept, null);
                kept.Add((raw, null));
                continue;
            }

            var outcome = Classify(messageOf(raw), out var matchedRule);
            tally.Record(outcome, matchedRule);
            if (outcome == Outcome.Kept)
                kept.Add((raw, matchedRule));
        }

        if (rulesApplied && kept.Count > DefaultMaxLinesPerContainer)
        {
            tally.CappedOut = kept.Count - DefaultMaxLinesPerContainer;
            kept.RemoveRange(0, tally.CappedOut); // oldest matches drop first
        }
        return kept;
    }

    /// <summary>The one-per-scan disclosure of the ruleset itself.</summary>
    public static void DiscloseRuleset(string moduleId, string sub, CollectionContext context)
    {
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{sub}: container log lines are collected under an ENUMERATED SECURITY-INDICATOR RULESET, which " +
            "formally supersedes Gateway #21 §7 Q1 ('Lab = full logs') by operator decision 2026-09-02. A line " +
            "is collected only if it matches one of these rules, and the rule that matched is recorded on the " +
            "fact as 'matched_rule': " +
            string.Join("; ", Describe().Select(r => $"{r.Name} — {r.Rationale}")) +
            $". Collected lines are then capped at {DefaultMaxLinesPerContainer:N0} per container, oldest first. " +
            "THE LIMITATION, stated rather than implied: the keyword/PII/known-hash analyzers run over collected " +
            "facts, so a log line no rule matched is not merely absent from the report — it was never offered to " +
            "the matching engine, and nothing else in this tool reads the container storage root. Each fact's " +
            "'source_file' and each log's 'Container Log Summary' name where the complete log sits on the target. " +
            "Re-run with --all-container-logs for the unfiltered, uncapped read. Container identity, lifecycle, " +
            "image, bind mounts, privilege/network posture, volumes, the writable upper layer and its whiteouts " +
            "are NOT affected by any of this and are collected in full.");
    }
}
