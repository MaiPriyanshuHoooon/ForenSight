using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>One YARA rule hit on one candidate file.</summary>
internal readonly record struct YaraHit(string RuleName, string FilePath, IReadOnlyDictionary<string, string> Meta);

/// <summary>
/// One <see cref="ScanAsync"/> run: every rule hit, plus which candidate paths actually got a
/// completed scan invocation (matched or not) — a path missing from <see cref="ScannedPaths"/> was
/// never scanned at all (compile failure, wrong-architecture binary, or an invocation that threw
/// partway through the batch), which is a different fact than "scanned, no rule matched" and the
/// per-file YARA outcome (docs/PLAN-MALWARE-DETECTION-PIPELINE.md 2026-09-29 amendment) needs to
/// tell them apart.
/// </summary>
internal readonly record struct YaraScanResult(IReadOnlyList<YaraHit> Hits, IReadOnlySet<string> ScannedPaths);

/// <summary>
/// YARA content-matching tier (docs/gateways/keyword-hash.md §4A, approval rider #1) — invokes the
/// bundled per-OS yara-x CLI via <see cref="ProcessRunner"/> (argument-array only, never shell
/// string concatenation, §0.2). Runs ONLY on residue: candidates already filtered by the caller to
/// those that were neither known-good-suppressed nor known-bad-matched (§4A "hash-first,
/// YARA-last, never the bottleneck"). Absent binary/rules is a normal, expected, footprint-logged
/// skip — never a throw (§4 runtime-shape gating applied to sidecar provisioning).
///
/// Output is parsed as NDJSON, not as yara's default text lines, because the text format is
/// genuinely ambiguous and cannot be parsed correctly at all. Verified against yara-x 1.19.0:
///
///     DemoBeta [description="second rule, bracket [and] comma, chars",] sub/two,with[brackets].bin
///
/// Rule metadata is echoed raw and unescaped inside the brackets, so a "]" in any meta value ends
/// the bracket group early and the rest of it is misread as the file path; a "," in a meta value
/// splits one key into two. Paths may contain both characters, and spaces besides. YARA Forge's
/// curated rules carry prose descriptions where all of this is routine — so the failure would be
/// silent misattribution of a hit to the wrong path, in evidence. NDJSON gives one object per
/// scanned file with the path and meta as structured values, and needs no escaping rules.
/// </summary>
internal static class YaraRunner
{
    // Concurrent yara-x children per scan; each is a short single-file process.
    private const int YaraLanes = 4;
    internal static TimeSpan PerFileTimeout = TimeSpan.FromSeconds(30);   // test seam

    public static async Task<YaraScanResult> ScanAsync(
        string yaraBinaryPath,
        string rulesPath,
        IReadOnlyList<string> candidatePaths,
        string moduleId,
        FootprintLog footprint,
        CancellationToken ct,
        string scratchDirectory)
    {
        if (candidatePaths.Count == 0)
            return new YaraScanResult(Array.Empty<YaraHit>(), new HashSet<string>());

        if (!File.Exists(yaraBinaryPath) || !File.Exists(rulesPath))
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"YARA: tier skipped — binary ('{yaraBinaryPath}') or rules file ('{rulesPath}') not present on " +
                "the USB sidecar. Curated rules + the per-OS yara binary are lab-side provisioning (out of this " +
                "module's build scope) — an absent sidecar is a normal shape, " +
                "not a failure; the hash and keyword/PII tiers still ran.");
            return new YaraScanResult(Array.Empty<YaraHit>(), new HashSet<string>());
        }

        // ---- one compile, then one invocation PER FILE ------------------------------------
        // yara-x's CLI is `yr scan <RULES_PATH>... <TARGET_PATH>`: every positional except the
        // LAST is a rules path. Passing a batch of candidates after the rules file therefore does
        // not scan them — yara-x tries to PARSE them as YARA source and exits 1 with
        // "expecting import statement or rule definition". Verified against 1.19.0 on a real host.
        // So the batch has to be a loop, and the cost that batching existed to amortize has to be
        // removed a different way: compiling the 7.4 MB curated rule set takes ~2.4s, which per
        // file would be 6.7 hours over 10,000 candidates. Compiled once up front and reused via
        // "-C", each file costs ~165ms instead.
        //
        // Compiled rules go to the run's scratch root inside --output (deleted below and at run end).
        Directory.CreateDirectory(scratchDirectory);
        var compiled = Path.Combine(scratchDirectory, $"forensight-yara-{Guid.NewGuid():N}.yarc");
        var hits = new List<YaraHit>();
        var scanned = new HashSet<string>();

        try
        {
            var (compileExit, _, compileErr) = await ProcessRunner.RunAsync(
                yaraBinaryPath, new List<string> { "compile", "-o", compiled, rulesPath },
                moduleId, "YARA", footprint, ct, timeout: TimeSpan.FromMinutes(2), tempDirectory: scratchDirectory);

            if (compileExit != 0 || !File.Exists(compiled))
            {
                // A rule set that will not compile is an operator/provisioning problem, and the
                // whole tier is inert for the run — say so with the reason rather than reporting
                // an empty result that looks like "scanned everything, found nothing".
                footprint.Record(FootprintKind.Other, moduleId,
                    $"YARA: tier skipped — '{Path.GetFileName(rulesPath)}' failed to compile (exit {compileExit}). " +
                    $"No file was scanned by this tier. First error: {FirstLine(compileErr)}");
                return new YaraScanResult(Array.Empty<YaraHit>(), new HashSet<string>());
            }

            // Four lanes, each its own child; outputs land by candidate index so hit order equals the serial loop's.
            var outputs = new string?[candidatePaths.Count];
            var wall = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                await Parallel.ForEachAsync(
                    Enumerable.Range(0, candidatePaths.Count),
                    new ParallelOptions { MaxDegreeOfParallelism = YaraLanes, CancellationToken = ct },
                    async (i, token) =>
                    {
                        try
                        {
                            var (_, stdout, _) = await ProcessRunner.RunAsync(
                                yaraBinaryPath,
                                new List<string> { "scan", "-C", "-m", "--output-format=ndjson", compiled, "--", candidatePaths[i] },
                                moduleId, "YARA", footprint, token, timeout: PerFileTimeout, tempDirectory: scratchDirectory);
                            // A completed invocation (any exit code) means this candidate WAS scanned, even with no hit.
                            outputs[i] = stdout;
                        }
                        // One file's 30 s timeout or output-cap overrun must not cancel the sibling lanes; it stays unscanned (outputs[i] null).
                        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
                        {
                            footprint.Record(FootprintKind.Other, moduleId,
                                $"YARA: '{candidatePaths[i]}' was NOT scanned — {ex.Message} Every other candidate continued.");
                        }
                    });
            }
            finally
            {
                // Assembled in candidate order even when a lane threw, so hits found before the failure are kept.
                for (var i = 0; i < outputs.Length; i++)
                {
                    if (outputs[i] is not { } o) continue;
                    scanned.Add(candidatePaths[i]);
                    hits.AddRange(ParseOutput(o));
                }
                footprint.Record(FootprintKind.Other, moduleId,
                    $"YARA timing: {scanned.Count} of {candidatePaths.Count} candidate file(s) scanned across {YaraLanes} parallel lane(s) " +
                    $"(one yara-x child per file) in {wall.Elapsed.TotalSeconds:0.0}s wall-clock, {hits.Count} rule hit(s).");
            }

            return new YaraScanResult(hits, scanned);
        }
        // M3: a bad/quarantined/non-executable sidecar binary throws Win32Exception straight out
        // of Process.Start() (macOS Gatekeeper quarantine, a missing +x bit, an ENOEXEC-shaped
        // file) — degraded here to "the hits found so far, footprint-logged", so one bad file
        // late in a long run does not discard the hits already confirmed before it.
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            // D2: "Exec format error" is ENOEXEC — the OS's own diagnosis that the binary cannot
            // execute on this CPU AT ALL, distinct from every other reason a spawn can fail (missing
            // file, permissions, a bad timeout). On a measured host the bundled yara-x CLI was an
            // x86-64 binary on an aarch64 machine, so every candidate silently went unscanned and
            // the only trace was one line among 2,229 in the footprint. This is a wrong-architecture
            // sidecar, not a transient failure, so it gets its own loud, specific disclosure instead
            // of the generic "invocation failed" wording every other spawn failure still uses below.
            var wrongArch = DescribeWrongArchitectureFailure(yaraBinaryPath, ex.Message, candidatePaths.Count);
            if (wrongArch is not null)
            {
                footprint.Record(FootprintKind.Other, moduleId, wrongArch);
                return new YaraScanResult(hits, scanned);
            }

            footprint.Record(FootprintKind.Other, moduleId,
                $"YARA: invocation failed after {hits.Count} hit(s) — {ex.GetType().Name}: {ex.Message}. " +
                "Remaining candidates in this batch were NOT scanned.");
            return new YaraScanResult(hits, scanned);
        }
        finally
        {
            try { File.Delete(compiled); } catch (IOException) { /* best-effort scratch cleanup */ }
        }
    }

    /// <summary>D2: null unless <paramref name="exceptionMessage"/> is the OS's own "Exec format
    /// error" (ENOEXEC), in which case it names the host architecture and the unusable binary and
    /// states plainly that no rule was evaluated — pulled out of the catch block so the exact wording
    /// is unit-testable without spawning a real mismatched-architecture process.</summary>
    internal static string? DescribeWrongArchitectureFailure(string yaraBinaryPath, string exceptionMessage, int candidateCount)
    {
        if (!exceptionMessage.Contains("Exec format error", StringComparison.OrdinalIgnoreCase))
            return null;

        return $"YARA: NO RULES WERE EVALUATED. The bundled YARA binary ('{yaraBinaryPath}') is the WRONG " +
            $"ARCHITECTURE for this host — the OS reported 'Exec format error', which specifically means the " +
            $"binary cannot execute on this CPU at all. Host architecture is {RuntimeInformation.ProcessArchitecture}; " +
            $"the sidecar binary does not match it. Zero of {candidateCount} candidate file(s) were scanned. A " +
            "clean/empty YARA result from this run must NOT be read as 'no malware found' — it means this tier " +
            $"never ran. Provision an architecture-matched '{Path.GetFileName(yaraBinaryPath)}' in the sidecar " +
            "for this host to enable it.";
    }

    // Bounded, anchored (no nested quantifiers -> no catastrophic-backtracking exposure) count of
    // top-level rule declarations in a sidecar-local rules file — used for the per-file YARA
    // outcome fact's "Scanned — no rule matched (N rules)" wording. This is an operator-supplied
    // sidecar file, never the target, but it is still read through the same bounded-regex
    // discipline as untrusted content per CLAUDE.md §3-4.
    private static readonly Regex RuleDeclaration = new(@"^\s*rule\s+\S+", RegexOptions.Multiline | RegexOptions.Compiled);

    internal static int CountRules(string rulesPath)
    {
        try
        {
            return RuleDeclaration.Matches(File.ReadAllText(rulesPath)).Count;
        }
        catch (IOException)
        {
            return 0;
        }
    }

    private static string FirstLine(string text)
    {
        var line = text.Split('\n').FirstOrDefault(l => l.Trim().Length > 0)?.Trim() ?? "(no detail)";
        return line.Length > 200 ? line[..200] : line;
    }

    /// <summary>Parses yara-x NDJSON: one object per scanned file, `{"path":…,"rules":[…]}`, where
    /// each rule carries an `identifier` and optional `meta` as [key, value] pairs. Files that
    /// matched nothing still get a line with an empty `rules` array — those are not hits. A line
    /// that is not valid JSON (a warning yara-x wrote to stdout, a truncated final line from a
    /// killed process) is skipped, never thrown on, same degrade-don't-throw posture as the rest
    /// of this tier.</summary>
    internal static IReadOnlyList<YaraHit> ParseOutput(string stdout)
    {
        var hits = new List<YaraHit>();
        foreach (var rawLine in stdout.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
                continue;

            JsonElement root;
            try
            {
                using var doc = JsonDocument.Parse(line);
                root = doc.RootElement.Clone();
            }
            catch (JsonException)
            {
                continue;
            }

            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("path", out var pathEl)
                || pathEl.ValueKind != JsonValueKind.String
                || !root.TryGetProperty("rules", out var rulesEl)
                || rulesEl.ValueKind != JsonValueKind.Array)
                continue;

            var path = pathEl.GetString()!;
            foreach (var rule in rulesEl.EnumerateArray())
            {
                if (rule.ValueKind != JsonValueKind.Object
                    || !rule.TryGetProperty("identifier", out var idEl)
                    || idEl.ValueKind != JsonValueKind.String)
                    continue;

                var meta = new Dictionary<string, string>();
                if (rule.TryGetProperty("meta", out var metaEl) && metaEl.ValueKind == JsonValueKind.Array)
                {
                    // meta is an array of [key, value] pairs; value may be string, number or bool.
                    foreach (var pair in metaEl.EnumerateArray())
                    {
                        if (pair.ValueKind != JsonValueKind.Array || pair.GetArrayLength() < 2)
                            continue;
                        var kv = pair.EnumerateArray().ToArray();
                        if (kv[0].ValueKind != JsonValueKind.String)
                            continue;
                        // GetRawText, not ToString: a bool renders .NET-style as "True" through
                        // ToString, so a rule's `is_test = true` would reach the report as "True",
                        // which is not what the rule says. Raw text is the literal the rule author
                        // wrote.
                        meta[kv[0].GetString()!] = kv[1].ValueKind == JsonValueKind.String
                            ? kv[1].GetString()!
                            : kv[1].GetRawText();
                    }
                }

                hits.Add(new YaraHit(idEl.GetString()!, path, meta));
            }
        }
        return hits;
    }
}
