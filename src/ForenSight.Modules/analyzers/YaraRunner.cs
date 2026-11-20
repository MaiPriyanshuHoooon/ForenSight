using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>One YARA rule hit on one candidate file.</summary>
internal readonly record struct YaraHit(string RuleName, string FilePath, IReadOnlyDictionary<string, string> Meta);

/// <summary>
/// One <see cref="ScanCompiledAsync"/> run: every rule hit, plus which candidate paths actually got a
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
    internal static TimeSpan PerFileTimeout = TimeSpan.FromSeconds(30);   // test seam

    /// <summary>A rules compile: the .yarc path, the compiler's exit code and stderr, or the spawn failure that stopped it.</summary>
    internal sealed record YaraCompiled(string CompiledPath, int ExitCode, string StdErr, Exception? Failure, double Seconds);

    // Compiled once up front and reused via "-C": compiling the curated rule set takes seconds, per file it would be hours (see ScanCompiledAsync).
    internal static async Task<YaraCompiled> CompileAsync(
        string yaraBinaryPath, string rulesPath, string moduleId, FootprintLog footprint, CancellationToken ct, string scratchDirectory)
    {
        // Compiled rules go to the run's scratch root inside --output (purged at run end).
        var compiled = Path.Combine(scratchDirectory, $"forensight-yara-{Guid.NewGuid():N}.yarc");
        var clock = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            Directory.CreateDirectory(scratchDirectory);
            var (compileExit, _, compileErr) = await ProcessRunner.RunAsync(
                yaraBinaryPath, new List<string> { "compile", "-o", compiled, rulesPath },
                moduleId, "YARA", footprint, ct, timeout: TimeSpan.FromMinutes(2), tempDirectory: scratchDirectory);
            return new YaraCompiled(compiled, compileExit, compileErr, null, clock.Elapsed.TotalSeconds);
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception or IOException or UnauthorizedAccessException)
        {
            return new YaraCompiled(compiled, -1, "", ex, clock.Elapsed.TotalSeconds);
        }
    }

    /// <summary>The scan half: one yara-x invocation per candidate over an already-compiled rule file. The caller owns (deletes) the .yarc.</summary>
    internal static async Task<YaraScanResult> ScanCompiledAsync(
        string yaraBinaryPath,
        string rulesPath,
        YaraCompiled compile,
        IReadOnlyList<string> candidatePaths,
        string moduleId,
        FootprintLog footprint,
        CancellationToken ct,
        string scratchDirectory,
        bool useScanList = false,
        int lanes = 4) // concurrent yara-x children, and the --scan-list -p thread count (AnalysisContext.Workers)
    {
        // ---- one compile, then one invocation PER FILE ------------------------------------
        // yara-x's CLI is `yr scan <RULES_PATH>... <TARGET_PATH>`: every positional except the
        // LAST is a rules path. Passing a batch of candidates after the rules file therefore does
        // not scan them — yara-x tries to PARSE them as YARA source and exits 1 with
        // "expecting import statement or rule definition". Verified against 1.19.0 on a real host.
        // So the batch has to be a loop, and the cost that batching existed to amortize has to be
        // removed a different way: compiling the 7.4 MB curated rule set takes ~2.4s, which per
        // file would be 6.7 hours over 10,000 candidates. Compiled once up front and reused via
        // "-C", each file costs ~165ms instead.
        var compiled = compile.CompiledPath;
        var hits = new List<YaraHit>();
        var scanned = new HashSet<string>();

        try
        {
            // A failed or wrong-architecture compile leaves the whole tier inert: say why rather than "scanned everything, found nothing".
            if (DescribeCompileFailure(yaraBinaryPath, rulesPath, compile, candidatePaths.Count) is { } compileFailure)
            {
                footprint.Record(FootprintKind.Other, moduleId, compileFailure);
                return new YaraScanResult(Array.Empty<YaraHit>(), new HashSet<string>());
            }

            // `lanes` lanes, each its own child; outputs land by candidate index so hit order equals the serial loop's.
            var outputs = new string?[candidatePaths.Count];
            var wall = System.Diagnostics.Stopwatch.StartNew();
            // useScanList: ONE yara-x process scans every candidate (the per-process cost of loading the compiled rules is paid once, not per file);
            // whatever it leaves without a result line goes through the per-file loop below, so the scanned/not-scanned verdict per file is the loop's.
            var pending = useScanList
                ? await ScanListAsync(yaraBinaryPath, compile, candidatePaths, outputs, moduleId, footprint, ct, scratchDirectory, lanes)
                : Enumerable.Range(0, candidatePaths.Count).ToList();
            var batched = candidatePaths.Count - pending.Count;
            try
            {
                await Parallel.ForEachAsync(
                    pending,
                    new ParallelOptions { MaxDegreeOfParallelism = lanes, CancellationToken = ct },
                    async (i, token) =>
                    {
                        try
                        {
                            var (_, stdout, stderr) = await ProcessRunner.RunAsync(
                                yaraBinaryPath,
                                new List<string> { "scan", "-C", "-m", "--output-format=ndjson", compiled, "--", candidatePaths[i] },
                                moduleId, "YARA", footprint, token, timeout: PerFileTimeout, tempDirectory: scratchDirectory);
                            // yara-x exits 0 even when it cannot open the file (stderr "error: …", no result line): that is NOT a scan.
                            // A single-target run can only be about this file, so any result line counts, whatever path form yara-x echoed.
                            if (stdout.Split('\n').Any(l => ParseLine(l, new List<YaraHit>()) is not null))
                                outputs[i] = stdout;
                            else
                                footprint.Record(FootprintKind.Other, moduleId,
                                    $"YARA could not scan {Path.GetFileName(candidatePaths[i])}. '{candidatePaths[i]}' was not scanned: yara-x produced no result for it ({FirstLine(stderr)}). Every other candidate continued.");
                        }
                        // One file's 30 s timeout or output-cap overrun must not cancel the sibling lanes; it stays unscanned (outputs[i] null).
                        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
                        {
                            footprint.Record(FootprintKind.Other, moduleId,
                                $"YARA could not scan {Path.GetFileName(candidatePaths[i])}. '{candidatePaths[i]}' was not scanned: {ex.Message} Every other candidate continued.");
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
                    hits.AddRange(ParseOutput(o).Select(h => h with { FilePath = candidatePaths[i] })); // credited to the candidate as given

                }
                footprint.Record(FootprintKind.Other, moduleId, useScanList
                    ? $"YARA scanned {scanned.Count} of {candidatePaths.Count} candidate file{(candidatePaths.Count == 1 ? "" : "s")} in {wall.Elapsed.TotalSeconds:0.0} s, with {hits.Count} rule hit{(hits.Count == 1 ? "" : "s")}. " +
                      $"{batched} through one yara-x process (--scan-list, {lanes} threads), {pending.Count} re-run one yara-x child each " +
                      "(unreadable, missing, timed out or newline-in-path files have no result line in the batch)."
                    : $"YARA scanned {scanned.Count} of {candidatePaths.Count} candidate file{(candidatePaths.Count == 1 ? "" : "s")} across {lanes} parallel lane{(lanes == 1 ? "" : "s")} " +
                      $"(one yara-x child per file) in {wall.Elapsed.TotalSeconds:0.0}s wall-clock, {hits.Count} rule hit{(hits.Count == 1 ? "" : "s")}.");
            }

            return new YaraScanResult(hits, scanned);
        }
        // M3: a bad/quarantined/non-executable sidecar binary throws Win32Exception straight out
        // of Process.Start() (macOS Gatekeeper quarantine, a missing +x bit, an ENOEXEC-shaped
        // file) — degraded here to "the hits found so far, footprint-logged", so one bad file
        // late in a long run does not discard the hits already confirmed before it.
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return DescribeSpawnFailure(ex, yaraBinaryPath, candidatePaths.Count, hits, scanned, moduleId, footprint);
        }
    }

    private static readonly char[] LineBreaks = { '\n', '\r' };

    // No result line for this long (e.g. a FIFO or another blocked open(), which -a does not bound) ends the batch.
    private static TimeSpan IdleLimit => TimeSpan.FromTicks(PerFileTimeout.Ticks * 2);

    /// <summary>Runs one `yr scan --scan-list` over every candidate whose path a line-oriented list can carry, filling <paramref name="outputs"/> with each file's
    /// NDJSON result line (kept in candidate order by index, whatever order the threads finished in). Candidates yara-x reported it could not open (or that timed
    /// out) are left unscanned and disclosed; returns the indices that still need a per-file scan.</summary>
    private static async Task<List<int>> ScanListAsync(
        string yaraBinaryPath, YaraCompiled compile, IReadOnlyList<string> paths, string?[] outputs,
        string moduleId, FootprintLog footprint, CancellationToken ct, string scratchDirectory, int lanes)
    {
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        var batch = new List<int>();
        var rest = new List<int>();
        for (var i = 0; i < paths.Count; i++)
        {
            if (paths[i].Length > 0 && paths[i].IndexOfAny(LineBreaks) < 0 && index.TryAdd(paths[i], i))
                batch.Add(i);
            else
                rest.Add(i);
        }
        if (batch.Count == 0)
            return rest;

        var lines = new string?[paths.Count];
        var unmappedLines = 0;
        var stderrText = "";
        var listFile = Path.Combine(scratchDirectory, $"forensight-yara-list-{Guid.NewGuid():N}.txt");
        try
        {
            try
            {
                await File.WriteAllLinesAsync(listFile, batch.Select(i => paths[i]), new System.Text.UTF8Encoding(false), ct);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"YARA: the --scan-list file could not be written to the scratch root ({ex.GetType().Name}: {ex.Message}); every candidate is scanned one process each.");
                return Enumerable.Range(0, paths.Count).ToList();
            }

            using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
            idle.CancelAfter(IdleLimit + TimeSpan.FromMinutes(1)); // first line: rules load + first open
            // Single reader thread: lines arrive here one at a time, and a stop still leaves every line read so far.
            void Sink(string line)
            {
                idle.CancelAfter(IdleLimit);
                var path = ParseLine(line, new List<YaraHit>());
                if (path is null)
                    return;
                if (index.TryGetValue(path, out var i))
                    lines[i] ??= line;
                else
                    unmappedLines++;
            }
            try
            {
                var (_, _, err) = await ProcessRunner.RunAsync(
                    yaraBinaryPath,
                    new List<string> { "scan", "-C", "-m", "--scan-list", "-p", lanes.ToString(System.Globalization.CultureInfo.InvariantCulture), "-a", Math.Max(1, (int)Math.Ceiling(PerFileTimeout.TotalSeconds)).ToString(),
                        "--output-format=ndjson", compile.CompiledPath, "--", listFile },
                    moduleId, "YARA", footprint, idle.Token, tempDirectory: scratchDirectory, stdoutLineSink: Sink,
                    cancelReason: () => ct.IsCancellationRequested ? null : $"the YARA --scan-list inactivity watchdog fired (no result line for {IdleLimit.TotalSeconds:0}s)");
                stderrText = err;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"YARA: the single --scan-list process produced no result for {IdleLimit.TotalSeconds:0}s (a file hung in open(), e.g. a FIFO) and was stopped; " +
                    "candidates without a result line are scanned one process each.");
            }
            catch (Exception ex) when (ex is TimeoutException or InvalidOperationException)
            {
                footprint.Record(FootprintKind.Other, moduleId,
                    $"YARA: the single --scan-list process did not finish — {ex.Message} Candidates without a result line are scanned one process each.");
            }
        }
        finally
        {
            try { File.Delete(listFile); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* best-effort scratch cleanup */ }
        }

        if (unmappedLines > 0)
            footprint.Record(FootprintKind.Other, moduleId,
                $"YARA: {unmappedLines} --scan-list result line(s) named a path that is not a candidate verbatim and were ignored; candidates left without a line are scanned one process each.");

        var errorByPath = ParseListErrors(stderrText);
        foreach (var i in batch)
        {
            if (lines[i] is { } line)
                outputs[i] = line;
            else if (errorByPath.TryGetValue(paths[i], out var error))
                footprint.Record(FootprintKind.Other, moduleId, $"YARA could not scan {Path.GetFileName(paths[i])}. '{paths[i]}' was not scanned: {error}. Every other candidate continued.");
            else
                rest.Add(i);
        }
        rest.Sort();
        return rest;
    }

    /// <summary>yara-x's per-file failures in a --scan-list run: path (unescaped) to its stderr line, for the causes that mean the file was not scanned (cannot open: missing / permission / Windows sharing or lock violation; timeout).
    /// Anything else (a directory, an unrecognised shape) is left to the per-file loop to judge.</summary>
    private static Dictionary<string, string> ParseListErrors(string stderr)
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in stderr.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("error:", StringComparison.Ordinal))
                continue;
            var notScanned = line.Contains("(os error 2)") || line.Contains("(os error 13)") || line.Contains("(os error 3)") || line.Contains("(os error 5)") || line.Contains("(os error 32)") || line.Contains("(os error 33)") || line.EndsWith(": timeout", StringComparison.Ordinal);
            if (!notScanned)
                continue;
            string? path = null;
            var open = line.IndexOf('`');
            var close = line.LastIndexOf("`:", StringComparison.Ordinal);
            if (open >= 0 && close > open)
                path = line[(open + 1)..close];
            else
            {
                var q = line.IndexOf("scanning \"", StringComparison.Ordinal);
                var qEnd = line.LastIndexOf("\": timeout", StringComparison.Ordinal);
                if (q >= 0 && qEnd > q + 10)
                    path = line[(q + 10)..qEnd].Replace("\\\"", "\"").Replace("\\\\", "\\");
            }
            if (path is not null)
                map.TryAdd(path, line.Length > 200 ? line[..200] : line);
        }
        return map;
    }

    private static YaraScanResult DescribeSpawnFailure(
        Exception ex, string yaraBinaryPath, int candidateCount, List<YaraHit> hits, HashSet<string> scanned, string moduleId, FootprintLog footprint)
    {
        // D2: "Exec format error" is ENOEXEC — the OS's own diagnosis that the binary cannot
        // execute on this CPU AT ALL, distinct from every other reason a spawn can fail (missing
        // file, permissions, a bad timeout). On a measured host the bundled yara-x CLI was an
        // x86-64 binary on an aarch64 machine, so every candidate silently went unscanned and
        // the only trace was one line among 2,229 in the footprint. This is a wrong-architecture
        // sidecar, not a transient failure, so it gets its own loud, specific disclosure instead
        // of the generic "invocation failed" wording every other spawn failure still uses below.
        var wrongArch = DescribeWrongArchitectureFailure(yaraBinaryPath, ex.Message, candidateCount);
        if (wrongArch is not null)
        {
            footprint.Record(FootprintKind.Other, moduleId, wrongArch);
            return new YaraScanResult(hits, scanned);
        }

        footprint.Record(FootprintKind.Other, moduleId,
            $"YARA: invocation failed after {hits.Count} hit{(hits.Count == 1 ? "" : "s")} — {ex.GetType().Name}: {ex.Message}. " +
            "Remaining candidates in this batch were NOT scanned.");
        return new YaraScanResult(hits, scanned);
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
            $"the sidecar binary does not match it. Zero of {candidateCount} candidate file{(candidateCount == 1 ? "" : "s")} were scanned. A " +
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

    /// <summary>Null when the compile succeeded; otherwise the loud footprint line for why it did not (wrong-architecture binary, spawn failure, or a rule set that will not compile).</summary>
    internal static string? DescribeCompileFailure(string yaraBinaryPath, string rulesPath, YaraCompiled compile, int candidateCount = 0)
    {
        if (compile.Failure is { } ex)
            return DescribeWrongArchitectureFailure(yaraBinaryPath, ex.Message, candidateCount)
                ?? $"YARA: the rules compile failed to run — {ex.GetType().Name}: {ex.Message}. No file will be scanned by this tier.";
        if (compile.ExitCode != 0 || !File.Exists(compile.CompiledPath))
            return $"YARA: tier skipped — '{Path.GetFileName(rulesPath)}' failed to compile (exit {compile.ExitCode}). No file was scanned by this tier. First error: {FirstLine(compile.StdErr)}";
        return null;
    }

    internal static int CountRulesIn(string rulesText) => RuleDeclaration.Matches(rulesText).Count;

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
            ParseLine(rawLine, hits);
        return hits;
    }

    /// <summary>One NDJSON line: appends its rule hits to <paramref name="hits"/> and returns the file path it reported, or null when the line is not a result object.</summary>
    internal static string? ParseLine(string rawLine, List<YaraHit> hits)
    {
        var line = rawLine.Trim();
        if (line.Length == 0)
            return null;

        JsonElement root;
        try
        {
            using var doc = JsonDocument.Parse(line);
            root = doc.RootElement.Clone();
        }
        catch (JsonException)
        {
            return null;
        }

        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("path", out var pathEl)
            || pathEl.ValueKind != JsonValueKind.String
            || !root.TryGetProperty("rules", out var rulesEl)
            || rulesEl.ValueKind != JsonValueKind.Array)
            return null;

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
        return path;
    }
}
