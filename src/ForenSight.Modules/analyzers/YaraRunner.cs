using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Analyzers;

/// <summary>One YARA rule hit on one candidate file.</summary>
internal readonly record struct YaraHit(string RuleName, string FilePath, IReadOnlyDictionary<string, string> Meta);

/// <summary>
/// YARA content-matching tier (docs/gateways/keyword-hash.md §4A, approval rider #1) — invokes a
/// bundled per-OS `yara` CLI binary via <see cref="ProcessRunner"/> (argument-array only, never
/// shell string concatenation, §0.2). Runs ONLY on residue: candidates already filtered by the
/// caller to those that were neither known-good-suppressed nor known-bad-matched (§4A "hash-first,
/// YARA-last, never the bottleneck"). Absent binary/rules is a normal, expected, footprint-logged
/// skip — never a throw (§4 runtime-shape gating applied to sidecar provisioning).
/// </summary>
internal static class YaraRunner
{
    // "RuleName [meta_key=value,...] /path/to/file" — the shape `yara -r -m <rules> <paths...>`
    // emits per hit; a leading-whitespace line is a matched-string detail line, not a new hit
    // (filtered by the caller before this ever runs).
    private static readonly Regex HitLine = new(
        @"^(?<rule>\S+)(?:\s+\[(?<meta>[^\]]*)\])?\s+(?<path>.+)$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    public static async Task<IReadOnlyList<YaraHit>> ScanAsync(
        string yaraBinaryPath,
        string rulesPath,
        IReadOnlyList<string> candidatePaths,
        string moduleId,
        FootprintLog footprint,
        CancellationToken ct)
    {
        if (candidatePaths.Count == 0)
            return Array.Empty<YaraHit>();

        if (!File.Exists(yaraBinaryPath) || !File.Exists(rulesPath))
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"YARA: tier skipped — binary ('{yaraBinaryPath}') or rules file ('{rulesPath}') not present on " +
                "the USB sidecar. Curated rules + the per-OS yara binary are lab-side provisioning (out of this " +
                "module's build scope, docs/gateways/keyword-hash.md §4A) — an absent sidecar is a normal shape, " +
                "not a failure; the hash and keyword/PII tiers still ran.");
            return Array.Empty<YaraHit>();
        }

        // "-r" recurse (harmless for single files, needed if a candidate is ever a directory),
        // "-m" print rule metadata inline so family/source ride into the finding.
        var args = new List<string> { "-r", "-m", rulesPath };
        args.AddRange(candidatePaths);

        try
        {
            var (_, stdout, _) = await ProcessRunner.RunAsync(
                yaraBinaryPath, args, moduleId, "YARA", footprint, ct, timeout: TimeSpan.FromSeconds(30));
            // yara's exit code is not a reliable "found nothing" signal (non-zero also covers
            // rule-compile warnings on some builds) — parse whatever stdout it produced either
            // way, same "degrade, never throw" posture as every other CLI shell-out in this codebase.
            return ParseOutput(stdout);
        }
        // M3: a bad/quarantined/non-executable sidecar `yara` binary throws
        // System.ComponentModel.Win32Exception straight out of Process.Start() (e.g. macOS
        // Gatekeeper quarantine, a missing +x bit, an ENOEXEC-shaped file) — broadened here on
        // top of the timeout/capture-cap cases so YARA's own failure mode degrades to "zero hits,
        // footprint-logged" at the source, same as every other absent/broken-sidecar shape this
        // tier already handles gracefully. ScanRunner's per-analyzer try/catch is the second line
        // of defense if some other, truly unanticipated exception still gets through.
        catch (Exception ex) when (ex is TimeoutException or InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            footprint.Record(FootprintKind.Other, moduleId,
                $"YARA: invocation failed — {ex.GetType().Name}: {ex.Message}. Treated as zero hits for this batch.");
            return Array.Empty<YaraHit>();
        }
    }

    internal static IReadOnlyList<YaraHit> ParseOutput(string stdout)
    {
        // ScanAsync never passes yara's "-s" (print matching strings) flag, so the child never
        // emits the indented "0x10:$a: ..." string-match detail lines that flag would add — every
        // non-blank line is a "RuleName [meta] path" hit or nothing recognizable, and the HitLine
        // regex itself is the only filter needed. Lines that don't fit the shape (blank output,
        // a compiler warning yara printed to stdout, etc.) are silently skipped, not thrown on.
        var hits = new List<YaraHit>();
        foreach (var rawLine in stdout.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length == 0)
                continue;

            var m = HitLine.Match(line);
            if (!m.Success)
                continue;

            var meta = new Dictionary<string, string>();
            if (m.Groups["meta"].Success)
            {
                foreach (var kv in m.Groups["meta"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    var idx = kv.IndexOf('=');
                    if (idx > 0)
                        meta[kv[..idx].Trim()] = kv[(idx + 1)..].Trim().Trim('"');
                }
            }

            hits.Add(new YaraHit(m.Groups["rule"].Value, m.Groups["path"].Value, meta));
        }
        return hits;
    }
}
