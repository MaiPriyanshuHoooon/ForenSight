using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Shell History sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Shell history"): operator command
/// history from <c>.zsh_history</c>, <c>.bash_history</c>, <c>.python_history</c>.
///
/// <c>.zsh_history</c> supports two on-disk shapes depending on whether the shell has
/// <c>EXTENDED_HISTORY</c> set: the extended form is <c>: &lt;epoch&gt;:&lt;duration&gt;;&lt;command&gt;</c>
/// (parsed here via a plain regex); the plain form (the default, confirmed on this dev host —
/// no timestamp) is just the raw command text, one per line. Both are handled.
///
/// The XOR quirk the gateway brief flags is real and distinct from EXTENDED_HISTORY: zsh
/// "metafies" any byte that is NUL, a newline, or has the high bit set — inside the history FILE
/// itself it writes a literal <c>0x83</c> marker byte followed by <c>(originalByte XOR 0x20)</c>.
/// A plain-ASCII command (the overwhelming majority of shell history) is entirely unaffected; a
/// command containing pasted non-ASCII/binary bytes decodes as a garbled-but-harmless run rather
/// than a clean recovery. Full meta-decoding is not implemented this round (<c>ponytail:</c> add
/// an un-metafy pass over the raw bytes before UTF-8 decoding if binary/non-ASCII command
/// recovery becomes evidentially load-bearing) — this fails closed to "garbled", never to a crash
/// or a silently wrong value. Multi-line continuation (a command containing a literal newline,
/// marked by a trailing <c>\</c> in extended mode) is likewise NOT joined back into one entry —
/// each physical line stands alone, a known bounded-scope tradeoff for a first Live-tier pass.
///
/// Every line is attacker/operator-controlled free text — sanitized via
/// <see cref="EncryptionScan.Sanitize"/> (strips control characters) before it reaches a Fact
/// field, the same defense-in-depth already applied to other free-text OS-artifact fields
/// elsewhere in this codebase.
/// </summary>
internal static class MacShellHistoryCollector
{
    private const string Sub = "Shell Command History";
    private const int MaxLinesPerFile = 50_000;

    // S5 hardening: matchTimeout bounds worst-case regex time on an attacker/operator-crafted line
    // (defense in depth alongside ShellHistoryFileReader's read-size cap). Matches the existing
    // MacOsVolatileStateParsers precedent's TimeSpan.FromSeconds(1).
    // `: <epoch>:<duration>;<command>` — zsh EXTENDED_HISTORY line shape.
    private static readonly Regex ZshExtended = new(@"^:\s*(\d+):(\d+);(.*)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));
    // A lone `#<epoch>` comment line immediately preceding a command — bash's HISTTIMEFORMAT shape.
    private static readonly Regex BashTimestampComment = new(@"^#(\d+)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrEmpty(home))
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        facts.AddRange(ReadZshHistory(moduleId, context, Path.Combine(home, ".zsh_history")));
        facts.AddRange(ReadBashOrPlainHistory(moduleId, context, Path.Combine(home, ".bash_history"), "bash"));
        facts.AddRange(ReadBashOrPlainHistory(moduleId, context, Path.Combine(home, ".python_history"), "python"));
        return facts;
    }

    private static IReadOnlyList<Fact> ReadZshHistory(string moduleId, CollectionContext context, string path)
    {
        var lines = TryReadLines(moduleId, context, path);
        return lines is null ? Array.Empty<Fact>() : ParseZshHistoryLines(moduleId, lines, path);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic zsh history
    /// text covering both the EXTENDED_HISTORY and plain-text shapes.</summary>
    internal static IReadOnlyList<Fact> ParseZshHistoryLines(string moduleId, IEnumerable<string> lines, string sourcePath)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines.Take(MaxLinesPerFile))
        {
            if (raw.Length == 0)
                continue;

            Match m;
            try { m = ZshExtended.Match(raw); }
            catch (RegexMatchTimeoutException) { m = Match.Empty; } // S5 backstop: degrade to plain-text fallback
            string? tsUtc = null;
            string command;
            if (m.Success)
            {
                command = m.Groups[3].Value;
                if (long.TryParse(m.Groups[1].Value, out var epoch))
                {
                    try { tsUtc = DateTimeOffset.FromUnixTimeSeconds(epoch).ToString("O"); }
                    catch (ArgumentOutOfRangeException) { tsUtc = null; }
                }
            }
            else
            {
                command = raw; // plain-text fallback (no EXTENDED_HISTORY) — the common case
            }

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["shell"] = "zsh",
                    ["command"] = EncryptionScan.Sanitize(command),
                    ["timestamp_utc"] = tsUtc,
                    ["source_file"] = sourcePath,
                }));
        }
        return facts;
    }

    private static IReadOnlyList<Fact> ReadBashOrPlainHistory(string moduleId, CollectionContext context, string path, string shell)
    {
        var lines = TryReadLines(moduleId, context, path);
        return lines is null ? Array.Empty<Fact>() : ParseGenericHistoryLines(moduleId, lines, path, shell);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic bash/python
    /// history text, including the optional bash HISTTIMEFORMAT <c>#&lt;epoch&gt;</c> comment shape.</summary>
    internal static IReadOnlyList<Fact> ParseGenericHistoryLines(string moduleId, IEnumerable<string> lines, string sourcePath, string shell)
    {
        var facts = new List<Fact>();
        string? pendingTimestampUtc = null;
        foreach (var raw in lines.Take(MaxLinesPerFile))
        {
            if (raw.Length == 0)
                continue;

            Match tsMatch;
            try { tsMatch = BashTimestampComment.Match(raw); }
            catch (RegexMatchTimeoutException) { tsMatch = Match.Empty; } // S5 backstop
            if (tsMatch.Success)
            {
                if (long.TryParse(tsMatch.Groups[1].Value, out var epoch))
                {
                    try { pendingTimestampUtc = DateTimeOffset.FromUnixTimeSeconds(epoch).ToString("O"); }
                    catch (ArgumentOutOfRangeException) { pendingTimestampUtc = null; }
                }
                continue; // the comment line itself is not a command
            }

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["shell"] = shell,
                    ["command"] = EncryptionScan.Sanitize(raw),
                    ["timestamp_utc"] = pendingTimestampUtc,
                    ["source_file"] = sourcePath,
                }));
            pendingTimestampUtc = null;
        }
        return facts;
    }

    // O3: shared with LinuxShellHistoryCollector via ShellHistoryFileReader — previously a
    // near-verbatim copy of the same read-with-cap logic.
    private static List<string>? TryReadLines(string moduleId, CollectionContext context, string path) =>
        ShellHistoryFileReader.TryReadLines(context, moduleId, Sub, path);
}
