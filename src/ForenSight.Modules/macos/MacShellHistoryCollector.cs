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
/// Two further encoding layers, both handled here, because without them a perfectly intact history
/// reads as corruption:
///
///  * <b>Metafication.</b> zsh does not store the file as plain text — every byte with the high bit
///    set is written as a <c>0x83</c> marker plus <c>(originalByte XOR 0x20)</c>. Reversed by
///    <see cref="ShellHistoryFileReader.Unmetafy"/> before UTF-8 decoding; without it every
///    non-ASCII character in a command becomes replacement boxes and stray marker bytes.
///  * <b>Multi-line commands.</b> A command containing a literal newline is written escaped, as a
///    trailing <c>\</c> followed by the newline. Those physical lines are joined back into the one
///    logical command the operator actually typed (see <see cref="JoinContinuations"/>) — otherwise
///    a heredoc lands in the report as an orphan <c>cat &lt;&lt; 'EOF'\</c> line with its body
///    scattered across unrelated rows. Verified against a real host history: 1,495 escaped
///    newlines across 2,497 physical lines.
///
/// A joined command therefore legitimately CONTAINS newlines, so it is sanitized with line breaks
/// preserved rather than replaced.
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
    private const int MaxJoinedCommandChars = 64_000; // bounds a file that is one runaway continuation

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
        if (lines is null)
            return Array.Empty<Fact>();

        var facts = ParseZshHistoryLines(moduleId, lines, path);
        DiscloseTimestampAvailability(moduleId, context, facts, path);
        return facts;
    }

    /// <summary>States why a history view has no clock, so an absent timestamp column is read as
    /// the shell's setting rather than as a parser that failed.</summary>
    private static void DiscloseTimestampAvailability(
        string moduleId, CollectionContext context, IReadOnlyList<Fact> facts, string path)
    {
        if (facts.Count == 0)
            return;
        if (facts.Any(f => f.Fields.ContainsKey("timestamp_utc")))
            return;

        var lastWritten = TryGetLastWriteUtc(path);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: '{path}' records NO per-command timestamps — zsh only writes them when the shell has " +
            "EXTENDED_HISTORY set, and it is off by default and was not set here. This is the shell's " +
            "configuration, not a parsing failure, and the times cannot be recovered from this file by any tool. " +
            $"What IS temporally sound: the commands are in the order they were run ('sequence'), and all " +
            $"{facts.Count} of them were written on or before the file's last-write time" +
            (lastWritten is null ? "." : $" of {lastWritten:O}.") +
            " Corroborate individual command times against artifacts that do carry clocks (App Usage sessions, " +
            "OS Install Log, browser history).");
    }

    private static DateTimeOffset? TryGetLastWriteUtc(string path)
    {
        try { return File.Exists(path) ? new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic zsh history
    /// text covering both the EXTENDED_HISTORY and plain-text shapes.</summary>
    internal static IReadOnlyList<Fact> ParseZshHistoryLines(string moduleId, IEnumerable<string> lines, string sourcePath)
    {
        var parsed = new List<(string Command, string? TimestampUtc)>();
        // TakeLast, not Take: a history file APPENDS, so its newest commands are at the end and a
        // head-capped read would drop exactly the ones an investigation reads first. Same rule as
        // MacInstallLogCollector's cap and UsnJrnlCollector's tail read.
        foreach (var raw in JoinContinuations(lines).TakeLast(MaxLinesPerFile))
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
            parsed.Add((command, tsUtc));
        }

        return BuildHistoryFacts(moduleId, parsed, sourcePath, "zsh");
    }

    /// <summary>
    /// Turns parsed history entries into facts, adding the one temporal fact a history file always
    /// carries even when it carries no clock: ORDER.
    ///
    /// A shell appends each command as it is accepted, so a line's position in the file is its
    /// position in time. That is genuine sequence evidence — "this ran after that" — and it is the
    /// only such evidence available when <c>EXTENDED_HISTORY</c> is off, which is zsh's default and
    /// the case on most machines (verified: the dev host's 1,118 zsh commands carry no timestamp at
    /// all, because the option was never set). It is emitted as <c>sequence</c> rather than dressed
    /// up as a clock time, because inventing timestamps for commands the file never dated would put
    /// fabricated times into an evidence report.
    ///
    /// When no entry in the file carries a timestamp, the timestamp column is OMITTED rather than
    /// emitted null on every row — an always-empty column reads as a failed extraction.
    /// </summary>
    private static IReadOnlyList<Fact> BuildHistoryFacts(
        string moduleId, List<(string Command, string? TimestampUtc)> parsed, string sourcePath, string shell)
    {
        var anyTimestamp = parsed.Any(p => p.TimestampUtc is not null);
        var facts = new List<Fact>(parsed.Count);

        for (var i = 0; i < parsed.Count; i++)
        {
            var fields = new Dictionary<string, string?>
            {
                ["shell"] = shell,
                ["sequence"] = (i + 1).ToString(),
                ["command"] = EncryptionScan.Sanitize(parsed[i].Command, keepLineBreaks: true),
            };
            if (anyTimestamp)
                fields["timestamp_utc"] = parsed[i].TimestampUtc;
            fields["source_file"] = sourcePath;

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, fields));
        }
        return facts;
    }


    /// <summary>Rejoins zsh's escaped newlines: a physical line ending in an ODD number of
    /// backslashes had a real newline escaped away at write time, so it continues into the next
    /// physical line. An even count is a genuine literal backslash pair and ends the command. The
    /// join is capped so a file that is one unterminated continuation cannot build an unbounded
    /// string.</summary>
    internal static IEnumerable<string> JoinContinuations(IEnumerable<string> lines)
    {
        var pending = new System.Text.StringBuilder();
        foreach (var line in lines)
        {
            var trailing = 0;
            for (var i = line.Length - 1; i >= 0 && line[i] == '\\'; i--)
                trailing++;

            if (trailing % 2 == 1 && pending.Length < MaxJoinedCommandChars)
            {
                pending.Append(line, 0, line.Length - 1).Append('\n');
                continue;
            }

            if (pending.Length == 0)
            {
                yield return line;
                continue;
            }
            pending.Append(line);
            yield return pending.ToString();
            pending.Clear();
        }
        if (pending.Length > 0)
            yield return pending.ToString();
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
        var parsed = new List<(string Command, string? TimestampUtc)>();
        string? pendingTimestampUtc = null;
        foreach (var raw in lines.TakeLast(MaxLinesPerFile)) // newest commands are at the END — see ParseZshHistoryLines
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

            parsed.Add((raw, pendingTimestampUtc));
            pendingTimestampUtc = null;
        }
        return BuildHistoryFacts(moduleId, parsed, sourcePath, shell);
    }

    // O3: shared with LinuxShellHistoryCollector via ShellHistoryFileReader — previously a
    // near-verbatim copy of the same read-with-cap logic.
    private static List<string>? TryReadLines(string moduleId, CollectionContext context, string path) =>
        ShellHistoryFileReader.TryReadLines(context, moduleId, Sub, path, unmetafy: path.EndsWith(".zsh_history", StringComparison.Ordinal));
}
