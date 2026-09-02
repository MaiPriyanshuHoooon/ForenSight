using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// syslog/messages sub-collector for Gateway #15 phase-3b
/// (docs/gateways/filesystem-system-artifacts.md §1.3 row "journald / syslog"): plain-text
/// RFC3164 (classic BSD syslog, e.g. rsyslog's default <c>/var/log/syslog</c>/<c>messages</c>
/// output) and RFC5424 line formats. Comparable difficulty to phase-3a's <c>auth.log</c> parsing —
/// bounded line-at-a-time text, no binary structure at all. Covers non-systemd distros and any
/// systemd distro also forwarding to a classic syslog daemon.
///
/// Same reduced-scope posture as every other text-log sub-artifact in this suite (auth.log, dpkg.log,
/// apt/dnf/yum logs): only the CURRENT file is read, rotated <c>.1</c>/<c>.gz</c> siblings are not
/// walked this round (disclosed when the cap is hit). A line matching neither known format still
/// keeps its sanitized <c>raw_line</c> with a null <c>event_type</c> — never dropped.
/// </summary>
internal static class LinuxSyslogCollector
{
    private const string Sub = "System Log (syslog/messages)";
    private const int MaxLogLines = 20_000;

    // S5 hardening: matchTimeout bounds worst-case regex time on an attacker-crafted line (defense in
    // depth alongside LinuxTextLogReader's per-line length cap). Matches the existing
    // MacOsVolatileStateParsers precedent's TimeSpan.FromSeconds(1).
    // RFC 5424: "<PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP MSG..."
    private static readonly Regex Rfc5424 = new(
        @"^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    // RFC 3164: "Mon dd HH:MM:SS hostname process[pid]: message" (pid/brackets optional).
    private static readonly Regex Rfc3164 = new(
        @"^([A-Za-z]{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[\s]+)(?:\[(\d+)\])?:\s*(.*)$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    // rsyslog's CURRENT default template, RSYSLOG_FileFormat: an RFC3339 timestamp with sub-second
    // precision and a numeric offset, then the same "hostname process[pid]: message" tail as RFC3164
    // — and NO <PRI> prefix, so the RFC5424 pattern above cannot match it either.
    //
    // This is a correctness gap, not a tuning one, found by reading real output (Ubuntu 26.04,
    // 2026-08-31): every one of 19,999 /var/log/syslog facts came back with format, timestamp_utc,
    // hostname, process, pid and message ALL NULL and only raw_line populated. The lines parsed to
    // nothing on any host whose rsyslog uses the modern default, which is every current Debian and
    // Ubuntu — and because a raw_line-only fact is still a fact, the collector looked like it was
    // working. Traditional-format hosts kept working throughout, which is why nothing failed.
    private static readonly Regex Rfc3339 = new(
        @"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(\S+)\s+([^:\[\s]+)(?:\[(\d+)\])?:\s*(.*)$",
        RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var all = new List<Fact>();
        all.AddRange(ReadOne(moduleId, context, "/var/log/syslog"));
        all.AddRange(ReadOne(moduleId, context, "/var/log/messages"));
        if (context.AllLogRecordsOptIn)
            return all;

        // Same actor-action test as the journal (see LinuxLogTargets). An UNPARSED line is kept: with
        // no producer name the collector cannot show it is noise, and refusing to judge is the honest
        // outcome rather than dismissing what it failed to read.
        var kept = all.Where(f => LinuxLogTargets.IsHighValueSyslogLine(f.Fields.GetValueOrDefault("process"))
            // Same message-level test journald applies: syslog carries the identical producers, so
            // the container/snapd/cron/logger chatter would otherwise just reappear here.
            && LinuxLogTargets.IsHighValueLogMessage(
                f.Fields.GetValueOrDefault("process"), f.Fields.GetValueOrDefault("message") ?? f.Fields.GetValueOrDefault("raw_line"))).ToList();
        JournaldCollector.DiscloseDismissed(moduleId, context, Sub, all, kept, "process",
            "The test is WHAT PRODUCED the line — the process name the line itself carries. A line this " +
            "collector could not parse is KEPT rather than dismissed: with no producer name it cannot be " +
            "shown to be noise, and refusing to judge is the honest outcome");
        return kept;
    }

    private static IReadOnlyList<Fact> ReadOne(string moduleId, CollectionContext context, string path)
    {
        // O2: shared read+cap+disclose helper (see LinuxTextLogReader) — also carries the M2 (keep
        // newest lines) and M3 (size-cap vs. permissions wording) fixes for every text-log artifact
        // in this tier, not just this one.
        var lines = LinuxTextLogReader.ReadLinesCapped(moduleId, context, path, Sub, MaxLogLines);
        return lines is null ? Array.Empty<Fact>() : ParseLines(moduleId, lines, path);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic RFC3164/RFC5424
    /// text plus malformed/truncated lines (still preserved as a raw_line-only fact).</summary>
    internal static IReadOnlyList<Fact> ParseLines(string moduleId, IEnumerable<string> lines, string path)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0)
                continue;
            var line = EncryptionScan.Sanitize(raw);

            string? format = null, timestamp = null, hostname = null, process = null, pid = null, message = null;
            try
            {
                Match m;
                if ((m = Rfc5424.Match(line)).Success)
                {
                    format = "rfc5424";
                    timestamp = DateTimeOffset.TryParse(m.Groups[3].Value, out var ts5424) ? ts5424.ToString("O") : null;
                    hostname = Norm(m.Groups[4].Value);
                    process = Norm(m.Groups[5].Value);
                    pid = Norm(m.Groups[6].Value);
                    message = m.Groups[8].Value;
                }
                else if ((m = Rfc3339.Match(line)).Success)
                {
                    format = "rfc3339";
                    timestamp = DateTimeOffset.TryParse(m.Groups[1].Value,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal | System.Globalization.DateTimeStyles.AdjustToUniversal,
                        out var ts3339) ? ts3339.ToString("O") : null;
                    hostname = m.Groups[2].Value;
                    process = m.Groups[3].Value;
                    pid = m.Groups[4].Success ? m.Groups[4].Value : null;
                    message = m.Groups[5].Value;
                }
                else if ((m = Rfc3164.Match(line)).Success)
                {
                    format = "rfc3164";
                    // No year in RFC3164 — best-effort using the current year (an inherent format
                    // limitation, not something a parser can resolve without external context; the
                    // raw_line always preserves the literal text regardless).
                    timestamp = DateTime.TryParseExact($"{DateTime.UtcNow.Year} {m.Groups[1].Value}",
                        "yyyy MMM d HH:mm:ss", System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var ts3164)
                        ? new DateTimeOffset(ts3164, TimeSpan.Zero).ToString("O")
                        : null;
                    hostname = m.Groups[2].Value;
                    process = m.Groups[3].Value;
                    pid = m.Groups[4].Success ? m.Groups[4].Value : null;
                    message = m.Groups[5].Value;
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // S5 backstop: see LinuxAuthCollector's identical catch — degrade to an unmatched
                // raw_line-only fact rather than let one hostile line discard the whole file's facts.
                format = timestamp = hostname = process = pid = message = null;
            }

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["format"] = format, // null = neither known pattern matched; raw_line still kept
                    ["timestamp_utc"] = timestamp,
                    ["hostname"] = hostname,
                    ["process"] = process,
                    ["pid"] = pid,
                    ["message"] = message,
                    ["raw_line"] = line,
                    ["source_file"] = path,
                }));
        }
        return facts;
    }

    private static string? Norm(string v) => v == "-" ? null : v;
}
