using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Linux;

/// <summary>
/// auditd sub-collector for Gateway #15 phase-3b (docs/gateways/filesystem-system-artifacts.md
/// §1.3 row "Audit"): <c>/var/log/audit/audit.log</c>. Plain text,
/// <c>type=TYPE msg=audit(unixtime.msec:serial): key1=val1 key2="val 2" ...</c> line format — not a
/// binary format at all, comparable difficulty to phase-3a's auth.log parsing.
///
/// Multiple lines commonly share the same <c>msg=audit(...)</c> event id (SYSCALL/CWD/PATH/
/// PROCTITLE records for one syscall event) — this collector emits one fact PER LINE with that
/// shared event id preserved as a field; correlating sibling records into one logical event is left
/// to a future analyzer (§6.1 — collectors emit facts, they don't correlate/score). A line that
/// doesn't match the expected <c>type=...msg=audit(...)</c> shape still keeps its sanitized
/// <c>raw_line</c> with a null <c>audit_type</c>, same "never drop, degrade the structured fields"
/// posture as auth.log/syslog.
/// </summary>
internal static class LinuxAuditCollector
{
    private const string Sub = "Audit Log (auditd)";
    private const int MaxLogLines = 20_000;

    // S5 hardening: matchTimeout bounds worst-case regex time on an attacker-crafted line (defense in
    // depth alongside LinuxTextLogReader's per-line length cap). Matches the existing
    // MacOsVolatileStateParsers precedent's TimeSpan.FromSeconds(1).
    private static readonly Regex LineRe = new(
        @"^type=(\S+)\s+msg=audit\((\d+)\.(\d+):(\d+)\):\s*(.*)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    // key=value or key="quoted value", repeated across the rest of the line.
    private static readonly Regex KvRe = new(
        @"(\S+?)=(""[^""]*""|\S*)", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        const string path = "/var/log/audit/audit.log";

        // O2: shared read+cap+disclose helper (see LinuxTextLogReader) — also carries the M2 (keep
        // newest lines) and M3 (size-cap vs. permissions wording) fixes for every text-log artifact
        // in this tier, not just this one. audit.log's "typically root-only readable" nuance is kept
        // via the accessNote parameter rather than lost in the shared wording.
        var lines = LinuxTextLogReader.ReadLinesCapped(
            moduleId, context, path, Sub, MaxLogLines, accessNote: "audit.log is also typically root-only readable.");
        return lines is null ? Array.Empty<Fact>() : ParseLines(moduleId, lines, path);
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic audit.log text
    /// (SYSCALL-style lines with quoted and bare values) plus a malformed line (still preserved as a
    /// raw_line-only fact with a null audit_type).</summary>
    internal static IReadOnlyList<Fact> ParseLines(string moduleId, IEnumerable<string> lines, string path)
    {
        var facts = new List<Fact>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0)
                continue;
            var line = EncryptionScan.Sanitize(raw);

            // S5 backstop: matchTimeout is defense-in-depth behind LinuxTextLogReader's per-line
            // length cap — degrade to the same "unmatched" shape a normal non-matching line already
            // gets, rather than let a pathological line throw and discard every OTHER already-parsed
            // line in this file.
            Match m;
            try { m = LineRe.Match(line); }
            catch (RegexMatchTimeoutException) { m = Match.Empty; }

            if (!m.Success)
            {
                facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                    new Dictionary<string, string?>
                    {
                        ["audit_type"] = null,
                        ["raw_line"] = line,
                        ["source_file"] = path,
                    }));
                continue;
            }

            string auditType = m.Groups[1].Value;
            string epochSec = m.Groups[2].Value;
            string epochMsec = m.Groups[3].Value;
            string eventId = m.Groups[4].Value;
            string rest = m.Groups[5].Value;

            string? timestamp = null;
            if (long.TryParse(epochSec, out var sec) && int.TryParse(epochMsec, out var msec))
                timestamp = DateTimeOffset.FromUnixTimeMilliseconds(sec * 1000L + msec).ToString("O");

            var fields = new Dictionary<string, string>();
            try
            {
                foreach (Match kv in KvRe.Matches(rest))
                {
                    var val = kv.Groups[2].Value;
                    if (val.Length >= 2 && val[0] == '"' && val[^1] == '"')
                        val = val[1..^1];
                    fields.TryAdd(kv.Groups[1].Value, val);
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // Keep the already-matched header (audit_type/event_id/timestamp) — only the
                // key=value field extraction is abandoned for this one line.
            }
            fields.TryGetValue("comm", out var comm);
            fields.TryGetValue("exe", out var exe);
            fields.TryGetValue("key", out var auditKey);
            fields.TryGetValue("success", out var success);
            fields.TryGetValue("syscall", out var syscall);
            fields.TryGetValue("pid", out var pid);
            fields.TryGetValue("uid", out var uid);
            fields.TryGetValue("auid", out var auid);
            fields.TryGetValue("ses", out var ses);

            facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["audit_type"] = auditType,
                    ["event_id"] = eventId,
                    ["timestamp_utc"] = timestamp,
                    ["comm"] = EncryptionScan.Sanitize(comm),
                    ["exe"] = EncryptionScan.Sanitize(exe),
                    ["audit_key"] = EncryptionScan.Sanitize(auditKey),
                    ["success"] = success,
                    ["syscall"] = syscall,
                    ["pid"] = pid,
                    ["uid"] = uid,
                    ["auid"] = auid,
                    ["session_id"] = ses,
                    ["raw_line"] = line,
                    ["source_file"] = path,
                }));
        }
        return facts;
    }
}
