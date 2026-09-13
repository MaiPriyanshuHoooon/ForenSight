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
/// auditd decomposes ONE act into several atomic records that share an event id: a syscall writes
/// SYSCALL + PROCTITLE (+ CWD/PATH/EXECVE/AVC), a login writes USER_ACCT + CRED_ACQ + LOGIN +
/// USER_START. Emitting one fact per line inflated a single act into 7-10 rows — 15,705 records for
/// 10,510 real events on the measured host, with apparmor profile loads alone contributing 42
/// records under one id. Per CLAUDE.md §2c this collector now emits ONE consolidated row per event,
/// synthesising who did it, what executed, in what context and whether it succeeded, and carrying
/// every original raw_line so the full evidentiary record survives.
///
/// Correlation is on (timestamp, serial), NEVER the serial alone: auditd's serial resets and
/// collides across timestamps, so keying on it would merge unrelated events.
///
/// This is assembly of one artifact's own sub-records into the record it describes — not
/// correlation across artifacts, which remains the analyzer layer's job (§6.1). A line that doesn't
/// match the expected <c>type=...msg=audit(...)</c> shape still keeps its sanitized <c>raw_line</c>
/// with a null <c>audit_type</c>, same "never drop, degrade the structured fields" posture as
/// auth.log/syslog.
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

    // auditd's format=enriched separator between the raw and interpreted field blocks — U+001D is
    // the documented ASCII byte, U+FFFD is what it decodes to on this host (see the split point
    // inside ParseLines for why).
    private static readonly char[] EnrichedSeparators = { '', '�' };

    /// <summary>Runs <see cref="KvRe"/> over one half of an audit line (already split clear of the
    /// enriched separator) and writes each key=value pair into <paramref name="fields"/>, applying
    /// the same value-cleaning every field on this artifact gets: quote stripping, auditd's literal
    /// "no value" placeholders collapsed to empty, and the msg='...' trailing-apostrophe fix.</summary>
    private static void ParseKvInto(string text, Dictionary<string, string> fields)
    {
        foreach (Match kv in KvRe.Matches(text))
        {
            var val = kv.Groups[2].Value;
            // Defense in depth: the line is already split at the first separator, but a value
            // still carrying one (an unanticipated second occurrence) is cut rather than kept.
            var separator = val.IndexOfAny(EnrichedSeparators);
            if (separator >= 0)
                val = val[..separator];
            if (val.Length >= 2 && val[0] == '"' && val[^1] == '"')
                val = val[1..^1];
            // auditd spells "no value" as the literal (null); carrying it through renders a
            // column full of the word rather than an empty cell. "unset" is the same idea for the
            // enriched AUID/UID name fields when the underlying id is the sentinel.
            if (val is "(null)" or "?" or "(none)" or "unset")
                val = "";
            // USER_* records wrap their payload in msg='...', so the LAST field on the line
            // carries the closing apostrophe into its value -- "res=success'" never matched
            // the outcome map and every login reported no outcome at all.
            else if (val.Length > 1 && val[^1] == '\'')
                val = val[..^1];
            fields.TryAdd(kv.Groups[1].Value, val);
        }
    }

    public static IReadOnlyList<Fact> Collect(string moduleId, CollectionContext context)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        const string path = "/var/log/audit/audit.log";

        // D1: auditd rotates to audit.log.1 itself and never gzips it — each file parsed separately so source_file stays exact.
        var files = LinuxTextLogReader.ReadWithRotatedSibling(
            moduleId, context, path, Sub, MaxLogLines, accessNote: "audit.log is also typically root-only readable.");
        if (files.Count == 0)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        var ambientDropped = 0;
        foreach (var (file, lines) in files)
        {
            facts.AddRange(ParseLines(moduleId, lines, file, context.AllLogRecordsOptIn, out var dropped));
            ambientDropped += dropped;
        }
        if (ambientDropped > 0)
            DiscloseAmbient(moduleId, context, ambientDropped);
        return facts;
    }

    /// <summary>One parsed audit line, before sibling records are merged into their event.</summary>
    private sealed record AuditRecord(
        string Type, string EventKey, string? Timestamp, string EventId,
        Dictionary<string, string> Fields, string RawLine);

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic audit.log text
    /// (SYSCALL-style lines with quoted and bare values) plus a malformed line (still preserved as a
    /// raw_line-only fact with a null audit_type).</summary>
    /// <summary>Three-argument form for tests and callers that do not need the dropped count.</summary>
    internal static IReadOnlyList<Fact> ParseLines(string moduleId, IEnumerable<string> lines, string path)
        => ParseLines(moduleId, lines, path, allRecords: false, out _);

    internal static IReadOnlyList<Fact> ParseLines(
        string moduleId, IEnumerable<string> lines, string path, bool allRecords, out int ambientDropped)
    {
        var facts = new List<Fact>();
        // Insertion-ordered so events appear in the order the log recorded them.
        Dictionary<string, List<AuditRecord>> events = new(StringComparer.Ordinal);
        var order = new List<string>();

        foreach (var raw in lines)
        {
            if (raw.Length == 0)
                continue;
            var line = EncryptionScan.Sanitize(raw);
            // D-A6: auditd zero-fills a block after an unclean shutdown, so a real record can be
            // preceded by a run of NUL bytes (or the U+FFFD they decode to) that LineRe's anchored
            // '^' then refuses to match at all -- the line survived only as a raw-line-only fact.
            line = line.TrimStart('\0', '�');

            // S5 backstop: matchTimeout is defense-in-depth behind LinuxTextLogReader's per-line
            // length cap — degrade to the same "unmatched" shape a normal non-matching line already
            // gets, rather than let a pathological line throw and discard every OTHER already-parsed
            // line in this file.
            Match m;
            try { m = LineRe.Match(line); }
            catch (RegexMatchTimeoutException) { m = Match.Empty; }

            if (!m.Success)
            {
                // Unparseable lines are never merged into anything — there is no event id to merge
                // them ON, and guessing one would attach a line to an event it may not belong to.
                // They still carry the FULL column set in the same order, because the report derives
                // its column order from the first fact it sees: a short ad-hoc schema here put
                // raw_line in the first column and pushed the event id five columns right.
                facts.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric,
                    EventFields(rawLine: line, sourceFile: path)));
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
                // auditd's ENRICHED records append a second field block -- auditd's OWN uid/gid
                // name resolution, done at record time on the record's own host -- after a
                // separator byte that decodes as U+001D (plain ASCII 0x1D) or U+FFFD (invalid
                // UTF-8, observed on this host's real audit.log). Splitting the line HERE, before
                // the token scan, matters for two reasons a per-value cut alone cannot fix: (1) an
                // unquoted value glued directly to the separator with no space (`res=success'`
                // immediately followed by the enriched block) swallowed the WHOLE interpreted
                // block into that value's own match, so `UID=` never became its own token at all;
                // (2) the separator glued to the START of the next key (after a cleanly-quoted
                // value like `exe="..."`) made the first interpreted key read as the separator
                // plus the name, not the name alone. Splitting first means every enriched
                // key/value pair is parsed clean, on its own.
                var sepIndex = rest.IndexOfAny(EnrichedSeparators);
                var primary = sepIndex >= 0 ? rest[..sepIndex] : rest;
                var enriched = sepIndex >= 0 ? rest[(sepIndex + 1)..] : null;

                ParseKvInto(primary, fields);
                if (enriched is not null)
                    ParseKvInto(enriched, fields);
            }
            catch (RegexMatchTimeoutException)
            {
                // Keep the already-matched header (audit_type/event_id/timestamp) — only the
                // key=value field extraction is abandoned for this one line.
            }

            // Keyed on the INSTANT, not on auditd's serial. auditd spends a fresh serial on each
            // sub-record of one act -- a login is USER_ACCT, CRED_ACQ and USER_START with three
            // serials at the same millisecond -- so keying on the serial left one act spread across
            // three rows.
            //
            // The pid is NOT part of the key: CWD and PROCTITLE carry no pid at all, and adding it
            // would strand them away from the SYSCALL they describe. It is used further down only to
            // split a group whose records name DIFFERENT processes, which is the rare case of two
            // programs logging in the same millisecond.
            var eventKey = $"{epochSec}.{epochMsec}";
            if (!events.TryGetValue(eventKey, out var siblings))
            {
                siblings = new List<AuditRecord>();
                events[eventKey] = siblings;
                order.Add(eventKey);
            }
            siblings.Add(new AuditRecord(auditType, eventKey, timestamp, eventId, fields, line));
        }

        // D-A5: split BEFORE judging ambient-ness. One millisecond can hold two unrelated records
        // (a CONFIG_CHANGE with no pid alongside an unrelated AVC, a real event alongside an ambient
        // one) -- judging IsAmbientKernelEvent on the WHOLE millisecond group let an ambient record
        // borrow a real event's "not ambient" verdict by sharing its timestamp, and fused a
        // CONFIG_CHANGE onto whatever AVC happened to land in the same millisecond. Splitting first
        // means each judged group is the same one SplitByProcess will hand to RegroupSessionEvents.
        var splitGroups = order.SelectMany(k => SplitByProcess(events[k])).ToList();

        // Ambient kernel and service bookkeeping, dropped before anything is emitted. auditd records
        // every AppArmor profile the kernel loads at boot, every systemd unit start and stop, every
        // BPF program load and every netfilter rule install. Measured on a real host they were 3,402
        // of 9,592 rows and not one of them records a person doing anything.
        //
        // An AVC is kept when it is a DENIAL -- something was blocked, which IS a security event --
        // and dropped when it is apparmor="STATUS", the kernel narrating its own profile loading.
        ambientDropped = 0;
        IEnumerable<List<AuditRecord>> separated;
        if (!allRecords)
        {
            var kept = new List<List<AuditRecord>>();
            foreach (var g in splitGroups)
            {
                if (IsAmbientKernelEvent(g))
                {
                    ambientDropped++;
                    continue;
                }
                kept.Add(g);
            }
            separated = kept;
        }
        else
        {
            separated = splitGroups;
        }

        // Second pass: a LOGIN is several audit EVENTS, not several records of one event. auditd
        // gives USER_ACCT, CRED_ACQ and USER_START their own serials milliseconds apart, so the
        // event-id merge above cannot join them -- but they share the process and the session, and
        // an investigator reading "evidence2 logged in" wants one row, not three.
        foreach (var group in RegroupSessionEvents(separated))
            facts.Add(ToConsolidatedFact(moduleId, group, path));

        return facts;
    }

    /// <summary>Audit types that record the machine configuring itself rather than a person acting.
    /// SERVICE_START/STOP is systemd unit lifecycle, BPF is a program load systemd does on every
    /// boot, NETFILTER_CFG is a firewall rule install, CRED_REFR is a credential refresh with no
    /// login behind it.</summary>
    private static readonly HashSet<string> AmbientTypes = new(StringComparer.Ordinal)
    {
        "SERVICE_START", "SERVICE_STOP", "BPF", "NETFILTER_CFG", "CRED_REFR",
        "DAEMON_START", "DAEMON_END", "DAEMON_ROTATE", "CONFIG_CHANGE_NOOP",
    };

    /// <summary>Records that DESCRIBE another record rather than standing on their own. Every
    /// audited act carries a SYSCALL and usually a PROCTITLE, ambient acts included: an AppArmor
    /// profile load is AVC + SYSCALL + PROCTITLE, because apparmor_parser made a syscall to load it.
    /// Treating a SYSCALL as proof that a person acted kept all 1,301 profile loads on the measured
    /// host -- so these support whatever they accompany and never rescue it.</summary>
    private static readonly HashSet<string> SupportingTypes = new(StringComparer.Ordinal)
    {
        "SYSCALL", "PROCTITLE", "CWD", "PATH", "SOCKADDR",
    };

    private static bool IsAmbientKernelEvent(List<AuditRecord> records)
    {
        // An AppArmor DENIAL outranks everything: something was blocked, which is a security event.
        if (records.Any(r => r.Type == "AVC" && r.RawLine.Contains("apparmor=\"DENIED\"", StringComparison.Ordinal)))
            return false;

        var ambient = 0;
        foreach (var r in records)
        {
            if (AmbientTypes.Contains(r.Type) || r.Type == "AVC")
            {
                ambient++;
                continue;
            }
            // A record that is neither ambient nor merely supporting -- a login, an execve, a
            // config change -- makes the whole event real.
            if (!SupportingTypes.Contains(r.Type))
                return false;
        }

        // Supporting records alone are a genuine syscall event; ambient only when something ambient
        // actually led it.
        return ambient > 0;
    }

    internal static void DiscloseAmbient(string moduleId, CollectionContext context, int dropped)
        => context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{Sub}: {dropped:N0} ambient kernel/service event(s) were NOT reported — systemd unit starts and " +
            "stops, BPF program loads, netfilter rule installs, credential refreshes, and AppArmor STATUS records " +
            "(the kernel narrating the profiles it loads at boot, hundreds per boot). None records a person doing " +
            "anything. An AppArmor DENIAL is KEPT: something was blocked, which is a security event, and so is any " +
            "event carrying a syscall or user record alongside. Re-run with --all-log-records for the full set.");

    /// <summary>Records at one instant, split by the process they name. A record carrying NO pid
    /// continues the group it follows ONLY when it is a genuinely descriptive sub-record (CWD and
    /// PROCTITLE never carry a pid, and belong with the SYSCALL they describe). D-A5: a pid-less
    /// record that is NOT one of those (a CONFIG_CHANGE observed with no pid on the real host) is a
    /// standalone act, not a continuation, and must not silently glue onto whatever unrelated record
    /// happened to open the group a moment before it — that is how 7 CONFIG_CHANGE rows fused onto an
    /// unrelated AVC's fields on a real sweep.</summary>
    private static IEnumerable<List<AuditRecord>> SplitByProcess(List<AuditRecord> records)
    {
        var groups = new List<List<AuditRecord>>();
        string? currentPid = null;

        foreach (var r in records)
        {
            var pid = r.Fields.GetValueOrDefault("pid");
            var startNew = groups.Count == 0
                || (!string.IsNullOrEmpty(pid) && currentPid is not null && pid != currentPid)
                || (string.IsNullOrEmpty(pid) && !SupportingTypes.Contains(r.Type));
            if (startNew)
            {
                groups.Add(new List<AuditRecord>());
                currentPid = pid;
            }
            else if (!string.IsNullOrEmpty(pid))
            {
                currentPid = pid;
            }
            groups[^1].Add(r);
        }
        return groups;
    }

    /// <summary>Audit types that are steps of ONE login, and of one logout. Listed rather than
    /// pattern-matched on the "USER_" prefix: USER_AVC and USER_ERR are not session lifecycle.</summary>
    private static readonly Dictionary<string, string> SessionPhase = new(StringComparer.Ordinal)
    {
        ["USER_ACCT"] = "login", ["CRED_ACQ"] = "login", ["USER_START"] = "login",
        ["LOGIN"] = "login", ["USER_LOGIN"] = "login", ["USER_AUTH"] = "login",
        ["USER_END"] = "logout", ["CRED_DISP"] = "logout", ["USER_LOGOUT"] = "logout",
    };

    /// <summary>Unset auid/ses. auditd writes the u32 sentinel, and thousands of unrelated records
    /// share it — grouping on it would merge the whole log into one row.</summary>
    private const string UnsetId = "4294967295";

    /// <summary>D-A4: how a genuinely-unassigned auid/ses (every sibling in the group still carries
    /// the sentinel) is rendered, instead of the raw u32 that reads as a real id.</summary>
    private const string NotYetAssigned = "not yet assigned";

    /// <summary>auditd assigns the real session id only once PAM opens it (USER_START) — everything
    /// BEFORE that in a login carries the unset ses sentinel by construction, on every login,
    /// always (traced end-to-end on a real host: USER_LOGIN/USER_ACCT/CRED_ACQ,LOGIN,SYSCALL,
    /// PROCTITLE all precede USER_START's real ses). Keying on (phase, pid, ses) therefore can
    /// never join a login's own steps together — measured worst-case real-login span is 6.16s,
    /// while a pid reused for a LATER, unrelated login is separated by orders of magnitude more
    /// (measured minimum ~27,947s on the same host) — so a 30s chained gap joins every step of one
    /// login and cannot fuse two distinct ones, even under fast pid recycling.</summary>
    private const double LoginChainGapSeconds = 30;

    private static IEnumerable<List<AuditRecord>> RegroupSessionEvents(IEnumerable<List<AuditRecord>> events)
    {
        var pending = new Dictionary<string, List<AuditRecord>>(StringComparer.Ordinal);
        var order = new List<string>();
        var passthrough = new List<(int Index, List<AuditRecord> Group)>();
        var emitted = new List<(int Index, List<AuditRecord> Group)>();
        var loginChainByPid = new Dictionary<string, List<(int Index, AuditRecord Record)>>(StringComparer.Ordinal);
        var index = 0;

        foreach (var group in events)
        {
            var phase = group.Count == 1 ? SessionPhase.GetValueOrDefault(group[0].Type) : null;
            var pid = group[0].Fields.GetValueOrDefault("pid");
            var ses = group[0].Fields.GetValueOrDefault("ses");

            // Every login-phase record for a real pid is chained by time gap, REGARDLESS of its own
            // ses value — USER_START carries the real ses while USER_LOGIN/USER_ACCT/CRED_ACQ
            // earlier in the SAME login still carry the sentinel, and all of them are one login.
            // The old (phase, pid, ses) key stays in place for LOGOUT (ses is real from the first
            // logout record) and for every other phase; only login is relaxed here.
            if (phase == "login" && !string.IsNullOrEmpty(pid) && pid != UnsetId)
            {
                if (!loginChainByPid.TryGetValue(pid, out var chain))
                    loginChainByPid[pid] = chain = new List<(int, AuditRecord)>();
                chain.Add((index++, group[0]));
                continue;
            }

            // Only single-record session steps are regrouped, and only when the process AND session
            // are both real: one pid in one session IS one login attempt.
            if (phase is null || string.IsNullOrEmpty(pid) || string.IsNullOrEmpty(ses)
                || ses == UnsetId || pid == UnsetId)
            {
                passthrough.Add((index++, group));
                continue;
            }

            var key = $"{phase}|{pid}|{ses}";
            if (!pending.TryGetValue(key, out var bucket))
            {
                pending[key] = bucket = new List<AuditRecord>();
                order.Add(key);
                emitted.Add((index++, bucket));
            }
            bucket.Add(group[0]);
        }

        // Chain each pid's login-phase records: consecutive records join while the gap to the NEXT
        // one is <=30s, so a pid reused hours or days later for an unrelated login starts a fresh
        // group instead of fusing into the first (see LoginChainGapSeconds for the measured margin).
        var chained = new List<(int Index, List<AuditRecord> Group)>();
        foreach (var (_, records) in loginChainByPid)
        {
            List<AuditRecord>? current = null;
            DateTimeOffset? lastTs = null;
            foreach (var (idx, rec) in records)
            {
                var ts = ParseTimestamp(rec.Timestamp);
                // A missing timestamp on either side cannot be proven within the gap, so it starts
                // its own group rather than risk fusing two unrelated logins silently.
                if (current is not null && lastTs is not null && ts is not null
                    && (ts.Value - lastTs.Value).TotalSeconds <= LoginChainGapSeconds)
                {
                    current.Add(rec);
                }
                else
                {
                    current = new List<AuditRecord> { rec };
                    chained.Add((idx, current));
                }
                if (ts is not null)
                    lastTs = ts;
            }
        }
        emitted.AddRange(chained);

        // Restore log order across both kinds.
        return passthrough.Concat(emitted).OrderBy(x => x.Index).Select(x => x.Group);
    }

    /// <summary>
    /// One act, one row. Reads each field from whichever sibling record carries it — auditd spreads
    /// the answer across its sub-records, so `exe` may be on SYSCALL while the account is on
    /// USER_ACCT and the command line is hex on PROCTITLE.
    /// </summary>
    private static Fact ToConsolidatedFact(string moduleId, List<AuditRecord> records, string path)
    {
        // First non-empty value for a key, across the event's records in log order.
        string? Pick(string name)
        {
            foreach (var r in records)
                if (r.Fields.TryGetValue(name, out var v) && !string.IsNullOrEmpty(v) && v != "?" && v != "(null)")
                    return v;
            return null;
        }

        // D-A4: auditd assigns auid/ses only once PAM opens the session (USER_START); every sibling
        // record BEFORE that carries the u32 sentinel, which Pick's first-non-empty rule preferred
        // over the real value a later sibling in the SAME group carries. Prefer any non-sentinel
        // sighting; fall back to the sentinel only when every sibling carries it.
        string? PickPreferNonSentinel(string name)
        {
            string? sentinel = null;
            foreach (var r in records)
                if (r.Fields.TryGetValue(name, out var v) && !string.IsNullOrEmpty(v) && v != "?" && v != "(null)")
                {
                    if (v != UnsetId) return v;
                    sentinel ??= v;
                }
            return sentinel;
        }

        var first = records[0];
        // auid is the LOGIN uid -- the human behind the act, preserved across su/sudo, which is
        // exactly what an investigator wants and what `uid` loses. acct is what USER_* records name.
        var auid = PickPreferNonSentinel("auid");
        var uid = Pick("uid");
        // auditd's own enriched AUID=/UID= resolution (done at record time, on the record's OWN
        // host) is preferred over a local /etc/passwd lookup: ResolveAccount reads the SCANNING
        // machine's passwd file, which is only correct because this is a live, same-host scan. A
        // Lab-mode audit.log pulled from a DIFFERENT seized machine would resolve every uid against
        // the wrong file, or fail outright, while the enriched fields are correct regardless of
        // what machine is doing the analysis.
        var account = Pick("acct") ?? Pick("AUID") ?? Pick("UID") ?? ResolveAccount(auid) ?? ResolveAccount(uid);

        // D-A1: OpenSSH's audit-linux.c writes a USER_LOGIN/USER_AUTH "res=failed" for the client's
        // initial `none`-auth probe on EVERY ssh connection (terminal=sshd), success or not, and Pick
        // takes the FIRST record in log order -- so the probe's failure shadowed the real USER_START/
        // CRED_ACQ success that followed it in the same instance. A session that actually opened is
        // Success regardless of what an earlier probe record in the group says; only a group with NO
        // opened session falls back to the plain res=/success= reading, which is the genuine failure
        // case (a login that never got as far as USER_START).
        var reachedSession = records.Any(r =>
            r.Type == "USER_START" || (r.Type == "LOGIN" && r.Fields.GetValueOrDefault("res") == "1"));
        // res=success/failed on USER_* records; success=yes/no on SYSCALL. One plain-language column.
        // res= is spelled success/failed on USER_* records and 1/0 on CONFIG_CHANGE; success= is
        // yes/no on SYSCALL. Each candidate is tried until one is RECOGNISED -- taking the first
        // present instead meant a CONFIG_CHANGE's "res=1" shadowed the SYSCALL's "success=yes" in
        // the same event and the row reported no outcome at all.
        var outcome = reachedSession ? "Success" : Outcome(Pick("res")) ?? Outcome(Pick("success"));

        var types = records.Select(r => r.Type).Distinct(StringComparer.Ordinal).ToList();

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, EventFields(
            timestamp: first.Timestamp,
            eventId: string.Join(", ", records.Select(r => r.EventId).Distinct(StringComparer.Ordinal)),
            // What the event WAS, in one label. A regrouped login reads "login", not whichever of
            // USER_ACCT/CRED_ACQ/USER_START happened to be logged first.
            eventType: types.Count > 1 && SessionPhase.TryGetValue(types[0], out var phase) ? phase : types[0],
            account: account,
            executable: Pick("exe"),
            // PROCTITLE carries the full argv, hex-encoded and NUL-separated. Undecoded it is an
            // unreadable blob in its own row; decoded and merged here it is the command that ran.
            commandLine: DecodeProctitle(Pick("proctitle")),
            processName: Pick("comm"),
            outcome: outcome,
            workingDirectory: Pick("cwd"),
            filePath: Pick("name"),
            terminal: Pick("terminal") ?? Pick("tty"),
            remoteAddr: Pick("addr"),
            auditKey: Pick("key"),
            syscall: Pick("syscall"),
            pid: Pick("pid"),
            loginUid: auid == UnsetId ? NotYetAssigned : auid,
            sessionId: PickPreferNonSentinel("ses") is var ses && ses == UnsetId ? NotYetAssigned : ses,
            recordTypes: string.Join(", ", types),
            recordCount: records.Count.ToString(),
            rawLine: string.Join("\n", records.Select(r => r.RawLine)),
            sourceFile: path));
    }

    /// <summary>
    /// THE column order for this sub-artifact, and the only place it is written. Both the
    /// consolidated path and the unparsed-line path build their fields here so every row carries the
    /// same keys in the same order — the report takes its column order from the first fact it sees,
    /// so a second ad-hoc shape put raw_line in column one and pushed the event id five columns right.
    ///
    /// Column order is operator-specified (2026-09-03): event id, what it was, who did it, what
    /// executed, the verbatim line, when, then the command and the remaining detail. `raw_line`
    /// sits high on purpose — an examiner reads the original text beside the decoded fields rather
    /// than scrolling to the end of the row for it.
    ///
    /// 100% of the evidentiary record is in `raw_line`: every original line of the event, in log
    /// order. It keeps that exact name — renaming it to `raw_lines` once silently emptied the
    /// column every consumer reads, which is a schema break dressed up as a plural.
    /// </summary>
    private static Dictionary<string, string?> EventFields(
        string? timestamp = null, string? eventId = null, string? eventType = null, string? account = null,
        string? executable = null, string? commandLine = null, string? processName = null, string? outcome = null,
        string? workingDirectory = null, string? filePath = null, string? terminal = null, string? remoteAddr = null,
        string? auditKey = null, string? syscall = null, string? pid = null, string? loginUid = null,
        string? sessionId = null, string? recordTypes = null, string? recordCount = null,
        string? rawLine = null, string? sourceFile = null) =>
        new()
        {
            ["event_id"] = eventId,
            ["event_type"] = eventType,
            ["user_account"] = EncryptionScan.Sanitize(account),
            ["executable"] = EncryptionScan.Sanitize(executable),
            ["raw_line"] = rawLine,
            ["timestamp_utc"] = timestamp,
            ["command_line"] = EncryptionScan.Sanitize(commandLine),
            ["process_name"] = EncryptionScan.Sanitize(processName),
            ["outcome"] = outcome,
            ["working_directory"] = EncryptionScan.Sanitize(workingDirectory),
            ["file_path"] = EncryptionScan.Sanitize(filePath),
            ["terminal"] = EncryptionScan.Sanitize(terminal),
            ["remote_addr"] = EncryptionScan.Sanitize(remoteAddr),
            ["audit_key"] = EncryptionScan.Sanitize(auditKey),
            ["syscall"] = syscall,
            ["pid"] = pid,
            ["login_uid"] = loginUid,
            ["session_id"] = sessionId,
            // The audit sub-records this row was assembled from, and how many there were -- the
            // reader can see the merge happened and reconcile it against raw_line.
            ["record_types"] = recordTypes,
            ["record_count"] = recordCount,
            ["source_file"] = sourceFile,
        };

    private static DateTimeOffset? ParseTimestamp(string? iso) =>
        DateTimeOffset.TryParse(iso, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.RoundtripKind, out var dto) ? dto : null;

    private static string? Outcome(string? value) => value switch
    {
        "success" or "yes" or "1" => "Success",
        "failed" or "no" or "0" => "Failed",
        _ => null,
    };

    /// <summary>auditd hex-encodes proctitle whenever the command line contains a space or quote,
    /// and NUL-separates its arguments. An unencoded one is passed through unchanged.</summary>
    internal static string? DecodeProctitle(string? proctitle)
    {
        if (string.IsNullOrEmpty(proctitle))
            return null;
        // Odd length or a non-hex character means it is already plain text.
        if (proctitle.Length % 2 != 0 || !proctitle.All(Uri.IsHexDigit))
            return proctitle;

        try
        {
            var bytes = Convert.FromHexString(proctitle);
            // argv is NUL-separated; a trailing NUL would leave a dangling space.
            return System.Text.Encoding.UTF8.GetString(bytes).Replace('\0', ' ').TrimEnd();
        }
        catch (FormatException)
        {
            return proctitle;
        }
    }

    /// <summary>uid -> account name from /etc/passwd (CLAUDE.md §4B User Context). Cached for the
    /// scan; an unknown uid returns null rather than a guess.</summary>
    private static Dictionary<string, string>? _accounts;

    private static string? ResolveAccount(string? uid)
    {
        if (string.IsNullOrEmpty(uid))
            return null;
        _accounts ??= LoadAccounts();
        return _accounts.GetValueOrDefault(uid);
    }

    private static Dictionary<string, string> LoadAccounts()
    {
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        try
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var f = line.Split(':');
                if (f.Length >= 3 && f[0].Length > 0 && f[2].Length > 0)
                    map[f[2]] = f[0];
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* stay unresolved */ }
        return map;
    }
}
