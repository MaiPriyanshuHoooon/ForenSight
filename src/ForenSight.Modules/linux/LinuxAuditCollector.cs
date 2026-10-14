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

            // D3: sec/msec come straight off the log line; sec*1000L can overflow a long before any
            // range check, so this routes through EpochTime, which bounds sec first.
            string? timestamp = null;
            if (long.TryParse(epochSec, out var sec) && int.TryParse(epochMsec, out var msec))
                timestamp = EpochTime.FromUnixSecondsAndMilliseconds(sec, msec)?.ToString("O");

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

        // Third pass: L-AUD-SESSION's instances are the unit sudo/pkexec elevation counts and cron/
        // denial aggregation both build on, so all three run over the instance-level fact list, in
        // this order (elevation counts need the still-unaggregated per-run cron/login facts).
        facts = ComputeElevations(facts);
        facts = AggregateCronSessions(facts, moduleId);
        facts = AggregateDenialShapes(facts, moduleId);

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

    /// <summary>L-AUD-SESSION: audit types that are STEPS of a PAM session/elevation lifecycle, from
    /// the initial USER_LOGIN probe through the kernel's auid/ses assignment (LOGIN/SYSCALL/
    /// PROCTITLE) to the terminating USER_END/CRED_DISP/USER_LOGOUT. A group whose types are ALL in
    /// this set is a candidate for the open/close instance model below; USER_AVC and USER_ERR are
    /// deliberately absent -- they are not session lifecycle.</summary>
    private static readonly HashSet<string> SessionLifecycleTypes = new(StringComparer.Ordinal)
    {
        "USER_LOGIN", "USER_AUTH", "USER_ACCT", "CRED_ACQ", "CRED_REFR", "USER_START",
        "LOGIN", "SYSCALL", "PROCTITLE", "USER_END", "CRED_DISP", "USER_LOGOUT",
    };

    /// <summary>The records that CLOSE a session/elevation instance -- a later record for the same
    /// (ses, exe) key after one of these is a NEW instance, never a continuation.</summary>
    private static readonly HashSet<string> SessionCloseTypes = new(StringComparer.Ordinal)
    {
        "USER_END", "CRED_DISP", "USER_LOGOUT",
    };

    /// <summary>Unset auid/ses. auditd writes the u32 sentinel, and thousands of unrelated records
    /// share it — grouping on it would merge the whole log into one row.</summary>
    private const string UnsetId = "4294967295";

    /// <summary>D-A4: how a genuinely-unassigned auid/ses (every sibling in the group still carries
    /// the sentinel) is rendered, instead of the raw u32 that reads as a real id.</summary>
    private const string NotYetAssigned = "not yet assigned";

    /// <summary>First non-empty value for a field across a set of records, in order. Shared by
    /// <see cref="ToConsolidatedFact"/> and <see cref="RegroupSessionEvents"/> so both read auditd's
    /// "no value" placeholders identically.</summary>
    private static string? PickField(IReadOnlyList<AuditRecord> records, string name)
    {
        foreach (var r in records)
            if (r.Fields.TryGetValue(name, out var v) && !string.IsNullOrEmpty(v) && v != "?" && v != "(null)")
                return v;
        return null;
    }

    /// <summary>D-A4: the first NON-SENTINEL value for a field across a set of records, falling back
    /// to the sentinel only when every sibling carries it.</summary>
    private static string? PickFieldPreferNonSentinel(IReadOnlyList<AuditRecord> records, string name)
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

    /// <summary>
    /// L-AUD-SESSION (subsumes D-A2): one PAM session or elevation is ONE row, open at its first
    /// record and closed at USER_END/CRED_DISP/USER_LOGOUT. Grouped on the auditd-assigned SESSION ID
    /// (real, never the sentinel) plus the actor executable -- ses is a small per-boot counter auditd
    /// reuses, so a LATER record for the same (ses, exe) key after a close is a NEW instance, never a
    /// continuation of one already closed. A sudo/pkexec elevation runs INSIDE the login's own ses but
    /// under a DIFFERENT exe, so it opens its OWN instance under this same model rather than folding
    /// into the login it belongs to -- <see cref="ComputeElevations"/> correlates the two afterward.
    ///
    /// Every step BEFORE PAM/the kernel assigns the real ses (USER_LOGIN/USER_AUTH/USER_ACCT/CRED_ACQ)
    /// still carries the sentinel by construction. Those are held pending on the ACTOR's pid and
    /// absorbed into the instance the moment a real-ses record for that SAME pid opens one -- the
    /// existing pid-chain mechanism, now feeding an instance rather than emitting its own row. A pid
    /// whose pending chain never resolves into a real session (a genuine failed login/auth attempt
    /// that never reaches USER_START) is flushed as its OWN standalone row instead, the moment that
    /// pid does anything else, or at the end of the file, whichever comes first -- never silently lost.
    /// </summary>
    /// <summary>D-A2-era guard, preserved: a pid reused hours or days later for an unrelated
    /// login/elevation attempt must never fuse into an EARLIER pending chain on the same pid just
    /// because neither has resolved yet. Measured worst-case real pending-chain span is seconds; a
    /// pid reused for something unrelated is separated by orders of magnitude more. Without this
    /// bound, two isolated same-pid sentinel records arbitrarily far apart merge into one row.</summary>
    private const double PendingChainGapSeconds = 30;

    private static IEnumerable<List<AuditRecord>> RegroupSessionEvents(IEnumerable<List<AuditRecord>> groups)
    {
        // Closed is NOT removed from the dictionary the instant a close-type record arrives:
        // USER_END and CRED_DISP are TWO steps of the same logout (D-A2/L-AUD-SESSION), and closing
        // outright on the first of them stranded the second with nowhere to join, reporting one
        // logout as two rows. A key stays resolvable, marked Closed, so a further close-type record
        // for it still merges; only a NON-close-type record under the SAME reused key proves it is a
        // genuinely new instance (ses reuse, D-A2's "254 pairs carry more than one LOGIN" case).
        var openInstances = new Dictionary<(string Ses, string Exe), (List<AuditRecord> Records, bool Closed)>();
        var pendingByPid = new Dictionary<string, (int FirstIndex, List<AuditRecord> Records, DateTimeOffset? LastTs)>(StringComparer.Ordinal);
        var result = new List<(int Index, List<AuditRecord> Group)>();
        var index = 0;

        foreach (var group in groups)
        {
            var i = index++;
            var types = new HashSet<string>(group.Select(r => r.Type), StringComparer.Ordinal);
            var isLifecycleShape = types.Count > 0 && types.All(SessionLifecycleTypes.Contains);
            var pid = PickField(group, "pid");
            var hasRealPid = !string.IsNullOrEmpty(pid) && pid != UnsetId;

            if (isLifecycleShape)
            {
                var ses = PickFieldPreferNonSentinel(group, "ses");
                if (!string.IsNullOrEmpty(ses) && ses != UnsetId)
                {
                    // A real session id opens or continues an instance. First absorb anything
                    // pending on the SAME pid -- the sentinel-ses steps of this exact login/elevation.
                    var records = new List<AuditRecord>();
                    var firstIndex = i;
                    if (hasRealPid && pendingByPid.Remove(pid!, out var pend))
                    {
                        records.AddRange(pend.Records);
                        // The pending chain started earlier in the log; the instance's position is
                        // where IT began, not where the real-ses record that opened it landed.
                        firstIndex = pend.FirstIndex;
                    }
                    records.AddRange(group);

                    var exe = PickField(records, "exe") ?? "";
                    var key = (ses, exe);
                    var isCloseTypeGroup = types.Overlaps(SessionCloseTypes);
                    if (openInstances.TryGetValue(key, out var existingInstance) && !(existingInstance.Closed && !isCloseTypeGroup))
                    {
                        // Continuing the open instance, OR a further close-type record joining one
                        // already marked Closed (the USER_END -> CRED_DISP case).
                        existingInstance.Records.AddRange(records);
                        openInstances[key] = (existingInstance.Records, existingInstance.Closed || isCloseTypeGroup);
                    }
                    else
                    {
                        // Either nothing under this key yet, or the key is Closed and this record is
                        // NOT a close-type -- ses was reused for a genuinely new instance.
                        openInstances[key] = (records, isCloseTypeGroup);
                        result.Add((firstIndex, records));
                    }
                    continue;
                }

                if (hasRealPid)
                {
                    // Pre-session sentinel step: held pending until a real-ses record for this SAME
                    // pid opens an instance (absorbed above), or until it is flushed below.
                    var ts = ParseTimestamp(group[0].Timestamp);
                    if (pendingByPid.TryGetValue(pid!, out var existing)
                        && existing.LastTs is not null && ts is not null
                        && (ts.Value - existing.LastTs.Value).TotalSeconds <= PendingChainGapSeconds)
                    {
                        existing.Records.AddRange(group);
                        pendingByPid[pid!] = (existing.FirstIndex, existing.Records, ts);
                    }
                    else
                    {
                        // Either nothing pending yet, or the gap since the last pending record for
                        // this pid is too large to be the SAME unresolved attempt -- flush the old
                        // chain as its own standalone row (it is proven never to resolve, since this
                        // pid is now doing something new) and start a fresh one.
                        if (existing.Records is not null)
                            result.Add((existing.FirstIndex, existing.Records));
                        pendingByPid[pid!] = (i, new List<AuditRecord>(group), ts);
                    }
                    continue;
                }
            }

            // Not part of the session-lifecycle shape (or lifecycle-shaped with no pid at all):
            // standalone. It also interrupts any pending chain on the same pid -- a pid reused for
            // something unrelated proves that chain will never resolve into a real session, so it is
            // flushed now, at its own original position, rather than left to wait forever.
            if (hasRealPid && pendingByPid.Remove(pid!, out var stale))
                result.Add((stale.FirstIndex, stale.Records));
            result.Add((i, group));
        }

        // End of file: anything still pending never resolved into a real session -- a genuine failed
        // login/auth attempt that never reached USER_START -- reported as its own row, not dropped.
        foreach (var pend in pendingByPid.Values)
            result.Add((pend.FirstIndex, pend.Records));

        return result.OrderBy(x => x.Index).Select(x => x.Group);
    }

    /// <summary>Executables that mean "an elevation", not a login -- sudo (both the classic and
    /// sudo-rs `/usr/lib/cargo/bin/sudo` paths) and pkexec.</summary>
    private static bool IsElevationExecutable(string? exe) =>
        exe is not null && (exe.Contains("/sudo", StringComparison.Ordinal) || exe.EndsWith("/pkexec", StringComparison.Ordinal));

    /// <summary>
    /// §4B: stamps `elevations` on a session instance -- the count of sudo/pkexec instances sharing
    /// its session id, correlated AFTER L-AUD-SESSION has built the instances (an elevation runs
    /// inside the login's ses under a different exe, per <see cref="RegroupSessionEvents"/>) and
    /// BEFORE cron/denial aggregation collapses the per-run rows this needs to see individually.
    /// </summary>
    internal static List<Fact> ComputeElevations(List<Fact> facts)
    {
        var elevationCountBySes = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var f in facts)
        {
            var ses = f.Fields.GetValueOrDefault("session_id");
            if (!string.IsNullOrEmpty(ses) && ses != NotYetAssigned && IsElevationExecutable(f.Fields.GetValueOrDefault("executable")))
                elevationCountBySes[ses] = elevationCountBySes.GetValueOrDefault(ses) + 1;
        }
        if (elevationCountBySes.Count == 0)
            return facts;

        return facts.Select(f =>
        {
            var ses = f.Fields.GetValueOrDefault("session_id");
            // An elevation never carries its own sibling count as if it were the login it ran inside.
            if (string.IsNullOrEmpty(ses) || ses == NotYetAssigned
                || IsElevationExecutable(f.Fields.GetValueOrDefault("executable"))
                || !elevationCountBySes.TryGetValue(ses, out var count))
                return f;
            var fields = new Dictionary<string, string?>(f.Fields, StringComparer.Ordinal) { ["elevations"] = count.ToString() };
            return f with { Fields = fields };
        }).ToList();
    }

    /// <summary>Executables that are the cron daemon opening a job's PAM session.</summary>
    private static bool IsCronExecutable(string? exe) =>
        exe is not null && (exe.EndsWith("/cron", StringComparison.Ordinal) || exe.EndsWith("/crond", StringComparison.Ordinal));

    /// <summary>
    /// L-AUD-CRON: §2c -- cron opens a fresh PAM session (its own L-AUD-SESSION instance) for every
    /// job run, and auditd's own record carries no command (that lives in the System Journal CRON
    /// line and the job definition in Persistence/cron). This artifact only attests THAT cron opened
    /// a session for an account, so the intelligence here is the CADENCE, not the individual run --
    /// one row per account, keyed on the ACTOR (`acct`, the field auditd fills from the crontab
    /// owner), never the WRITER (every row here is written by cron itself, uid 0). Every original
    /// raw_line survives, concatenated, so the underlying per-run evidence is never lost.
    /// </summary>
    internal static List<Fact> AggregateCronSessions(List<Fact> facts, string moduleId)
    {
        var cronRuns = facts.Where(f => IsCronExecutable(f.Fields.GetValueOrDefault("executable"))).ToList();
        if (cronRuns.Count == 0)
            return facts;

        var others = facts.Where(f => !IsCronExecutable(f.Fields.GetValueOrDefault("executable"))).ToList();
        foreach (var group in cronRuns.GroupBy(f => f.Fields.GetValueOrDefault("user_account") ?? "(unresolved)"))
        {
            var times = group
                .Select(f => ParseTimestamp(f.Fields.GetValueOrDefault("session_start") ?? f.Fields.GetValueOrDefault("timestamp_utc")))
                .Where(t => t is not null).Select(t => t!.Value).OrderBy(t => t).ToList();

            var gaps = new List<double>();
            for (var i = 1; i < times.Count; i++)
                gaps.Add((times[i] - times[i - 1]).TotalSeconds);
            gaps.Sort();
            double? median = gaps.Count == 0 ? null
                : gaps.Count % 2 == 1 ? gaps[gaps.Count / 2]
                : (gaps[gaps.Count / 2 - 1] + gaps[gaps.Count / 2]) / 2;

            var runs = group.ToList();
            others.Add(new Fact(moduleId, Sub, FactClassification.SystemContextMetric, new Dictionary<string, string?>
            {
                ["event_type"] = "cron_session",
                ["user_account"] = group.Key,
                ["executable"] = runs[0].Fields.GetValueOrDefault("executable"),
                ["run_count"] = runs.Count.ToString(),
                ["first_run_utc"] = times.Count > 0 ? times[0].ToString("O") : null,
                ["last_run_utc"] = times.Count > 0 ? times[^1].ToString("O") : null,
                ["median_interval_seconds"] = median?.ToString("F0"),
                ["record_count"] = runs.Sum(r => int.TryParse(r.Fields.GetValueOrDefault("record_count"), out var c) ? c : 1).ToString(),
                ["raw_line"] = string.Join("\n", runs.Select(r => r.Fields.GetValueOrDefault("raw_line")).Where(l => !string.IsNullOrEmpty(l))),
                ["source_file"] = runs[0].Fields.GetValueOrDefault("source_file"),
            }));
        }
        return others;
    }

    /// <summary>Record types a denial/anomaly shape is built from.</summary>
    private static readonly HashSet<string> DenialTypes = new(StringComparer.Ordinal) { "AVC", "USER_AVC", "SECCOMP", "TRUSTED_APP" };

    /// <summary>
    /// L-AUD-DENIAL: §2c -- one row per DISTINCT denial shape (record type, apparmor verdict,
    /// operation, profile, denied object name, comm, mask, account) rather than one row per
    /// occurrence. The profile names the confined OBJECT, `comm` the ACTOR, `name`/`file_path` the
    /// object denied -- all auditd's own fields, never a hand-built denylist. Nothing is removed: a
    /// denial of a user-launched process still stays, once, with its `count`/`first_seen_utc`/
    /// `last_seen_utc` and every original raw_line concatenated.
    /// </summary>
    internal static List<Fact> AggregateDenialShapes(List<Fact> facts, string moduleId)
    {
        bool IsDenial(Fact f) => f.Fields.GetValueOrDefault("event_type") is string t && DenialTypes.Contains(t);
        var denials = facts.Where(IsDenial).ToList();
        if (denials.Count == 0)
            return facts;

        var others = facts.Where(f => !IsDenial(f)).ToList();
        string ShapeKey(Fact f) => string.Join('', new[]
        {
            f.Fields.GetValueOrDefault("event_type"), f.Fields.GetValueOrDefault("apparmor_verdict"),
            f.Fields.GetValueOrDefault("operation"), f.Fields.GetValueOrDefault("apparmor_profile"),
            f.Fields.GetValueOrDefault("file_path"), f.Fields.GetValueOrDefault("process_name"),
            f.Fields.GetValueOrDefault("denied_mask"), f.Fields.GetValueOrDefault("user_account"),
        });

        foreach (var group in denials.GroupBy(ShapeKey))
        {
            var members = group.OrderBy(f => f.Fields.GetValueOrDefault("timestamp_utc"), StringComparer.Ordinal).ToList();
            var timestamps = members.Select(m => m.Fields.GetValueOrDefault("timestamp_utc")).Where(t => !string.IsNullOrEmpty(t)).ToList();
            var fields = new Dictionary<string, string?>(members[0].Fields, StringComparer.Ordinal)
            {
                ["count"] = members.Count.ToString(),
                ["first_seen_utc"] = timestamps.Count > 0 ? timestamps.Min(StringComparer.Ordinal) : null,
                ["last_seen_utc"] = timestamps.Count > 0 ? timestamps.Max(StringComparer.Ordinal) : null,
                ["record_count"] = members.Sum(m => int.TryParse(m.Fields.GetValueOrDefault("record_count"), out var c) ? c : 1).ToString(),
                ["raw_line"] = string.Join("\n", members.Select(m => m.Fields.GetValueOrDefault("raw_line")).Where(l => !string.IsNullOrEmpty(l))),
            };
            others.Add(members[0] with { Fields = fields });
        }
        return others;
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
        var exe = Pick("exe");

        // §4B: for a MERGED session/elevation/cron instance (L-AUD-SESSION), session_start/
        // session_end/duration are the row's own act boundary -- meaningless noise on a genuine
        // single-record standalone (an AVC, a config change), so left null there.
        string? sessionStart = null, sessionEnd = null;
        double? durationSeconds = null;
        if (records.Count > 1)
        {
            sessionStart = first.Timestamp;
            sessionEnd = records[^1].Timestamp;
            var startTs = ParseTimestamp(sessionStart);
            var endTs = ParseTimestamp(sessionEnd);
            if (startTs is not null && endTs is not null)
                durationSeconds = (endTs.Value - startTs.Value).TotalSeconds;
        }

        return new Fact(moduleId, Sub, FactClassification.SystemContextMetric, EventFields(
            timestamp: first.Timestamp,
            eventId: string.Join(", ", records.Select(r => r.EventId).Distinct(StringComparer.Ordinal)),
            // What the event WAS, in one label. A regrouped SESSION/elevation/cron instance reads
            // what kind it is, not whichever sub-record happened to be logged first -- but an
            // ordinary multi-record merge that is NOT a session instance (SYSCALL+CWD+PROCTITLE for
            // one exec, e.g.) must keep reading as its own real type, not be swept into "login".
            eventType: types.Count > 1 && types.All(SessionLifecycleTypes.Contains)
                ? (types.All(SessionCloseTypes.Contains) ? "logout"
                   : IsElevationExecutable(exe) ? "elevation"
                   : IsCronExecutable(exe) ? "cron_session"
                   : "login")
                : types[0],
            account: account,
            executable: exe,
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
            sourceFile: path,
            sessionStart: sessionStart,
            sessionEnd: sessionEnd,
            durationSeconds: durationSeconds?.ToString("F0"),
            // §4A decode, AVC/SECCOMP only (null elsewhere) -- L-AUD-DENIAL's shape key.
            apparmorVerdict: Pick("apparmor"),
            operation: Pick("operation"),
            apparmorProfile: Pick("profile") ?? Pick("label"),
            deniedMask: Pick("denied_mask") ?? Pick("mask")));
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
        string? rawLine = null, string? sourceFile = null, string? sessionStart = null, string? sessionEnd = null,
        string? durationSeconds = null, string? apparmorVerdict = null, string? operation = null,
        string? apparmorProfile = null, string? deniedMask = null) =>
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
            // §4B: only meaningful on a merged L-AUD-SESSION instance (null on a single-record
            // standalone row). `elevations` is stamped afterward by ComputeElevations, once every
            // instance in the file is known — declared here so every row carries the same column.
            ["session_start"] = sessionStart,
            ["session_end"] = sessionEnd,
            ["duration_seconds"] = durationSeconds,
            ["elevations"] = null,
            // §4A decode -- AVC/SECCOMP only, L-AUD-DENIAL's shape key; null on every other row.
            ["apparmor_verdict"] = apparmorVerdict,
            ["operation"] = operation,
            ["apparmor_profile"] = EncryptionScan.Sanitize(apparmorProfile),
            ["denied_mask"] = deniedMask,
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
