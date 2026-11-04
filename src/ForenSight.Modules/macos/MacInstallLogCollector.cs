using System.Globalization;
using System.Text.RegularExpressions;
using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.MacOS;

/// <summary>
/// macOS Install/Mount sub-collector for Gateway #15 phase-2a
/// (docs/gateways/filesystem-system-artifacts.md §1.2 row "Install / mount"): the installer log
/// (<c>/var/log/install.log</c>) and a reduced-scope Gatekeeper (<c>SystemPolicyConfiguration</c>)
/// pass. Disk-arbitration / external-media-attach history is deliberately NOT built here — the
/// gateway brief allows skipping it when there is no clean on-disk log beyond what USB
/// persistence artifacts already cover, and this dev host has no such standalone log either
/// (macOS attach history lives in the Unified Log / <c>fseventsd</c>, both explicitly Lab-tier,
/// out of scope this round).
///
/// <c>install.log</c> is a plain-text, timestamped line format (verified on this dev host:
/// <c>&lt;date&gt;&lt;tz&gt; &lt;host&gt; &lt;process&gt;[&lt;pid&gt;]: &lt;message&gt;</c>) that can legitimately
/// grow into the tens of megabytes.
///
/// §10.5 CORRECTION (docs/PLAN-SYSTEM-NOISE-FILTERING.md): this used to read a fixed 5MB byte-TAIL,
/// then cap by fact count within that tail — both caps selecting on RECENCY alone. Measured on a
/// real host: of the 5,000 rows that recency-only cap kept, only 10 (0.2%) named an actual
/// install/remove action; the single most common line (840/5,000, 16.8%) was
/// "Package Authoring: error running install" — a repeated ERROR, not a completed action. Recency
/// is a bad proxy for relevance in THIS log (unlike Prefetch/LNK, where recency of use genuinely
/// tracks intent), because the noise-dominated recent tail can bury the genuine events further
/// back. Fixed: a full-bounded read (no more byte-tail, no more truncated-first-line handling) feeds
/// a content ruleset — modeled on <c>Linux.ContainerLogRules</c>'s own "classify every line, cap
/// what MATCHED" shape — that keeps only lines naming an install/remove verb, BEFORE the fact cap
/// bites. Both disclosure fields (<c>FootprintKind.Other</c> at the byte-tail read and at the
/// fact-cap queue) already existed and are UNCHANGED in intent; only the content-relevance rule
/// ahead of the cap and the read primitive are new.
///
/// <c>SystemPolicyConfiguration</c> (<c>/var/db/SystemPolicyConfiguration</c>) was inspected on
/// this dev host: the per-app Gatekeeper assessment/exec-policy databases
/// (<c>SystemPolicy</c>/<c>ExecPolicy</c>/<c>Tickets</c>, real SQLite DBs) are root-owned,
/// mode 0600 — unreadable without elevation on a live system. Only a handful of small,
/// world-readable XML plists sit alongside them (<c>SystemPolicy-prefs.plist</c> — the
/// Gatekeeper on/off toggle — plus allow-list/entitlement plists with no per-app assessment
/// history). <c>ponytail:</c> this is a REDUCED-SCOPE pass: the world-readable
/// <c>SystemPolicy-prefs.plist</c> toggle, plus a best-effort (documented, not locally
/// hardware-verified — root access was not available on this dev host) SQLite read of
/// <c>SystemPolicy</c>'s well-documented <c>authority</c> table when elevation/imaging DOES
/// permit it (typical in an actual forensic acquisition, where file-permission checks are
/// frequently bypassable via raw device access or a root/FDA-authorized collection process).
/// A permission denial degrades to skip-and-disclose exactly like the system TCC.db case, never
/// a crash.
/// </summary>
internal static class MacInstallLogCollector
{
    private const string SubInstallLog = "OS Install Log";
    private const string SubGatekeeper = "Gatekeeper Configuration";
    private const int MaxInstallLogFacts = 5_000;

    // S5 hardening: matchTimeout bounds worst-case regex time on an attacker-crafted line (defense in
    // depth alongside this collector's own bounded-tail read cap). Matches the existing
    // MacOsVolatileStateParsers precedent's TimeSpan.FromSeconds(1).
    // "2026-07-30 15:51:52+05:30 Priyanshus-MacBook-Air installd[36883]: installd: Starting"
    private static readonly Regex InstallLogLine =
        new(@"^(?<ts>\S+\s+\S+)\s+(?<host>\S+)\s+(?<proc>[^\[\s]+)\[(?<pid>\d+)\]:\s*(?<msg>.*)$", RegexOptions.Compiled, TimeSpan.FromSeconds(1));

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.MacOS)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubInstallLog,
            () => Task.FromResult(CollectInstallLog(moduleId, context)), ct);
        await SubArtifactRunner.RunAsync(moduleId, context, facts, SubGatekeeper,
            () => CollectGatekeeperAsync(moduleId, scratchDir, context, ct), ct);
        return facts;
    }

    // ---- /var/log/install.log (plain text, bounded tail) -------------------------------------------

    private static IReadOnlyList<Fact> CollectInstallLog(string moduleId, CollectionContext context)
    {
        const string path = "/var/log/install.log";
        if (!File.Exists(path))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{SubInstallLog}: '{path}' not present — skipped.");
            return Array.Empty<Fact>();
        }

        // §10.5: full-bounded read (was a fixed 5MB byte-TAIL) — the content ruleset below needs to
        // see the WHOLE readable window, not just its newest 5MB, since the events it looks for can
        // sit anywhere in the file. Reuses Linux.LinuxTextLogReader rather than re-deriving the same
        // read+cap+disclose plumbing a fifth time (already shared across auth.log/syslog/audit.log/
        // dpkg.log) — the same cross-namespace internal-static reuse this codebase already
        // established for Mac/Linux shell-history parsing (see LinuxShellHistoryCollector's own
        // class doc: "the pure line-parsing logic already lives in [the other OS's collector]... so
        // this collector calls them directly rather than re-deriving it a second time"). maxLines:
        // int.MaxValue means ITS OWN newest-N-LINES cap never engages — the fact cap below is
        // applied to CLASSIFIED matches instead, per §10.5's "cap applied to what matched, not the
        // raw file" requirement. Reading from byte 0 also retires the old truncated-first-line
        // handling entirely: there is no more byte-offset tail to land mid-line on.
        var lines = Linux.LinuxTextLogReader.ReadLinesCapped(
            moduleId, context, path, SubInstallLog, maxLines: int.MaxValue,
            maxFileBytes: Linux.LinuxTextLogReader.DefaultMaxBytes);
        if (lines is null)
            return Array.Empty<Fact>(); // already disclosed by ReadLinesCapped (unreadable/over-size-cap)

        var facts = ParseInstallLogLines(moduleId, lines, path, out var totalMatched, out var droppedOldest);
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{SubInstallLog}: {totalMatched:N0} of {lines.Count:N0} line(s) read matched an install/remove " +
            "action verb (Preparing/Installing/Configuring/receipt-write — see IsInstallOrRemoveAction); a " +
            "structured line naming no such verb is not emitted as a fact, same content-classify-before-cap " +
            "shape as Linux.ContainerLogRules. " +
            (droppedOldest > 0
                ? $"The fact cap is {MaxInstallLogFacts:N0} and the OLDEST {droppedOldest:N0} MATCHING line(s) " +
                  "were dropped, so this timeline is truncated at its START, not its end — the most recent " +
                  "install/remove activity is always kept."
                : "Every matching line fit under the fact cap."));
        return facts;
    }

    /// <summary>
    /// §10.5: the content-relevance rule — modeled on <c>Linux.ContainerLogRules</c>'s own "classify
    /// every line, cap what matched" shape, applied here to install.log's own verb vocabulary
    /// instead of a security-indicator allowlist (there is no equivalent "attacker action" concept
    /// for an OS installer log; the equivalent triage question is "did anything actually get
    /// installed or removed"). This exact verb set is what the plan's own measurement — 10 of 5,000
    /// rows kept under the OLD recency-only cap named an install/remove action — was computed
    /// against. Deliberately NOT a bare substring match on "install": the single largest contributor
    /// to that 5,000-row window, "Package Authoring: error running install" (840/5,000, 16.8%), is an
    /// ERROR message, not a completed action, and must not match.
    /// </summary>
    internal static bool IsInstallOrRemoveAction(string message)
    {
        var m = message.ToLowerInvariant();
        return m.Contains("installing", StringComparison.Ordinal) ||
               m.Contains("installed package", StringComparison.Ordinal) ||
               m.Contains("preparing to install", StringComparison.Ordinal) ||
               m.Contains("removing package", StringComparison.Ordinal) ||
               m.Contains("pkg receipt", StringComparison.Ordinal) ||
               m.Contains("wrote receipt", StringComparison.Ordinal) ||
               m.Contains("configuring", StringComparison.Ordinal);
    }

    /// <summary>§10.5: decodes <c>timestamp_raw</c> into an ISO-8601 UTC string ALONGSIDE the raw
    /// value (§4A — never replaces it). The format is fixed: <see cref="InstallLogLine"/>'s own "ts"
    /// group is this collector's verified real-host shape, "yyyy-MM-dd HH:mm:sszzz" (e.g.
    /// "2026-07-30 15:51:52+05:30"). Returns null — undecoded, not guessed — on anything else.</summary>
    internal static string? DecodeTimestamp(string raw) =>
        DateTimeOffset.TryParseExact(raw, "yyyy-MM-dd HH:mm:sszzz", CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var dto)
            ? dto.ToUniversalTime().ToString("O")
            : null;

    /// <summary>Pure line-parsing + content-classification logic (no I/O) — unit-testable against
    /// synthetic/malformed install.log lines. No <c>skipFirstLine</c> parameter any more: the read is
    /// now full-bounded from byte 0 (§10.5), so there is no byte-offset tail to land mid-line on.</summary>
    internal static IReadOnlyList<Fact> ParseInstallLogLines(string moduleId, IReadOnlyList<string> lines, string sourcePath) =>
        ParseInstallLogLines(moduleId, lines, sourcePath, out _, out _);

    /// <param name="totalMatched">How many lines named an install/remove action, before the fact cap
    /// (so the caller can disclose the ruleset's own yield, not just what survived the cap).</param>
    /// <param name="droppedOldest">How many MATCHED entries fell off the START of the window at the
    /// fact cap, so the caller can disclose the truncation rather than let it pass silently.</param>
    internal static IReadOnlyList<Fact> ParseInstallLogLines(
        string moduleId, IReadOnlyList<string> lines, string sourcePath, out int totalMatched, out int droppedOldest)
    {
        // Keeps the LAST MaxInstallLogFacts MATCHES, not the first. Stopping at the cap read the
        // OLDEST end of the window and dropped everything newer: measured on a real Mac the
        // collector reported install history to 2026-07-17 while /var/log/install.log ran to
        // 2026-09-02 — the most recent six and a half weeks of installs, silently absent, which on an
        // on-scene triage is precisely the part that matters. A log grows at the end, so a cap has to
        // bite at the START; same rule UsnJrnlCollector.ReadCapped already states for the change
        // journal ("the tail is read, not the head"), and the same "cap applied to what MATCHED, not
        // the raw file" rule Linux.ContainerLogRules.Apply already applies to container log lines. A
        // queue rather than List.RemoveAt(0), which would shift the whole buffer once per surplus line.
        var kept = new Queue<Fact>(MaxInstallLogFacts);
        totalMatched = 0;
        droppedOldest = 0;

        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0)
                continue;

            Match m;
            try { m = InstallLogLine.Match(line); }
            catch (RegexMatchTimeoutException) { continue; } // S5 backstop: degrade like any other non-matching line
            if (!m.Success)
                continue; // wrapped continuation of a prior entry — not itself a structured fact (documented scope)

            var message = EncryptionScan.Sanitize(m.Groups["msg"].Value);
            // §10.5: content classification BEFORE the cap — a structured entry that names no
            // install/remove verb is not emitted as a fact at all, so the fact-count budget is spent
            // on relevant output instead of whatever happens to sit in the most recent window.
            if (!IsInstallOrRemoveAction(message))
                continue;
            totalMatched++;

            if (kept.Count >= MaxInstallLogFacts)
            {
                kept.Dequeue();
                droppedOldest++;
            }
            var tsRaw = m.Groups["ts"].Value;
            kept.Enqueue(new Fact(moduleId, SubInstallLog, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["timestamp_raw"] = tsRaw,
                    ["timestamp_utc"] = DecodeTimestamp(tsRaw),
                    ["host"] = m.Groups["host"].Value,
                    ["process"] = m.Groups["proc"].Value,
                    ["pid"] = m.Groups["pid"].Value,
                    ["message"] = message,
                    ["source_file"] = sourcePath,
                }));
        }
        return kept.ToList();
    }

    // ---- SystemPolicyConfiguration (Gatekeeper) — reduced scope, see class doc ----------------------

    private static async Task<IReadOnlyList<Fact>> CollectGatekeeperAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        var facts = new List<Fact>();
        const string baseDir = "/var/db/SystemPolicyConfiguration";

        var prefsPath = Path.Combine(baseDir, "SystemPolicy-prefs.plist");
        if (File.Exists(prefsPath))
        {
            try
            {
                using var stream = new FileStream(prefsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var bytes = BoundedFileReader.ReadAllBytesCapped(stream);
                if (PlistReader.ParseAny(bytes) is Dictionary<string, object?> dict)
                {
                    facts.Add(new Fact(moduleId, SubGatekeeper, FactClassification.SystemContextMetric,
                        new Dictionary<string, string?>
                        {
                            ["gatekeeper_enabled"] = dict.TryGetValue("enabled", out var e) ? e as string : null,
                            ["source_file"] = prefsPath,
                        }));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubGatekeeper}: '{prefsPath}' unreadable/unparseable ({ex.GetType().Name}) — skipped.");
            }
        }

        // Best-effort: the real per-app Gatekeeper assessment history. Root-owned/mode-0600 on a
        // live host (verified on this dev host) — elevation-gated, degrades cleanly.
        context.Footprint.Record(FootprintKind.Elevation, moduleId,
            $"{SubGatekeeper}: 'authority' table read attempted at privilege = " +
            $"{(Environment.IsPrivilegedProcess ? "elevated (root)" : "unprivileged")} — a permission " +
            "denial on SystemPolicy is expected unelevated (skip + disclose), not a crash. Schema per " +
            "public DFIR documentation, not locally hardware-verified (no root on this dev host).");
        var policyPath = Path.Combine(baseDir, "SystemPolicy");
        using var conn = await BrowserSqliteAcquisition.OpenAsync(policyPath, scratchDir, moduleId, SubGatekeeper, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is not null)
        {
            try
            {
                facts.AddRange(await ReadAuthorityRowsAsync(conn, moduleId, policyPath, ct));
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubGatekeeper}: 'authority' query failed ({ex.GetType().Name}: {ex.Message}) — schema " +
                    "may differ from the documented layout on this macOS version. Skipped.");
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex) when (!ct.IsCancellationRequested && SubArtifactRunner.HostileReason(ex) is { } why)
            {
                // Not under a SubArtifactRunner: disclose this store's stop here so the rest of the tier survives.
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{SubGatekeeper}: '{policyPath}' skipped — {why}");
            }
        }

        return facts;
    }

    /// <summary>Pure query+column-mapping logic against an already-open connection — unit-testable
    /// against a synthetic in-memory DB carrying the documented <c>authority</c> table schema.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadAuthorityRowsAsync(
        Microsoft.Data.Sqlite.SqliteConnection conn, string moduleId, string dbPath, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT label, requirement, allow, timestamp FROM authority ORDER BY timestamp DESC LIMIT 5000;";
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            facts.Add(new Fact(moduleId, SubGatekeeper, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["label"] = reader.IsDBNull(0) ? null : reader.GetString(0),
                    ["requirement"] = reader.IsDBNull(1) ? null : reader.GetString(1),
                    ["allow"] = reader.IsDBNull(2) ? null : reader.GetInt64(2).ToString(),
                    // D3: the Gatekeeper authority db is suspect-controlled; an out-of-range timestamp
                    // degrades just this field to null instead of throwing out of the row loop.
                    ["timestamp_utc"] = reader.IsDBNull(3) ? null : EpochTime.FromUnixSeconds(reader.GetInt64(3))?.ToString("O"),
                    ["source_db"] = dbPath,
                }));
        }
        return facts;
    }
}
