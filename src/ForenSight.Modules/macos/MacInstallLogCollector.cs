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
/// grow into the tens of megabytes — read as a bounded TAIL (the most recent bytes only), matching
/// the "recent, bounded" Live-tier posture the rest of this suite already uses (LNK "Recent",
/// Prefetch last-run window), not a full-file parse.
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
    private const long InstallLogTailBytes = 5 * 1024 * 1024; // most-recent-5MB — bounded, not a full-file parse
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

        string text;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var tailStart = Math.Max(0, stream.Length - InstallLogTailBytes);
            stream.Seek(tailStart, SeekOrigin.Begin);
            var buffer = new byte[stream.Length - tailStart];
            stream.ReadExactly(buffer);
            text = System.Text.Encoding.UTF8.GetString(buffer);
            if (tailStart > 0)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubInstallLog}: '{path}' is {stream.Length:N0} bytes — read only the most recent " +
                    $"{InstallLogTailBytes / (1024 * 1024)}MB (bounded Live-tier tail, not a full-file parse).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubInstallLog}: '{path}' unreadable ({ex.GetType().Name}) — likely unprivileged. Skipped.");
            return Array.Empty<Fact>();
        }

        var facts = ParseInstallLogText(moduleId, text, path, skipFirstLine: true, out var droppedOldest);
        if (droppedOldest > 0)
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubInstallLog}: the read window held {facts.Count + droppedOldest:N0} parseable entries and the " +
                $"cap is {MaxInstallLogFacts:N0} — the OLDEST {droppedOldest:N0} were dropped, so this timeline is " +
                "truncated at its START, not its end. The most recent entries are always the ones kept.");
        return facts;
    }

    /// <summary>Pure line-parsing logic (no I/O) — unit-testable against synthetic/malformed
    /// install.log text. <paramref name="skipFirstLine"/> mirrors the caller's real usage: a
    /// byte-offset tail read's first line is very likely a truncated mid-line fragment.</summary>
    internal static IReadOnlyList<Fact> ParseInstallLogText(string moduleId, string text, string sourcePath, bool skipFirstLine) =>
        ParseInstallLogText(moduleId, text, sourcePath, skipFirstLine, out _);

    /// <param name="droppedOldest">How many parsed entries fell off the START of the window at the
    /// fact cap, so the caller can disclose the truncation rather than let it pass silently.</param>
    internal static IReadOnlyList<Fact> ParseInstallLogText(
        string moduleId, string text, string sourcePath, bool skipFirstLine, out int droppedOldest)
    {
        // Keeps the LAST MaxInstallLogFacts, not the first. Stopping at the cap read the OLDEST end
        // of an already-tail-bounded window and dropped everything newer: measured on a real Mac the
        // collector reported install history to 2026-07-17 while /var/log/install.log ran to
        // 2026-09-02 — the most recent six and a half weeks of installs, silently absent, which on an
        // on-scene triage is precisely the part that matters. A log grows at the end, so a cap has to
        // bite at the START; same rule UsnJrnlCollector.ReadCapped already states for the change
        // journal ("the tail is read, not the head"). A queue rather than List.RemoveAt(0), which
        // would shift the whole buffer once per surplus line.
        var kept = new Queue<Fact>(MaxInstallLogFacts);
        droppedOldest = 0;
        var lines = text.Split('\n').AsEnumerable();
        if (skipFirstLine)
            lines = lines.Skip(1);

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

            if (kept.Count >= MaxInstallLogFacts)
            {
                kept.Dequeue();
                droppedOldest++;
            }
            kept.Enqueue(new Fact(moduleId, SubInstallLog, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["timestamp_raw"] = m.Groups["ts"].Value,
                    ["host"] = m.Groups["host"].Value,
                    ["process"] = m.Groups["proc"].Value,
                    ["pid"] = m.Groups["pid"].Value,
                    ["message"] = EncryptionScan.Sanitize(m.Groups["msg"].Value),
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
        using var conn = await BrowserSqliteAcquisition.OpenAsync(policyPath, scratchDir, moduleId, SubGatekeeper, context.Footprint, ct);
        if (conn is not null)
        {
            try
            {
                facts.AddRange(await ReadAuthorityRowsAsync(conn, moduleId, policyPath, ct));
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex)
            {
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubGatekeeper}: 'authority' query failed ({ex.GetType().Name}: {ex.Message}) — schema " +
                    "may differ from the documented layout on this macOS version. Skipped.");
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
                    ["timestamp_utc"] = reader.IsDBNull(3)
                        ? null
                        : DateTimeOffset.FromUnixTimeSeconds(reader.GetInt64(3)).ToString("O"),
                    ["source_db"] = dbPath,
                }));
        }
        return facts;
    }
}
