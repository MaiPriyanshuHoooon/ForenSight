using ForenSight.Core;
using ForenSight.Modules.Common;
using Microsoft.Data.Sqlite;

namespace ForenSight.Modules.Linux;

/// <summary>
/// Linux Package History sub-collector for Gateway #15 phase-3a
/// (docs/gateways/filesystem-system-artifacts.md §1.3 row "Package history"): <c>dpkg.log</c> +
/// <c>apt/history.log</c> (Debian/Ubuntu), <c>dnf.log</c>/<c>yum.log</c> (RHEL/Fedora family) — all
/// plain text, bounded line dumps like every other text-log sub-artifact in this suite — plus the
/// modern RPM database's <c>rpmdb.sqlite</c> (Fedora 33+/RHEL 9+ default backend).
///
/// <c>rpmdb.sqlite</c>'s <c>Packages</c> table has exactly two columns (<c>hnum</c>, <c>blob</c>) —
/// the "blob" is RPM's own opaque binary header-tag-value record (the SAME format the legacy
/// BerkeleyDB backend stores; SQLite here is just a different container for identical bytes), so a
/// real installed-package list needs <see cref="RpmHeaderParser"/> on top of the SQL read, not SQL
/// alone. Reuses the exact <see cref="BrowserSqliteAcquisition"/> safe-open idiom (immutable
/// read-only / scratch-copy-on-WAL) already established for every other SQLite artifact in this
/// codebase. The OLDER BerkeleyDB-format <c>/var/lib/rpm/Packages</c> (no <c>rpmdb.sqlite</c>
/// present) is a genuinely different, harder format — per the task brief, detected and DISCLOSED
/// rather than hand-rolled this round (ponytail: a BDB hash-file reader, if a real target needs it).
/// </summary>
internal static class LinuxPackageHistoryCollector
{
    private const string SubDpkg = "Package History (dpkg/apt)";
    private const string SubDnf = "Package History (dnf/yum)";
    private const string SubRpmDb = "Package History RPMDB";
    private const int MaxLogLines = 20_000;
    private const int MaxRows = 50_000;

    public static async Task<IReadOnlyList<Fact>> CollectAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        if (context.HostOs != HostOs.Linux)
            return Array.Empty<Fact>();

        var facts = new List<Fact>();
        facts.AddRange(ReadTextLog(moduleId, context, "/var/log/dpkg.log", SubDpkg, "dpkg"));
        facts.AddRange(ReadTextLog(moduleId, context, "/var/log/apt/history.log", SubDpkg, "apt"));
        facts.AddRange(ReadTextLog(moduleId, context, "/var/log/dnf.log", SubDnf, "dnf"));
        facts.AddRange(ReadTextLog(moduleId, context, "/var/log/yum.log", SubDnf, "yum"));

        facts.AddRange(await CollectRpmDbAsync(moduleId, scratchDir, context, ct));
        return facts;
    }

    private static IReadOnlyList<Fact> ReadTextLog(string moduleId, CollectionContext context, string path, string sub, string tool)
    {
        // O2: shared read+cap+disclose helper (see LinuxTextLogReader) — also carries the M2 (keep
        // newest lines) and M3 (size-cap vs. permissions wording) fixes for every text-log artifact
        // in this tier, not just this one.
        var lines = LinuxTextLogReader.ReadLinesCapped(moduleId, context, path, sub, MaxLogLines);
        if (lines is null)
            return Array.Empty<Fact>();

        var all = new List<Fact>();
        foreach (var raw in lines)
        {
            if (raw.Length == 0) continue;
            all.Add(new Fact(moduleId, sub, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["tool"] = tool,
                    ["raw_line"] = EncryptionScan.Sanitize(raw),
                    ["source_file"] = path,
                }));
        }
        if (context.AllLogRecordsOptIn)
            return all;

        // Gateway #19 §6: dpkg's own state-machine lines record no action a person took — see
        // LinuxLogTargets.IsHighValuePackageLine. What was installed, upgraded, removed or purged is
        // fully preserved; only the "status <state> <pkg>" lines bracketing each one are dropped.
        var kept = all.Where(f => LinuxLogTargets.IsHighValuePackageLine(f.Fields.GetValueOrDefault("raw_line"))).ToList();
        JournaldCollector.DiscloseDismissed(moduleId, context, sub, all, kept, "tool",
            "The test is the ACTION THE LINE RECORDS — its own action verb. dpkg writes several " +
            "'status <state> <pkg>' lines and a 'trigproc' line around every real operation, and each is " +
            "implied by the install/upgrade/remove/purge line it brackets, so what was installed, " +
            "upgraded, removed or purged is preserved in full");
        return kept;
    }

    private static async Task<IReadOnlyList<Fact>> CollectRpmDbAsync(
        string moduleId, string scratchDir, CollectionContext context, CancellationToken ct)
    {
        const string sqlitePath = "/var/lib/rpm/rpmdb.sqlite";
        if (!File.Exists(sqlitePath))
        {
            // Legacy BerkeleyDB backend check — per §4.3/task scope, disclose rather than hand-roll.
            var legacyBdb = new[] { "/var/lib/rpm/Packages", "/var/lib/rpm/Packages.db" }.FirstOrDefault(File.Exists);
            if (legacyBdb is not null)
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{SubRpmDb}: found a legacy BerkeleyDB-format RPM database at '{legacyBdb}' (no " +
                    "'rpmdb.sqlite' present — pre-Fedora 33/RHEL 9 layout). BerkeleyDB's hash-file format is a " +
                    "materially different, harder parse than the sqlite backend's header-blob records — not " +
                    "hand-rolled this round (ponytail: add a BDB hash-file reader if a real BDB-backend target " +
                    "needs this artifact); skipped cleanly, no error.");
            return Array.Empty<Fact>();
        }

        using var conn = await BrowserSqliteAcquisition.OpenAsync(sqlitePath, scratchDir, moduleId, SubRpmDb, context.Footprint, ct, SqliteGuard.BudgetFor(context.LabMode));
        if (conn is null)
            return Array.Empty<Fact>();

        try
        {
            return await ReadRpmPackagesAsync(conn, moduleId, ct);
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && ex.SqliteErrorCode is not (9 or 23))
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{SubRpmDb}: query against '{sqlitePath}' failed ({ex.GetType().Name}: {ex.Message}) — " +
                "unexpected schema (future RPM version?) or a hostile/corrupt db file. Skipped.");
            return Array.Empty<Fact>();
        }
        catch (SqliteException ex) when (!ct.IsCancellationRequested && SubArtifactRunner.HostileReason(ex) is { } why)
        {
            // Not under a SubArtifactRunner: disclose this store's stop here so the rest of the tier survives.
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{SubRpmDb}: '{sqlitePath}' skipped — {why}");
            return Array.Empty<Fact>();
        }
    }

    /// <summary>Pure query+decode logic against an already-open connection — unit-testable against a
    /// synthetic in-memory DB carrying the real <c>Packages(hnum, blob)</c> schema with a hand-built
    /// RPM header blob, no live RPM database needed.</summary>
    internal static async Task<IReadOnlyList<Fact>> ReadRpmPackagesAsync(SqliteConnection conn, string moduleId, CancellationToken ct)
    {
        var facts = new List<Fact>();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT hnum, blob FROM Packages LIMIT {MaxRows};";
        using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            var hnum = reader.GetInt64(0);
            if (reader.IsDBNull(1)) continue;

            var blobLen = reader.GetBytes(1, 0, null, 0, 0);
            var blob = new byte[blobLen];
            reader.GetBytes(1, 0, blob, 0, blob.Length);

            var info = RpmHeaderParser.Parse(blob);
            if (info is null) continue; // not a recognized RPM header blob — isolate, keep other rows

            facts.Add(new Fact(moduleId, SubRpmDb, FactClassification.SystemContextMetric,
                new Dictionary<string, string?>
                {
                    ["hnum"] = hnum.ToString(),
                    ["name"] = info.Name,
                    ["version"] = info.Version,
                    ["release"] = info.Release,
                    ["arch"] = info.Arch,
                    // D3: the rpm db blob is suspect-controlled; an out-of-range install time degrades
                    // just this field to null instead of throwing out of the row loop.
                    ["install_time_utc"] = info.InstallTimeUtcSeconds is { } t ? EpochTime.FromUnixSeconds(t)?.ToString("O") : null,
                }));
        }
        return facts;
    }
}
