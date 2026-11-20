using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Runs one sub-artifact collector; any failure is caught, logged to the footprint, and
/// skipped rather than aborting the whole module (§4 graceful degradation — same pattern
/// MacOsMetricsCollector established for OS Artifacts, reused here so a bad profile/extension/
/// plist never takes down the rest of the Browser Artifacts scan).
/// </summary>
internal static class SubArtifactRunner
{
    public static async Task RunAsync(
        string moduleId,
        CollectionContext context,
        List<Fact> facts,
        string subArtifact,
        Func<Task<IReadOnlyList<Fact>>> collect,
        CancellationToken ct,
        bool publishLive = true)
    {
        // Named BEFORE the work starts, not after: this is the only thing that tells an operator
        // which of a module's twenty sub-artifacts is the one taking four minutes. Every module built
        // on this runner gets a live status line and live fact counts from these three lines.
        context.Progress.SetActivity(subArtifact);
        var timer = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var result = await collect();
            // Only a store that takes >= 1s earns a line: a profile has ~10 sub-artifacts and fast ones would just bloat the footprint.
            if (timer.Elapsed >= TimeSpan.FromSeconds(1))
                context.Footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: {result.Count:N0} artefact{(result.Count == 1 ? "" : "s")} in {timer.Elapsed.TotalSeconds:0.0} s.");
            facts.AddRange(result);
            if (result.Count > 0)
            {
                // Straight into the run's store, so the live fact count moves per sub-artifact instead
                // of jumping when the whole module returns. ScanRunner de-duplicates BY REFERENCE, so
                // these same instances arriving again in the module's return value cost nothing.
                //
                // publishLive:false exists because reference de-duplication has one hole, and it is
                // not theoretical: if the module REWRITES these facts after collection, the rewrite is
                // a NEW Fact instance (`fact with { Fields = ... }`), the store has already serialised
                // the published copy to SQLite, and both survive. Measured on real hosts — Linux 562
                // rows for 281 processes and 30 for 15 sockets, Windows 464 for 232 and 160 for 78 —
                // exactly the two sub-artifacts LiveIocModule enriches with process lineage and socket
                // ownership, and no others. A caller that post-processes a sub-artifact must pass
                // false; the facts still reach the store from the module's return value, only the
                // live-grid timing changes.
                if (publishLive)
                    context.PublishFacts(result);
                context.Progress.ReportItems(result.Count);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Microsoft.Data.Sqlite.SqliteException) when (ct.IsCancellationRequested)
        {
            // The guard's progress handler interrupted the statement because the scan was cancelled.
            throw new OperationCanceledException(ct);
        }
        catch (Microsoft.Data.Sqlite.SqliteException ex) when (HostileReason(ex) is { } why)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId, $"{subArtifact}: skipped — {why}");
        }
        catch (Exception ex)
        {
            // Covers TCC/FDA denials, locked files, malformed SQLite/JSON/plist/LZ4 — never
            // crash the module.
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{subArtifact}: skipped — {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>Plain-language reason for SqliteGuard's two hostile-store stops (9 time budget, 23 refused view/trigger), else null. Shared by the runner and by
    /// tier-level store reads that are not wrapped in a runner, so one store's stop costs that sub-artifact only.</summary>
    public static string? HostileReason(Microsoft.Data.Sqlite.SqliteException ex) => ex.SqliteErrorCode switch
    {
        9 => "stopped at the time budget (a hostile or runaway statement was interrupted); rows read so far are not reported.",
        23 => "a view or trigger in this store stood in for a table the collector reads (refused, not executed); not read.",
        _ => null,
    };
}
