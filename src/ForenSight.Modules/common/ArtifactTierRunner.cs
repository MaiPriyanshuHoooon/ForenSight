using ForenSight.Core;

namespace ForenSight.Modules.Common;

/// <summary>
/// Shared per-tier fault-isolation runner for the Gateway #15 OS-Artifacts parent modules
/// (<c>windows.artifacts</c>/<c>.lab</c>, <c>macos.artifacts</c>/<c>.lab</c>,
/// <c>linux.artifacts</c>/<c>.lab</c>) — the "isolate one sub-collector's exception so a malformed/
/// hostile artifact never discards facts sibling tiers already produced" pattern was previously
/// copy-pasted identically six times (O1), differing only in sync-vs-async and the module-name
/// prefix in the disclosure message. Centralizing it here means the isolation discipline can't drift
/// per-module the way the wording already had.
/// </summary>
internal static class ArtifactTierRunner
{
    /// <summary>Sync variant — for parent modules whose sub-collectors are plain
    /// <c>Func&lt;IEnumerable&lt;Fact&gt;&gt;</c> (Windows Live/Lab today).</summary>
    public static void Run(
        CollectionContext context, List<Fact> facts, string moduleId, string modulePrefix, string tier,
        Func<IEnumerable<Fact>> collect)
    {
        try { facts.AddRange(collect()); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{modulePrefix}: {tier} tier aborted on a malformed/hostile artifact " +
                $"({ex.GetType().Name}) — isolated; other tiers unaffected.");
        }
    }

    /// <summary>Async variant — for parent modules whose sub-collectors are
    /// <c>Func&lt;Task&lt;IReadOnlyList&lt;Fact&gt;&gt;&gt;</c> (macOS/Linux Live/Lab today).</summary>
    public static async Task RunAsync(
        CollectionContext context, List<Fact> facts, string moduleId, string modulePrefix, string tier,
        Func<Task<IReadOnlyList<Fact>>> collect)
    {
        try { facts.AddRange(await collect()); }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            context.Footprint.Record(FootprintKind.Other, moduleId,
                $"{modulePrefix}: {tier} tier aborted on a malformed/hostile artifact " +
                $"({ex.GetType().Name}) — isolated; other tiers unaffected.");
        }
    }

    /// <summary>
    /// Shared ephemeral-scratch-directory lifecycle for the two Live-tier parent modules that need
    /// one for a SQLite safe-open copy (macOS: knowledgeC.db/QuarantineEventsV2/TCC.db/SystemPolicy;
    /// Linux: rpmdb.sqlite) — previously duplicated verbatim between <c>MacArtifactsModule</c> and
    /// <c>LinuxArtifactsModule</c>. Creates a uniquely-named temp directory, runs <paramref name="body"/>
    /// with its path, and deletes it afterward regardless of outcome — never the TARGET volume by
    /// design (§3), though see the S4 disclosure below for why that intent alone isn't the whole
    /// story on Live Triage.
    /// </summary>
    public static async Task RunWithScratchDirAsync(
        CollectionContext context, string moduleId, string namePrefix, Func<string, Task> body)
    {
        var scratchDir = Path.Combine(Path.GetTempPath(), namePrefix + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratchDir);

        // S4 hardening (security-audit gate): this write was previously UNDISCLOSED, on the strength
        // of a comment claiming it is "never the target volume". That claim is factually wrong in
        // this tool's PRIMARY use case: Live Triage running ON the seized machine itself (not a
        // separately mounted image) means Path.GetTempPath() IS the target's own storage, not some
        // examiner-only scratch area. The write itself is legitimate — SQLite needs a real file path
        // for its safe-open copy — it just needs disclosing rather than silently assumed off-target,
        // matching ContentExtractionModule's existing scratch-dir disclosure precedent.
        context.Footprint.Record(FootprintKind.Other, moduleId,
            $"{namePrefix}: created an ephemeral scratch directory '{scratchDir}' for a SQLite safe-" +
            "open copy. Path.GetTempPath() is NOT guaranteed off-target: in Live Triage (this tool's " +
            "primary use case), this IS the target machine's own temp storage, not a separately " +
            "mounted evidence volume — so this write may land on the target's own disk. Deleted before " +
            "this module returns regardless of outcome; a failed cleanup is disclosed separately below, " +
            "never silently swallowed.");

        try
        {
            await body(scratchDir);
        }
        finally
        {
            try { Directory.Delete(scratchDir, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // S4 hardening: a failed cleanup used to be silently swallowed here — if delete fails,
                // a copy of target SQLite data is left behind on the target's own disk (per the
                // disclosure above) with NO record anywhere. Mirrors
                // ContentExtractionModule.PurgeScratchDir's identical disclose-don't-swallow pattern.
                context.Footprint.Record(FootprintKind.Other, moduleId,
                    $"{namePrefix}: FAILED to purge the ephemeral scratch dir '{scratchDir}' — " +
                    $"{ex.GetType().Name}: {ex.Message}. This path may still hold a copy of target " +
                    "SQLite data and should be checked/removed manually.");
            }
        }
    }
}
