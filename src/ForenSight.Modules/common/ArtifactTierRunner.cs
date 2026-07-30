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
    /// with its path, and deletes it afterward regardless of outcome — never the target volume (§3).
    /// </summary>
    public static async Task RunWithScratchDirAsync(string namePrefix, Func<string, Task> body)
    {
        var scratchDir = Path.Combine(Path.GetTempPath(), namePrefix + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratchDir);
        try
        {
            await body(scratchDir);
        }
        finally
        {
            try { Directory.Delete(scratchDir, recursive: true); }
            catch (IOException) { /* best-effort scratch cleanup; nothing here is target data */ }
            catch (UnauthorizedAccessException) { /* same */ }
        }
    }
}
