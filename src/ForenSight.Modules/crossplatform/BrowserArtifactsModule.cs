using ForenSight.Core;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Browser Artifacts — Gateway Review #2 (docs/gateways/browser-artifacts.md), approved
/// 2026-07-17, Option C (hybrid per-OS access tier + artifact-typed routing), approval rider
/// adding Opera/Opera GX/Vivaldi to the Chromium family. One registry-visible parent module
/// fanning out to per-browser sub-collectors (Chromium family + Firefox run on every OS; Safari
/// is macOS-only and internally OS-gated) — mirrors OsMetricsModule's parent/sub-collector shape.
/// </summary>
public sealed class BrowserArtifactsModule : ICollectorModule
{
    public string Id => "crossplatform.browser";
    public string DisplayName => "Browser Data";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("Command Execution");

        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Deleted History (Recovered): skipped for every browser/profile — Lab Mode is off. Deleted-" +
                "record recovery (rollback-journal pre-images, WAL frame images, main-DB freelist/freeblock/" +
                "page-gap scanning) is a Lab-tier deep-recovery pass locked to --lab by docs/gateways/" +
                "browser-artifacts.md §5 #8, never the default Live Triage path.");
        }

        // Gateway §5 #2: locked-DB byte copies live in a scratch-scoped temp location — never
        // the target volume, never in-memory-only (SQLite needs a real file path to replay a
        // WAL against). Created fresh per scan, deleted before this method returns regardless
        // of outcome — nothing survives the run (§3 ephemeral state).
        var scratchDir = Path.Combine(Path.GetTempPath(), "forensight-browser-scratch-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(scratchDir);

        context.Footprint.Record(FootprintKind.Other, Id,
            "macOS/Linux profile reads use a read-only shared FileStream handle (no raw-volume " +
            "reader exists on Unix in v1). atime is preserved on " +
            "the default relatime/noatime mount policy most macOS/Linux volumes use; a possible " +
            "atime touch on a strictatime-mounted volume is disclosed here rather than hidden " +
            "Windows has no raw-volume NTFS reader either (the same unbuilt " +
            "#1 machinery) — EVERY Windows read (the immutable SQLite open, and every FileStream " +
            "read of Bookmarks/Preferences/Local State/sessionstore-style files) goes through the " +
            "standard file API, not a raw sector read, and may therefore update atime unless the " +
            "volume/host has NtfsDisableLastAccessUpdate set; disclosed here for the same reason " +
            "as the Unix case, not hidden. This build also runs with System.IO.DisableFileLocking, " +
            "so on macOS/Linux the process no longer takes .NET's advisory flock on a target file " +
            "it reads — one fewer interaction with the evidence, and the reason a DB held open by a " +
            "running browser is readable at all (the switch is consulted only by the Unix FileStream " +
            "implementation; on Windows it is inert and share modes govern instead). " +
            "In Lab Mode the deleted-record recovery pass additionally READS two target artifacts " +
            "nothing read before: the rollback journal ('<store>-journal') and, when present, the " +
            "WAL ('<store>-wal'), both opened read-only and never written, plus up to three extra " +
            "read-only opens of the main store itself. A per-scan scratch directory is created under " +
            "the SYSTEM TEMP of the examining workstation (never the target volume) and deleted " +
            "before this module returns. A hard exclusive lock on Windows would additionally " +
            "require that same unbuilt raw-volume reader to recover and is skipped-and-logged per " +
            "profile instead (see BrowserSqliteAcquisition).");

        var facts = new List<Fact>();
        try
        {
            var chromium = await ChromiumBrowserCollector.CollectAsync(Id, scratchDir, context, cancellationToken);
            facts.AddRange(chromium);

            var firefox = await FirefoxBrowserCollector.CollectAsync(Id, scratchDir, context, cancellationToken);
            facts.AddRange(firefox);

            // Safari is internally OS-gated (returns empty cleanly on Windows/Linux) — called
            // unconditionally here, same pattern as OsMetricsModule's per-OS routing.
            var safari = await SafariBrowserCollector.CollectAsync(Id, scratchDir, context, cancellationToken);
            facts.AddRange(safari);
        }
        finally
        {
            try { Directory.Delete(scratchDir, recursive: true); }
            catch (IOException) { /* best-effort scratch cleanup; nothing here is target data */ }
            catch (UnauthorizedAccessException) { /* same */ }
        }

        return facts;
    }
}
