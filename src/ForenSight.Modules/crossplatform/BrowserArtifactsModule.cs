using ForenSight.Core;
using ForenSight.Modules.Common;
using ForenSight.Modules.MacOS;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// Browser Artifacts — Gateway Review #2 (docs/decisions/browser-artifacts.md), approved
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

    public Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken) =>
        ReadOnlyOpen.WithFallbackDisclosure(context.Footprint, Id, () => CollectCoreAsync(context, cancellationToken));

    private async Task<IReadOnlyList<Fact>> CollectCoreAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();


        if (!context.LabMode)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                "Deleted browser history was not recovered because Lab Mode is off. Deleted History (Recovered) was skipped for every browser/profile. Deleted-" +
                "record recovery (rollback-journal pre-images, WAL frame images, main-DB freelist/freeblock/" +
                "page-gap scanning) is a Lab Mode pass and does not run in Live Triage.");
        }

        // Gateway §5 #2: locked-DB copies go to the run's scratch root on the output media; deleted before return.
        // Creation failure (read-only/TCC-denied output media) must not kill the module: "" = no scratch, WAL-mode stores open immutable instead.
        var scratchDir = context.NewScratchPath("forensight-browser-scratch");
        try { Directory.CreateDirectory(scratchDir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            context.Footprint.Record(FootprintKind.Other, Id,
                $"Browser databases in use were read without their latest unsaved entries. Scratch area '{scratchDir}' could not be created ({ex.GetType().Name}: {ex.Message}) — live WAL-mode browser stores are " +
                "read immutable (read-only, no WAL replay) so their WAL-pending rows are not included; every other store is unaffected.");
            scratchDir = string.Empty;
        }

        context.Footprint.Record(FootprintKind.Other, Id,
            "Browser profiles were opened read-only. macOS/Linux profile reads use a read-only shared FileStream handle (no raw-volume " +
            "reader exists on Unix in v1). reading a profile file can update " +
            "its last-access time (Linux relatime updates it when it is older than the modification time or a day, and macOS updates it on a plain read); this is disclosed here rather than hidden. " +
            "Windows has no raw-volume NTFS reader either (the same unbuilt " +
            "#1 machinery) — every Windows read (the immutable SQLite open, and every FileStream " +
            "read of Bookmarks/Preferences/Local State/sessionstore-style files) goes through the " +
            "standard file API, not a raw sector read, and may therefore update atime unless the " +
            "volume/host has NtfsDisableLastAccessUpdate set; disclosed here for the same reason " +
            "as the Unix case, not hidden. This build also runs with System.IO.DisableFileLocking, " +
            "so on macOS/Linux the process no longer takes .NET's advisory flock on a target file " +
            "it reads — one fewer interaction with the evidence, and the reason a DB held open by a " +
            "running browser is readable at all (the switch is consulted only by the Unix FileStream " +
            "implementation; on Windows it is inert and share modes govern instead). " +
            "In Lab Mode the deleted-record recovery pass additionally reads two target artifacts " +
            "nothing read before: the rollback journal ('<store>-journal') and, when present, the " +
            "WAL ('<store>-wal'), both opened read-only and never written, plus up to three extra " +
            "read-only opens of the main store itself. A per-scan scratch directory is created under " +
            "the SYSTEM temp of the examining workstation (never the target volume) and deleted " +
            "before this module returns. A hard exclusive lock on Windows would additionally " +
            "require that same unbuilt raw-volume reader to recover and is skipped-and-logged per " +
            "profile instead (see BrowserSqliteAcquisition).");

        context.Footprint.Record(FootprintKind.Other, Id,
            "Visit times from every browser share one column (visit_time_utc). Every browser's history visit time is recorded under one key, " +
            "'visit_time_utc', so a table holding several browsers has one consistent time column " +
            "instead of Safari rows appearing undated beside Chromium rows. The underlying columns " +
            "differ in meaning and that difference is not visible per row, so it is stated here: for " +
            "Chromium-family and Firefox the value is the URL's most recent visit (urls.last_visit_time " +
            "/ moz_places.last_visit_date — one row per URL, earlier visits of the same URL are not " +
            "separate artifacts), while for Safari it is one specific visit (history_visits.visit_time — the " +
            "same URL can appear repeatedly). A Safari row count is therefore visits; a Chromium/Firefox " +
            "row count is distinct URLs. No value is altered by the rename — only the key it is filed under.");

        var facts = new List<Fact>();
        // Resolved ONCE: each resolve records a footprint entry, so four calls inflated the elevation count.
        IReadOnlyList<string> homes;
        try { homes = BrowserHomes.ResolveHomeDirectories(Id, context); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, Id, $"No browser profiles were examined (home folders were not found). Home directory discovery failed ({ex.GetType().Name}: {ex.Message}).");
            homes = Array.Empty<string>();
        }
        // Detected BEFORE collection so each batch is stamped as it is published and the live count moves.
        string? defaultBrowser = null;
        try { defaultBrowser = DetectDefaultBrowser(context, homes); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Stamping only orders the report; losing it must never lose the facts.
            context.Footprint.Record(FootprintKind.Other, Id,
                $"The default browser could not be identified. Detection failed ({ex.GetType().Name}: {ex.Message}) — every browser's artifacts are marked 'unknown'.");
        }

        // Stamped on the way to the store and on return with the same instance, so the live count moves without double rows.
        var stamper = new StampOnPublish(f => Stamp(f, defaultBrowser));
        var familyContext = stamper.Wrap(context);
        try
        {
            // Each family is contained: a failure in one is disclosed and the others' facts are kept.
            await RunFamilyAsync("Chromium-family", () => ChromiumBrowserCollector.CollectAsync(Id, scratchDir, familyContext, cancellationToken, homes), facts, context);
            await RunFamilyAsync("Firefox", () => FirefoxBrowserCollector.CollectAsync(Id, scratchDir, familyContext, cancellationToken, homes), facts, context);
            // Safari is internally OS-gated (empty on Windows/Linux) and iterates every resolved home.
            await RunFamilyAsync("Safari", () => SafariBrowserCollector.CollectAsync(Id, scratchDir, familyContext, cancellationToken, homes), facts, context);
        }
        finally
        {
            try { if (scratchDir.Length > 0) Directory.Delete(scratchDir, recursive: true); }
            catch (IOException) { /* best-effort scratch cleanup; nothing here is target data */ }
            catch (UnauthorizedAccessException) { /* same */ }
        }

        return facts.Select(stamper.Apply).ToList();
    }

    private async Task RunFamilyAsync(string family, Func<Task<IReadOnlyList<Fact>>> collect, List<Fact> facts, CollectionContext context)
    {
        try { facts.AddRange(await collect()); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            context.Footprint.Record(FootprintKind.Other, Id, $"{family} browsers were skipped. {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Compares a fact's browser label against the detected default, ignoring the packaging suffix
    /// the Linux roots carry. The collector labels a snap install "Chromium (snap)" while the XDG
    /// registration only ever names the application ("Chromium"), so a plain string compare marked
    /// every snap/flatpak browser as NOT the default — on the mainstream Ubuntu desktop, where snap
    /// is how Chromium and Firefox ship, that is every browser on the machine.
    /// </summary>
    internal static bool IsSameBrowser(string label, string detected)
    {
        var paren = label.IndexOf(" (", StringComparison.Ordinal);
        var bare = paren < 0 ? label : label[..paren];
        return string.Equals(bare, detected, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Marks every browser-attributed fact with whether it came from the machine's DEFAULT browser.
    /// One table can hold three browsers at once, and a URL list gives no clue which of them the
    /// suspect actually lived in — so the report sorts the default browser's rows to the top and the
    /// field is filterable. Added LAST so it never displaces an existing column's place in the
    /// report's own field-order-driven filter picks.
    /// </summary>
    private string? DetectDefaultBrowser(CollectionContext context, IReadOnlyList<string> homes)
    {
        var (defaultBrowser, source) = DefaultBrowserDetector.Detect(
            context.HostOs, homes);

        context.Footprint.Record(FootprintKind.Other, Id,
            defaultBrowser is null
                ? $"The default browser could not be determined ({source}). Read-only preference lookup, no child process. " +
                  "Every browser's artifacts are therefore marked 'unknown' and none is sorted ahead of the others — " +
                  "absence of a default is stated, never guessed from whichever browser happens to hold the most rows."
                : $"The default browser is {defaultBrowser} (from {source}). Read-only preference lookup, no child process. " +
                  "This is the registration for the user whose home resolved first (the current user unless the " +
                  "scan is elevated), not necessarily every account on the machine. It is recorded as context only: " +
                  "it drives report ordering and nothing else — no artifact is added, dropped, or scored since of it. " +
                  "Host-verification status: the macOS LaunchServices path is verified on a real host; the Windows " +
                  "(HKCU UserChoice) and Linux (mimeapps.list) paths are written from the documented registration " +
                  "locations and have not been run on a real host of those platforms.");

        return defaultBrowser;
    }

    private static Fact Stamp(Fact fact, string? defaultBrowser)
    {
        if (!fact.Fields.TryGetValue("browser", out var browser) || string.IsNullOrWhiteSpace(browser))
            return fact;
        var fields = new Dictionary<string, string?>(fact.Fields, StringComparer.Ordinal)
        {
            ["is_default_browser"] = defaultBrowser is null
                ? "unknown"
                : IsSameBrowser(browser, defaultBrowser) ? "yes" : "no",
        };
        return fact with { Fields = fields };
    }
}
