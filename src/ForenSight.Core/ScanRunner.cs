using System.Globalization;
using System.Text.Json;

namespace ForenSight.Core;

/// <summary>
/// Gateway #19 noise classification, injected as a delegate. The implementation
/// (<c>ForenSight.Modules.Analyzers.NoiseClassifier.Classify</c>) loads a rule file and therefore
/// lives in Modules, which Core must not reference — so the pipeline takes the function instead.
/// It only ever ADDS <c>noise_class</c>/<c>noise_reason</c> fields and must never drop a fact itself —
/// dropping is a separate, later stage (<c>DropSystemNoise</c>), so the classifier stays a pure
/// judgement and the removal policy lives in exactly one place.
/// </summary>
public delegate IReadOnlyList<Fact> NoiseClassifierDelegate(
    IReadOnlyList<Fact> facts, HostOs hostOs, DateTimeOffset? staleBefore,
    string sidecarBaseDirectory, FootprintLog footprint, int maxDegree, IReadOnlyList<ModuleRun> modulesRun, RunIdentity? self = null); // maxDegree: the run's --workers cap, -1 = TPL default; modulesRun: the credits so far (ran, failed, skipped), for coverage statements

/// <summary>
/// Is the disk backing <c>target</c> rotational (an HDD)? True / false / null = could not tell, with a
/// one-line reason for the footprint. Lives in Modules (per-OS probes), injected like
/// <see cref="NoiseClassifierDelegate"/>. Must be read-only and offline; a throw is recorded as "undetectable".
/// </summary>
public delegate Task<(bool? Rotational, string Detail)> RotationalMediaProbe(
    string target, FootprintLog footprint, CancellationToken cancellationToken);

/// <summary>
/// Carving pre-flight (B3): decides, BEFORE --output is created and before any module writes, whether the carve
/// surface and --output share a device. Returns a refusal message, or null to proceed. Lives in Modules (per-OS
/// device resolvers), injected like <see cref="NoiseClassifierDelegate"/> and wired identically by the CLI and the GUI.
/// </summary>
public delegate Task<string?> CarvePreflight(CollectionContext context, CancellationToken cancellationToken);

/// <summary>Everything a caller (CLI stdout, GUI result-handoff screen) needs after a scan finishes.</summary>
public sealed record ScanRunResult(
    IReadOnlyList<Fact> Facts,
    IReadOnlyList<FootprintEntry> FootprintEntries,
    ScanMetadata Metadata,
    string FactsPath,
    string FootprintPath,
    string ReportPath)
{
    /// <summary>Why SHA256SUMS.txt could not be written, or null when it was; footprint.json predates it, so callers surface this.</summary>
    public string? HashManifestError { get; init; }
}

/// <summary>
/// The single scan execution path shared by the CLI and the GUI (Planning.md §19 —
/// CLI-first, no divergent code paths). Two-phase pipeline (Planning.md §2.4 one-directional
/// flow): the selected collector module populates the ephemeral fact store, then every
/// registered analyzer (<see cref="ModuleRegistry.Analyzers"/> — OS-unfiltered, analyzers are
/// OS-agnostic) runs over those facts and its scored findings land in the same store, then
/// facts.json/footprint.json/report.html are written via <see cref="ReportGenerator"/>. The
/// only permitted persistent writes are inside <paramref name="output"/> (Planning.md §3).
///
/// Callers own the <see cref="ProgressBroadcaster"/>/<see cref="FootprintLog"/> so they can
/// observe live telemetry (CLI stderr lines, GUI live-scan view) while this runs — this
/// method does not print or render anything itself.
/// </summary>
public static class ScanRunner
{
    /// <summary>Field a finding sets to "module|sub|process_name" to keep the stamped row it names through DropSystemNoise.</summary>
    public const string RescueKeyField = "rescue_key";

    /// <summary>The copy paths a coalesced hit lists in <c>alsoFoundAt</c> ("a; b; and N more"), without the trailing count.</summary>
    public static IEnumerable<string> AlsoFoundAtPaths(string? alsoFoundAt) =>
        string.IsNullOrWhiteSpace(alsoFoundAt) ? Array.Empty<string>()
            : alsoFoundAt.Split("; ", StringSplitOptions.RemoveEmptyEntries).Where(p => !(p.StartsWith("and ", StringComparison.Ordinal) && p.EndsWith(" more", StringComparison.Ordinal)));

    /// <summary>Single-collector convenience overload — a thin wrapper over the multi-collector
    /// path so existing single-module callers (GUI, tests) are unchanged.</summary>
    public static Task<ScanRunResult> RunAsync(
        ICollectorModule module,
        IReadOnlyList<IAnalyzerModule> analyzers,
        string target,
        string output,
        bool labMode,
        ProgressBroadcaster progress,
        FootprintLog footprint,
        CancellationToken cancellationToken,
        string? sidecarBaseDirectory = null,
        bool encryptionFileTriage = false,
        bool bitLockerRecoveryKey = false,
        bool wifiPasswords = false,
        bool activeNetworkSweep = false,
        bool screenshot = false,
        bool captureRam = false,
        bool contentExtraction = false,
        ILicenseGate? licenseGate = null,
        IContentIndexExporter? indexExporter = null,
        bool carveUnallocated = false,
        EphemeralFactStore? store = null,
        string? caseNumber = null,
        bool recoverFileVaultSnapshots = false,
        bool carveWholeDisk = false,
        string? templateId = null,
        bool externalIp = false,
        NoiseClassifierDelegate? noiseClassifier = null,
        DateTimeOffset? staleBefore = null,
        int reportFactCap = ReportBudget.DefaultPerSubArtifactCap,
        bool hashAll = false,
        bool keepServicingArtifacts = false,
        bool allFilesystemRecords = false,
        bool includeSystemDeletions = false,
        bool allContainerLogs = false,
        bool allEventIds = false,
        bool allLogRecords = false,
        bool reverseDns = false,
        IReadOnlyList<string>? hashScopeRoots = null,
        IReadOnlyList<string>? contentScopeRoots = null,
        IReadOnlyList<string>? deletedScopeRoots = null,
        bool hideUnknownLocationDeleted = false,
        bool recoverMemorySwapFiles = false,
        ModuleSkipControl? skipControl = null,
        // When the operator's wait actually began. The GUI passes the instant the scan screen opened;
        // every CLI path leaves it null and the clock starts here, exactly as before.
        DateTimeOffset? scanStartedAt = null,
        int? maxParallelModules = null,
        RotationalMediaProbe? rotationalMediaProbe = null,
        CarvePreflight? carvePreflight = null,
        string? displayTimeZone = null,
        bool saveCaseDatabase = false,
        int? workerThreads = null,
        DeviceTarget? device = null,
        EvidenceSource? evidenceSource = null,
        string? iosBackupPassword = null,
        bool ocr = true,
        // Phone data categories to collect (PhoneDataCategories ids). Null = all.
        IReadOnlySet<string>? phoneCategories = null,
        // Gateway #16 §A.1: the PDF page renderer (lives in Modules). Null = PDF hits keep the snippet card.
        PdfPageRenderDelegate? pdfRenderer = null,
        // The selected-volume rule (MountBoundary, in Modules) for hit previews. Null = no hit path is opened for a preview (fails closed).
        TargetVolumeRuleDelegate? volumeRule = null)
    {
        ArgumentNullException.ThrowIfNull(module);
        return RunAsync(new[] { module }, analyzers, target, output, labMode, progress, footprint,
            cancellationToken, sidecarBaseDirectory, encryptionFileTriage, bitLockerRecoveryKey,
            wifiPasswords, activeNetworkSweep, screenshot, captureRam, contentExtraction, licenseGate, indexExporter,
            carveUnallocated, store, caseNumber, recoverFileVaultSnapshots, carveWholeDisk, templateId,
            externalIp, noiseClassifier, staleBefore, reportFactCap, hashAll, keepServicingArtifacts, allFilesystemRecords, includeSystemDeletions, allContainerLogs, allEventIds, allLogRecords, reverseDns, hashScopeRoots, contentScopeRoots, deletedScopeRoots, hideUnknownLocationDeleted, recoverMemorySwapFiles, skipControl, scanStartedAt, maxParallelModules, rotationalMediaProbe, carvePreflight, displayTimeZone, saveCaseDatabase, workerThreads, device, evidenceSource, iosBackupPassword, ocr, phoneCategories, pdfRenderer, volumeRule);
    }

    /// <summary>File name of the exported case database inside the run's output folder.</summary>
    public const string CaseDatabaseFileName = "case.sqlite";

    /// <summary>File name of the sha256sum-compatible manifest of every other output file.</summary>
    public const string HashManifestFileName = "SHA256SUMS.txt";

    /// <summary>The footprint.json a failed run left in its own case folder (&lt;output&gt;/&lt;case&gt;/ or one run-stamp level below), written at or after <paramref name="sinceUtc"/>; null when none. Never lists anything for a refused output root or a missing case number.</summary>
    public static string? FindPartialFootprint(string outputRoot, string? caseNumber, DateTime sinceUtc)
    {
        if (!CaseNumber.IsValid(caseNumber) || RunIdentity.RefuseOutput(outputRoot) is not null) return null;
        var caseDir = Path.Combine(outputRoot, CaseNumber.ToFolderName(caseNumber!));
        if (!Directory.Exists(caseDir)) return null;
        return Directory.EnumerateFiles(caseDir, "footprint.json", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 1, IgnoreInaccessible = true })
            .Where(f => File.GetLastWriteTimeUtc(f) >= sinceUtc)   // this run's only, never an older run's
            .OrderByDescending(File.GetLastWriteTimeUtc)
            .FirstOrDefault();
    }

    public static async Task<ScanRunResult> RunAsync(
        IReadOnlyList<ICollectorModule> modules,
        IReadOnlyList<IAnalyzerModule> analyzers,
        string target,
        string output,
        bool labMode,
        ProgressBroadcaster progress,
        FootprintLog footprint,
        CancellationToken cancellationToken,
        string? sidecarBaseDirectory = null,
        bool encryptionFileTriage = false,
        bool bitLockerRecoveryKey = false,
        bool wifiPasswords = false,
        bool activeNetworkSweep = false,
        bool screenshot = false,
        bool captureRam = false,
        bool contentExtraction = false,
        ILicenseGate? licenseGate = null,
        IContentIndexExporter? indexExporter = null,
        bool carveUnallocated = false,
        EphemeralFactStore? store = null,
        string? caseNumber = null,
        bool recoverFileVaultSnapshots = false,
        bool carveWholeDisk = false,
        string? templateId = null,
        bool externalIp = false,
        // Gateway #19: the noise classifier lives in Modules (it loads a rule file), and Core must not
        // depend on Modules — so it is injected as a delegate. Null = classification disabled.
        NoiseClassifierDelegate? noiseClassifier = null,
        // Facts older than this are classified 'stale'. Null = the --since recency filter is OFF,
        // which is the default (Gateway #19 §5 Q3: a default-on age filter would silently change what
        // every scan reports).
        DateTimeOffset? staleBefore = null,
        int reportFactCap = ReportBudget.DefaultPerSubArtifactCap,
        bool hashAll = false,
        bool keepServicingArtifacts = false,
        bool allFilesystemRecords = false,
        bool includeSystemDeletions = false,
        bool allContainerLogs = false,
        bool allEventIds = false,
        bool allLogRecords = false,
        bool reverseDns = false,
        IReadOnlyList<string>? hashScopeRoots = null,
        IReadOnlyList<string>? contentScopeRoots = null,
        IReadOnlyList<string>? deletedScopeRoots = null,
        // CLI --hide-unknown-deleted: drop deleted-file rows no tier could resolve an original folder
        // for, rather than reporting them. OFF by default (they are kept and disclosed as before).
        bool hideUnknownLocationDeleted = false,
        // Gateway #15 amendment W8 (docs/gateways/filesystem-system-artifacts-page-hibernation-
        // amendment.md §8.1): opt-in raw export of pagefile.sys/hiberfil.sys/swapfile.sys. Needs
        // labMode too — mirrors recoverFileVaultSnapshots's shape exactly.
        bool recoverMemorySwapFiles = false,
        // Lets a caller (GUI "Skip module" button) abandon the module currently running without
        // touching cancellationToken — that token aborts the WHOLE run; this abandons one module and
        // the loop below continues onto the next. Null (every CLI path) = skip unavailable, meaning
        // the per-module token is just cancellationToken itself, exactly as before this existed.
        ModuleSkipControl? skipControl = null,
        // When the operator's wait actually began. The GUI passes the instant the scan screen opened;
        // every CLI path leaves it null and the clock starts here, exactly as before.
        DateTimeOffset? scanStartedAt = null,
        // Collectors allowed at once. Null = auto: 1 when the probe says the target disk is rotational,
        // otherwise DefaultParallelModules. 1 = the legacy one-at-a-time loop, exactly.
        int? maxParallelModules = null,
        // Media-type probe (lives in Modules; Core must not reference it). Null = media type unknown.
        RotationalMediaProbe? rotationalMediaProbe = null,
        // B3: refuses the WHOLE run before --output exists when carving would write onto its own surface. Null = no pre-flight.
        CarvePreflight? carvePreflight = null,
        // IANA zone the report opens in. Null = this machine's own zone; an unknown id is refused before anything is written.
        string? displayTimeZone = null,
        // Export the final fact list as <output>/case.sqlite. Off here so in-process callers opt in; CLI and GUI default it on.
        bool saveCaseDatabase = false,
        // Worker threads for modules' inner loops. Null = auto (ResolveWorkers); a value also caps core-scaled loops.
        int? workerThreads = null,
        // The phone this run reads (Gateways #26/#27); null = a computer scan, exactly as before. When set, the target is
        // the device's CLI spelling and every module must read that kind of device.
        DeviceTarget? device = null,
        // What the report header describes. Null = derived: this computer, or the phone enriched from its Device fact.
        EvidenceSource? evidenceSource = null,
        // An iPhone owner's existing backup password (memory only, never logged). Null = none known.
        string? iosBackupPassword = null,
        bool ocr = true,
        // Phone data categories to collect (PhoneDataCategories ids). Null = all.
        IReadOnlySet<string>? phoneCategories = null,
        // Gateway #16 §A.1: the PDF page renderer (lives in Modules). Null = PDF hits keep the snippet card.
        PdfPageRenderDelegate? pdfRenderer = null,
        // The selected-volume rule (MountBoundary, in Modules) for hit previews. Null = no hit path is opened for a preview (fails closed).
        TargetVolumeRuleDelegate? volumeRule = null)
    {
        ArgumentNullException.ThrowIfNull(modules);
        ArgumentNullException.ThrowIfNull(analyzers);

        var targetKind = device?.Kind ?? TargetKind.Computer;
        if (modules.FirstOrDefault(m => m.TargetKind != targetKind) is { } mismatched)
            throw new ArgumentException(
                $"Module '{mismatched.Id}' reads a {mismatched.TargetKind}, but this run's target is a {targetKind}. " +
                "A phone scan runs only phone modules, and a computer scan only computer modules.", nameof(modules));
        if (device is not null)
        {
            target = device.ToString();
            rotationalMediaProbe = null; // the phone is not a disk on this host; nothing to probe
        }

        var systemZone = displayTimeZone is null ? DisplayTimeZone.SystemZone() : null;
        var zone = systemZone?.Id ?? DisplayTimeZone.Normalize(displayTimeZone)
            ?? throw new ArgumentException($"--timezone: {DisplayTimeZone.Validate(displayTimeZone)}", nameof(displayTimeZone));

        // A bare drive letter is DRIVE-RELATIVE on Windows, not the volume root, and every document
        // in this repo tells the operator to type exactly that ("-t C:").
        target = RootBareDriveSpec(target);

        // Q7 FAIL-CLOSED (docs/gateways/licensing.md §7 M2): a missing gate is NOT "no enforcement" —
        // it is a refusal. A field caller that forgets the argument must run NOTHING, never everything
        // unlicensed. The in-process legacy test harness opts out EXPLICITLY with the greppable
        // UnenforcedLicenseGate.Instance sentinel; there is no silent default that runs modules.
        if (licenseGate is null)
            throw new InvalidOperationException(
                "ScanRunner requires an explicit licence gate. Pass a verified ILicenseGate, or " +
                "UnenforcedLicenseGate.Instance for the in-process test harness. A missing gate fails " +
                "CLOSED — no module runs (strict).");

        // Second site to the CLI's own launch-time refusal: an invalid gate is a hard stop before
        // ScanRunner ever creates --output, so there is no path where an invalid-gate scan proceeds.
        if (licenseGate.Decision is { IsValid: false })
            throw new InvalidOperationException(
                $"Licence gate rejected the run ({licenseGate.Decision.Status}: {licenseGate.Decision.FailureReason}). " +
                "No module may execute under an invalid licence (strict).");

        // An output root that is or contains a user area would blind the self-exclusion and write into the evidence.
        if (RunIdentity.RefuseOutput(output) is { } outputRefusal)
            throw new InvalidOperationException($"--output refused: {outputRefusal}. Choose a dedicated folder on the collection/evidence drive.");

        // The case number NAMES THE FOLDER, it is not only a header stamp. Before this, every scan
        // wrote report.html/facts.json/footprint.json straight into --output under those fixed
        // names, so an operator running two cases into one --output silently overwrote the first
        // case's exhibit with the second's, and the only trace of which case a folder held was a
        // line inside the HTML. Nesting per case makes the case identifiable from the filesystem
        // alone and keeps two cases from ever colliding.
        //
        // Done HERE rather than in the CLI/GUI callers on purpose: `output` is threaded into
        // CollectionContext.OutputDirectory, facts.json, footprint.json, report.html, carved/,
        // the RAM image and the content index from this one local, so resolving it once at the
        // top moves ALL of them together. A caller-side fix would have had to be written twice
        // and would have missed whichever sites it forgot.
        // The output root is part of the evidentiary record: it may have been defaulted to the medium's
        // cases/ folder rather than named by the operator, and a report should say where it actually went.
        footprint.Record(FootprintKind.Other, "scan",
            $"Report output root = '{output}'. This directory — plus the tool medium's own state files — is the " +
            "ONLY location this run writes to; the target system is read-only throughout.");
        footprint.Record(FootprintKind.Other, "scan",
            $"Report display time zone = '{DisplayTimeZone.Describe(zone)}' " +
            (systemZone is null ? "(chosen by the operator). "
                : systemZone.Resolved ? $"(the system time zone of the machine running ForenSight, taken as the default; resolved from {systemZone.Detail}). "
                : $"(no zone was chosen and ForenSight {systemZone.Detail} — this is NOT a statement that the machine is set to UTC). ") +
            "Display only: report.html renders instants in this zone with a one-click switch to UTC; every timestamp in " +
            "facts.json, the case database and any export remains the collected UTC value, unconverted. The offsets shown " +
            "come from tz data embedded in ForenSight; resolving the display time zone opened no host zone file (other " +
            "collectors may still read the host's own zone setting for their own purposes, disclosed by them).");
        if (DisplayTimeZone.HostReadDisclosure is { } zoneRead)
            footprint.Record(FootprintKind.Other, "scan", zoneRead);

        // Forced rollbacks below the signed min_rollback_version floor are recorded on the medium, not in
        // this run, so surface them here: the build that produced this report may have been forced back.
        foreach (var disclosure in ToolMedium.Disclosures())
            footprint.Record(FootprintKind.Other, "update", disclosure);

        // Which version is INSTALLED is a separate question from which build ran, and they can disagree.
        var installedVersion = ToolMedium.CurrentVersion();
        if (installedVersion is not null && !string.Equals(installedVersion, BuildInfo.ToolVersion, StringComparison.OrdinalIgnoreCase))
            footprint.Record(FootprintKind.Other, "update",
                $"VERSION POINTER MISMATCH: this report was produced by build {BuildInfo.ToolVersion}, but the tool " +
                $"medium's '{ToolMedium.PointerFileName}' pointer names {installedVersion} as the installed version. " +
                "That happens when the binary is launched directly out of its versions/<ver>/ folder instead of through " +
                "the pointer, or when the pointer was flipped after this process started. Neither is an error and " +
                "neither was prevented — but NIST CFTT validation is per-version, so the build named here, not the " +
                "pointer, is the one that produced these findings.");

        if (!string.IsNullOrWhiteSpace(caseNumber))
        {
            // Validated on both surfaces before we get here; re-checked because ScanRunner is also
            // called in-process by tests and must not be talked into a "../" path segment.
            if (CaseNumber.Validate(caseNumber) is { } caseError)
                throw new ArgumentException($"--case-number: {caseError}", nameof(caseNumber));

            output = Path.Combine(output, CaseNumber.ToFolderName(caseNumber));

            // A second scan for the SAME case must not destroy the first one's exhibit. Nest that
            // run under a UTC run-stamp instead of overwriting, and disclose the nesting — losing a
            // completed scan's report to a re-run is exactly the data loss a case folder exists to
            // prevent. The common path (a case scanned once) is untouched: no run-stamp folder.
            if (File.Exists(Path.Combine(output, "report.html")) || File.Exists(Path.Combine(output, "facts.json"))
                || File.Exists(Path.Combine(output, "footprint.json")) || Directory.Exists(Path.Combine(output, "carved")))   // a cancelled run leaves only these, and CreateNew would drop every re-carved body
            {
                var runStamp = "run-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss'Z'", CultureInfo.InvariantCulture);
                output = Path.Combine(output, runStamp);
                footprint.Record(FootprintKind.Other, "scan",
                    $"Case folder '{CaseNumber.ToFolderName(caseNumber)}' already contained a scan's output. " +
                    $"This run was written to the sub-folder '{runStamp}' beneath it rather than overwriting the " +
                    "earlier report.html/facts.json — no previously exported exhibit was modified or removed.");
            }
        }

        var runIdentity = RunIdentity.Current(output);
        if (runIdentity is not null) footprint.Record(FootprintKind.Other, "scan", runIdentity.Describe());
        if (DatalessMaterialization.Process.Disable() is { } dataless) footprint.Record(FootprintKind.Other, "scan", dataless);   // before any module reads a byte

        // B3: a carve whose --output sits on its own surface would overwrite the free space being recovered, and
        // modules that run before it (RAM image, content extraction) would already have written onto the evidence
        // device. Decide now, before anything is created, and refuse the whole run (fail closed).
        if (carvePreflight is not null && modules.Any(m => m.Id == "crossplatform.carving"))
        {
            var refusal = await carvePreflight(new CollectionContext
            {
                TargetPath = target, OutputDirectory = output, LabMode = labMode, Progress = progress, Footprint = footprint,
                CarveUnallocatedOptIn = carveUnallocated || carveWholeDisk, CarveWholeDisk = carveWholeDisk,
            }, cancellationToken);
            if (refusal is not null)
            {
                footprint.Record(FootprintKind.Other, "scan", refusal);
                throw new InvalidOperationException(refusal);
            }
        }

        // Output dir is the ONLY location this may write to (§3).
        Directory.CreateDirectory(output);
        var scratchRoot = CollectionContext.ScratchRootFor(output);
        footprint.Record(FootprintKind.Other, "scan",
            $"Scratch root = '{scratchRoot}'. Every working copy this run needs (locked-SQLite safe-open copies, " +
            "wallet WAL copies, decoded attachments and rasterized PDF pages, compiled YARA rules, the YARA --scan-list file forensight-yara-list-*.txt) is written HERE, " +
            "inside --output on the operator's output media — not to the host's temp folder (Path.GetTempPath(), which " +
            "on a live target is the evidence disk). It is on the output media UNLESS --output itself points at the " +
            "target, in which case these copies land on the evidence disk like the report does. The content-search " +
            "index is built in memory and never written here in cleartext. SQLite connections over these copies keep " +
            "their sort/temp spill in memory (temp_store=MEMORY). Sidecar tools ForenSight spawns (tesseract, yara) are " +
            "launched with TMP/TEMP/TMPDIR set to this folder; whether a given tool build honours those variables is " +
            "not verified per tool. The directory is DELETED (recursively, with one retry) when the run ends — on " +
            "success, failure and cancel — before footprint.json is written; a failed deletion is recorded below, never " +
            "silent. Deleted is not wiped: the copies remain recoverable from the output media's free space until " +
            "overwritten, so treat the output media as holding evidence. A hard kill or power loss mid-run skips the " +
            "deletion and leaves the folder behind; a later scan of the same case then writes into a new run-* " +
            "sub-folder and does NOT remove the earlier run's scratch — delete it manually.");

        // One sidecar base for both phases: the collector's MAG24 size prefilter and the
        // analyzer's list/hashset/rule loading must read the SAME tool-media tree, or a hashset
        // could gate hashing in one place and be invisible in the other.
        var sidecar = SidecarBase.Resolve(sidecarBaseDirectory);
        // Hash the sidecar's reference sets now, on the tool drive, while collection reads the target.
        var sidecarDigests = SidecarDigests.StartFor(sidecar, includeKnownGood: labMode); // Live never loads known-good
        if (sidecarBaseDirectory is null && !string.Equals(sidecar, AppContext.BaseDirectory, StringComparison.Ordinal))
            footprint.Record(FootprintKind.Other, "scan",
                $"Sidecar base directory = '{sidecar}'. No reference-data folders sat beside the program " +
                $"('{AppContext.BaseDirectory}'), so the nearest enclosing 'sidecar' tree was used instead. " +
                "Pass --sidecar to name one explicitly.");

        // Gateway #17 (docs/gateways/gui-live-scan-facts-grid.md §5.2 item 2): a caller MAY hand in its
        // own store so the store outlives this call and can be polled mid-scan (the GUI's live facts
        // grid). That caller then owns disposal. No store supplied (every CLI path) = the original
        // behaviour verbatim: constructed here, disposed here, wiped at the end of this method.
        using var ownedStore = store is null ? new EphemeralFactStore() : null;
        var factStore = store ?? ownedStore!;
        var analysisMemo = analyzers.Count > 0 ? new System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>>(StringComparer.Ordinal) : null;

        try
        {
            // How many collectors may run at once, and why — decided once, disclosed once (§3.2). One media probe feeds both caps.
            var media = maxParallelModules is null || workerThreads is null
                ? await ProbeMediaAsync(rotationalMediaProbe, target, footprint, cancellationToken)
                : (Rotational: null, Detail: "not probed: both caps were given by the operator");
            var parallel = ResolveParallelCap(maxParallelModules, media.Rotational, media.Detail);
            var workers = ResolveWorkers(workerThreads, media.Rotational, media.Detail);
            int? workerCap = workerThreads is null ? null : workers.Cap;
            footprint.Record(FootprintKind.Other, "scan",
                $"Worker threads: {workers.Reason}. File hashing, YARA lanes (yr -p and the per-file loop) and $MFT deleted-file " +
                "content hashing each use up to this many threads inside one module. Loops that already scale with the core count " +
                "(content extraction, file categories, journald, unified logs, Authenticode, $MFT record parsing, PII matching) keep " +
                "their own formula unless --workers is given, in which case they are capped at it. What a module collects does not depend on this.");
            footprint.Record(FootprintKind.Other, "scan",
                $"Parallel module collection: cap = {parallel.Reason}. Up to that many collector modules run at the same " +
                "time; two whole-volume walks never overlap, two bulk writers to the output folder never overlap, and a " +
                "physical RAM capture (when requested) runs first and alone at every cap. --parallel-modules 1 runs the rest " +
                "one at a time in registry order, as before parallel collection existed, with no analyzer work beside them.");
            if (parallel.Cap > 1)
                footprint.Record(FootprintKind.Other, "scan",
                    "Live-state tables and parallel collection: because other modules collect at the same time, the live " +
                    "process, network-socket and open-file tables in this report (crossplatform.liveioc and any other " +
                    "live-state collector) may list ForenSight's OWN child processes — system_profiler, diskutil, lsof, " +
                    "vmmap, netsh and the like — spawned concurrently by sibling modules. That is truthful: they were " +
                    "running on the host at that moment. Every such spawn is recorded with its PID in this footprint log, " +
                    "so any process row can be told apart from the host's own by matching its PID here. Run with " +
                    "--parallel-modules 1 to collect the live tables with no sibling module running.");

            // Fact-independent analyzer work (YARA rules compile) starts once the VolatileFirst tier has drained (RunCollectorsAsync), never beside a RAM capture; at cap 1 it waits for analysis.
            void StartAnalyzerPrep(int volatileModules)
            {
                if (analysisMemo is null || parallel.Cap <= 1)
                    return; // the analyzer then compiles at analysis start and says so
                var startedAt = DateTimeOffset.UtcNow;
                var prepContext = new AnalysisContext
                {
                    ScanMemo = analysisMemo, Facts = Array.Empty<Fact>(), LabMode = labMode, Progress = progress, Footprint = footprint,
                    SidecarBaseDirectory = sidecar, SidecarDigests = sidecarDigests, ScratchDirectory = scratchRoot,
                    Workers = workers.Cap, WorkerCap = workerCap, WorkerThreads = workers,
                };
                foreach (var analyzer in analyzers)
                {
                    try { analyzer.Prepare(prepContext, cancellationToken); }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                    catch (Exception ex)
                    {
                        footprint.Record(FootprintKind.Other, analyzer.Id,
                            $"Analyzer '{analyzer.DisplayName}' could not pre-start its scan-start work — {ex.GetType().Name}: {ex.Message}. It will do that work during analysis instead.");
                    }
                }
                if (analysisMemo.Values.Any(v => v.IsValueCreated && v.Value is Task))
                    footprint.Record(FootprintKind.Other, "scan",
                        $"Analyzer scan-start work (the YARA rules compile, a 'yr' child) was started at {startedAt:O}, " +
                        (volatileModules > 0 ? $"AFTER the VolatileFirst tier ({volatileModules} module(s): physical RAM capture) finished, " : "with no VolatileFirst module (RAM capture) in this run, ") +
                        "and overlaps the remaining collectors like a sibling module would (its PID is in the YARA entries). It never runs beside a RAM capture, and never at --parallel-modules 1.");
            }

            // Each collector gets its own copy with its own publish set and progress child (CollectOneAsync).
            var context = new CollectionContext
            {
                TargetPath = target,
                OutputDirectory = output,
                LabMode = labMode,
                Progress = progress,
                Footprint = footprint,
                SidecarBaseDirectory = sidecar,
                // So a collector can stand down from an artifact a sibling in THIS run reports better.
                ModuleIdsInRun = modules.Select(m => m.Id).ToHashSet(StringComparer.Ordinal),
                EncryptionFileTriageEnabled = encryptionFileTriage,
                BitLockerRecoveryKeyOptIn = bitLockerRecoveryKey,
                WifiPasswordsOptIn = wifiPasswords,
                ActiveNetworkSweepOptIn = activeNetworkSweep,
                ReverseDnsOptIn = reverseDns,
                ExternalIpOptIn = externalIp,
                ScreenshotOptIn = screenshot,
                CaptureRamOptIn = captureRam,
                ContentExtractionEnabled = contentExtraction,
                OcrEnabled = ocr,
                // Whole-disk carving turns carving on by itself; --no-carve vetoes both upstream.
                CarveUnallocatedOptIn = carveUnallocated || carveWholeDisk,
                CarveWholeDisk = carveWholeDisk,
                HashAllOptIn = hashAll,
                HashScopeRoots = hashScopeRoots ?? Array.Empty<string>(),
                ContentScopeRoots = contentScopeRoots ?? Array.Empty<string>(),
                DeletedScopeRoots = deletedScopeRoots ?? Array.Empty<string>(),
                HideUnknownLocationDeleted = hideUnknownLocationDeleted,
                KeepServicingArtifactsOptIn = keepServicingArtifacts,
                AllFilesystemRecordsOptIn = allFilesystemRecords,
                IncludeSystemDeletionsOptIn = includeSystemDeletions,
                AllContainerLogsOptIn = allContainerLogs,
                AllEventIdsOptIn = allEventIds,
                AllLogRecordsOptIn = allLogRecords,
                RecoverFileVaultSnapshotsOptIn = recoverFileVaultSnapshots,
                RecoverMemorySwapFilesOptIn = recoverMemorySwapFiles,
                ParallelModules = parallel,
                Workers = workers.Cap,
                WorkerCap = workerCap,
                WorkerThreads = workers,
                Device = device,
                IosBackupPassword = iosBackupPassword is null ? null : new RedactedSecret(iosBackupPassword),
                PhoneCategories = phoneCategories,
            };

            progress.SetPhase("Initialization");

            RecordSelfExecutionFootprint(footprint, target);

            // The caller's own start instant wins when it supplies one. The GUI stamps it the moment
            // the operator reaches the scan screen, which is when the wait they are timing actually
            // begins — licence re-verification, module setup and the self-execution footprint all
            // happen before this line, and charging none of that to the scan under-reported it.
            var scanStart = scanStartedAt ?? DateTimeOffset.UtcNow;

            // Collection phase: a throwing collector is contained and credited with an IncompleteReason; every selected collector is listed.
            // A module whose declared superset is also selected is not run (it would only duplicate facts) and is disclosed, never silent.
            var selectedIds = modules.Select(m => m.Id).ToHashSet(StringComparer.Ordinal);
            var superseded = modules
                .Where(m => m.SupersededBy is { Length: > 0 } by && selectedIds.Contains(by))
                .ToList();
            foreach (var module in superseded)
                footprint.Record(FootprintKind.Other, module.Id,
                    $"'{module.Id}' was selected for this run and SKIPPED: '{module.SupersededBy}' was also " +
                    "selected and collects everything it does. Running both writes every one of this module's " +
                    "facts into the report twice. Nothing is missing — the superset module's facts are in " +
                    $"this report in full. Run '{module.Id}' on its own to collect it as its own module.");
            var selectedModules = modules;
            modules = modules.Except(superseded).ToList();

            var ran = await RunCollectorsAsync(
                modules, context, factStore, progress, footprint, licenseGate, skipControl, parallel.Cap, cancellationToken, StartAnalyzerPrep);
            // Every selected collector is credited, in selected order — superseded ones say which module covered them.
            var ranById = ran.DistinctBy(r => r.Id).ToDictionary(r => r.Id, StringComparer.Ordinal);
            var modulesRun = selectedModules.DistinctBy(m => m.Id).Select(m => ranById.TryGetValue(m.Id, out var r) ? r
                : new ModuleRun(m.Id, m.DisplayName, ModuleRun.NotRunPrefix +
                    $"covered by '{selectedModules.FirstOrDefault(s => s.Id == m.SupersededBy)?.DisplayName ?? m.SupersededBy}' which was also selected — its facts are in that module.",
                    NotRun: true)).ToList();

            var failedAnalyzers = new List<ModuleRun>();
            // Facts land in the store in completion order; restore registry order so output never depends on timing.
            var moduleOrder = modules.Select(m => m.Id).Concat(analyzers.Select(a => a.Id)).ToList();

            // The ONE full materialisation of the store this run makes; analyzer findings are appended below in store order.
            var stageClock = System.Diagnostics.Stopwatch.StartNew();
            var collectedFacts = factStore.All(workerCap ?? -1);
            footprint.Record(FootprintKind.Other, "scan",
                $"Fact snapshot (read back from the ephemeral store for analysis and output) — {collectedFacts.Count:N0} fact(s) in {stageClock.Elapsed.TotalSeconds:F1} s.");
            var analyzerFindings = new List<Fact>();

            // Phase 2 — analyzers over the collected facts. Deliberately a plain "collectors then
            // analyzers" sequence, not a DAG: every analyzer sees the same immutable snapshot of
            // collector facts (never each other's findings), so ordering between analyzers can
            // never matter. Analyzers have zero target access by construction (IAnalyzerModule).
            if (analyzers.Count > 0)
            {
                progress.SetPhase("Analysis");

                // M2(a): every list/hashset/rule an analyzer loads this run resolves relative to this
                // one directory — logging it once, up front, is what makes the rest of the footprint
                // log's file-name-only disclosures (SidecarPaths.DisclosureLoad) reproducible: without
                // the base directory, "loaded known-bad hashset 'malware.txt'" doesn't say WHICH USB.
                footprint.Record(FootprintKind.Other, "analyzers",
                    $"Analysis phase: sidecar base directory = '{sidecar}' (keywords/, keywords-regex/, " +
                    "hashsets/, yara/, yara-rules/ resolve relative to this — never the target, never the network).");

                AnalysisContext? analysisContext = new()
                {
                    ScanMemo = analysisMemo,
                    Facts = OrderByModule(collectedFacts, moduleOrder),
                    LabMode = labMode,
                    Progress = progress,
                    Footprint = footprint,
                    SidecarBaseDirectory = sidecar,
                    SidecarDigests = sidecarDigests,
                    ScratchDirectory = scratchRoot,
                    Workers = workers.Cap,
                    WorkerCap = workerCap,
                    WorkerThreads = workers,
                };
                foreach (var analyzer in analyzers)
                {
                    // M3: an analyzer throwing (e.g. a quarantined/corrupt sidecar `yara` binary
                    // surfacing a Win32Exception through YaraRunner) must not take the whole run down
                    // AFTER collection already succeeded — the collected facts and report are more
                    // valuable than a hard failure here. Contain per-analyzer, footprint-log, move on;
                    // a genuine cancellation still propagates (never swallowed).
                    try
                    {
                        var analyzerClock = System.Diagnostics.Stopwatch.StartNew();
                        IReadOnlyList<Fact>? findings = await analyzer.AnalyzeAsync(analysisContext!, cancellationToken);
                        factStore.AddRange(findings);
                        analyzerFindings.AddRange(findings);
                        footprint.Record(FootprintKind.Other, analyzer.Id,
                            $"Analyzer '{analyzer.DisplayName}' finished in {analyzerClock.Elapsed.TotalSeconds:F1} s ({findings.Count:N0} finding(s)).");
                        findings = null; // hoisted across the await, same as the collector list above
                        modulesRun.Add(new ModuleRun(analyzer.Id, analyzer.DisplayName, IsAnalyzer: true));
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex)
                    {
                        footprint.Record(FootprintKind.Other, analyzer.Id,
                            $"Analyzer '{analyzer.DisplayName}' failed and was skipped for the rest of this run — " +
                            $"{ex.GetType().Name}: {ex.Message}. Facts already collected/analyzed are unaffected; " +
                            "the report still generates.");
                        failedAnalyzers.Add(new ModuleRun(analyzer.Id, analyzer.DisplayName, $"Analyzer failed and was skipped ({ex.GetType().Name}).", IsAnalyzer: true));   // not credited in ModulesRun; the coverage statements read it
                    }
                }

                // Release the analyzers' ordered copy and the scan memo. The Fact objects themselves are shared with
                // the output snapshot below (never materialised twice); this local lives across an await, so it is
                // a state-machine field that stays rooted until RunAsync completes unless nulled here.
                analysisContext = null;
                await DrainMemoTasksAsync(analysisMemo!);
                foreach (var shared in analysisMemo!.Values)
                    if (shared.IsValueCreated && shared.Value is IDisposable disposable)
                        disposable.Dispose();
            }
            // The scan ENGINE's end: the instant the last analyzer finished, taken before facts.json
            // is written, before it is hashed, and before the exhibit budget runs. Those are
            // post-processing, and charging them to the scan made a fast engine read as a slow one.
            // Fixed here and carried into the metadata as a static value, so nothing downstream can
            // add a second to it. Paired with a start the GUI stamps when the scan screen opens.
            var scanEnd = DateTimeOffset.UtcNow;

            progress.SetPhase("Report Generation");

            var telemetry = progress.Snapshot;

            var metadata = new ScanMetadata(
                ToolVersion: BuildInfo.ToolVersion,
                CaseNumber: caseNumber,
                ScanStartUtc: scanStart,
                ScanEndUtc: scanEnd,
                HostOs: context.HostOs,
                PrivilegeLevel: Environment.IsPrivilegedProcess ? "Elevated (root)" : "Standard (unprivileged)",
                ModulesRun: modulesRun,
                TargetPath: target,
                ScanTemplateId: templateId,
                ItemsProcessed: telemetry.ItemsProcessed,
                Hits: telemetry.Hits,
                Settings: ScanSettings.Describe(context),
                InstalledVersion: installedVersion,
                VersionPointerState: ToolMedium.VersionPointerState(BuildInfo.ToolVersion, installedVersion),
                DisplayTimeZone: zone,
                HashManifestFile: HashManifestFileName);

            // Same list a second store.All() would return (collector rows, then each analyzer's findings in AddRange
            // order), without deserialising every row again; OrderByModule is a stable sort, so facts.json is byte-identical.
            stageClock.Restart();
            var allFacts = OrderByModule(analyzerFindings.Count == 0 ? collectedFacts : collectedFacts.Concat(analyzerFindings).ToList(), moduleOrder);
            collectedFacts = null!; // async locals stay rooted until RunAsync returns; release the pre-output snapshot now
            analyzerFindings = null!;
            footprint.Record(FootprintKind.Other, "scan",
                $"Fact snapshot for output (collected facts plus analyzer findings, registry order) — {allFacts.Count:N0} fact(s) in {stageClock.Elapsed.TotalSeconds:F1} s.");

            // L2: the content-index export (Gateway #10) runs after the noise drop below, from THIS pre-classification snapshot minus the carve rows whose
            // bodies the drop removed, so index.db never lists a carved body that is no longer in carved/.
            var indexSnapshot = allFacts;

            // The evidence this report describes, enriched from the phone's own Device fact (model, OS) when a phone was read.
            metadata = metadata with
            {
                EvidenceSource = (evidenceSource ?? (device is null ? EvidenceSource.ForComputer(labMode) : EvidenceSource.ForDevice(device)))
                    .EnrichFrom(allFacts),
            };

            // Gateway #16 (docs/gateways/critical-hits-thumbnails.md §5 Option B, §6.1): the Critical Hits
            // thumbnail pass. Strictly AFTER every analyzer (severity is final — a collector never knows it)
            // and BEFORE facts.json is serialized, so the thumbs/ file reference rides the normal Fields
            // dictionary into it; the capped base64 copy is added to report.html's facts only, after
            // ReportBudget below. The index snapshot above is taken before this stage. Runs in both
            // Live Triage and Lab Mode (§6.1.6 — a report-render step, not a target-facing collection pass).
            // Fails per-file, never per-batch: a fact whose file is missing/oversized/undecodable is simply
            // returned unmodified, with no ThumbnailFile key at all.
            stageClock.Restart();
            // Amended 2026-11-12: Medium+ hits, previews written to <output>/thumbs/ (uncapped); facts carry only the file reference.
            allFacts = ThumbnailStage.Attach(allFacts, footprint, output, context.CapWorkers(Environment.ProcessorCount), cancellationToken, pdfRenderer, sidecar,
                volumeRule?.Invoke(target, context.HostOs));
            RecordStageTime(footprint, "Hit preview pass (ThumbnailStage)", allFacts.Count, stageClock);

            // Gateway #19 §4 Option C, layer 2 — noise CLASSIFICATION. Deliberately here and not as an
            // IAnalyzerModule: analyzers emit new facts and never mutate existing ones, and this has to
            // tag the facts already collected. It only ever ADDS two fields; nothing is dropped, and
            // facts.json below is still written from this same complete list.
            stageClock.Restart();
            allFacts = noiseClassifier is null
                ? allFacts
                : noiseClassifier(allFacts, context.HostOs, staleBefore, sidecar, footprint, context.WorkerCap ?? -1, failedAnalyzers.Count == 0 ? modulesRun : modulesRun.Concat(failedAnalyzers).ToList(), runIdentity);
            if (noiseClassifier is not null)
                RecordStageTime(footprint, "Noise classification (Gateway #19 layer 2)", allFacts.Count, stageClock);

            // Content-extraction triage BY OUTCOME (user-locked): drop extracted files that produced
            // no hit AND live in a dependency/build tree, and shorten the stored body of no-hit
            // structured/config files. Runs HERE, after the analyzer, because "did this file yield
            // anything?" is only answerable once matching has happened — and the collector is
            // forbidden from making that judgement (§0.1). Never an extension filter: see the class
            // doc for why refusing to open .json/.txt would be the wrong fix twice over.
            stageClock.Restart();
            allFacts = ContentSignalStage.Apply(allFacts, footprint);
            RecordStageTime(footprint, "Content-extraction outcome triage (ContentSignalStage)", allFacts.Count, stageClock);

            // OPERATOR-DIRECTED (2026-09-11): classifier-tagged system noise is removed from the
            // run's OUTPUT, not merely hidden behind the report's toggle. The instruction was
            // explicit — an investigator will not read 224,752 rows of OS churn to reach the 18,797
            // that describe a person, and a record nobody reads is not evidence.
            //
            // WHAT IT COSTS, stated plainly because it is a real trade: facts.json stops being a
            // complete transcript of everything collected. A fact tagged by LOCATION — a
            // suspect-writable path such as /private/var/folders — is gone from the record, not just
            // from the exhibit. The floor is what keeps that defensible: anything an analyzer
            // actually SCORED (Medium and above, and every Critical) survives wherever it sat, so a
            // planted artifact that any rule recognised is never dropped for its address alone.
            // Every drop is counted per sub-artifact in the footprint log, so the omission is
            // documented and reproducible rather than silent.
            var removedBodies = new HashSet<string>(StringComparer.Ordinal);
            stageClock.Restart();
            allFacts = DropSystemNoise(allFacts, footprint, output, removedBodies);
            RecordStageTime(footprint, "System-noise removal (DropSystemNoise), survivors", allFacts.Count, stageClock);

            var indexFacts = removedBodies.Count == 0
                ? indexSnapshot
                : indexSnapshot.Where(f => !(f.ModuleId == "crossplatform.carving" && f.SubArtifact.StartsWith("Recovered ", StringComparison.Ordinal)
                                             && f.Fields.TryGetValue("relative_path", out var rp) && rp is not null && removedBodies.Contains(rp))).ToList();
            // Gateway #10 content-index export (docs/gateways/content-search-index.md §6). Runs BEFORE
            // footprint.json/report.html are written so its footprint disclosures (index path, size, its
            // own SHA-256, encryption key class, that it holds extracted content at rest) land in BOTH.
            // Built from the already-materialised fact snapshot — the :memory: store is untouched and still
            // wipes on Dispose. Lab-gated: the CLI supplies a non-null exporter ONLY on --lab --export-index,
            // and this belt refuses to export outside Lab Mode regardless (Q3).
            if (indexExporter is not null)
            {
                if (!labMode)
                {
                    footprint.Record(FootprintKind.Other, "search.contentindex",
                        "Content-index export was requested but Lab Mode is off — skipped. The persistent " +
                        "search index is Lab-Mode-only; no index.db was written.");
                }
                else
                {
                    progress.SetPhase("Content Index Export");
                    await indexExporter.ExportAsync(indexFacts, metadata, output, footprint, cancellationToken);
                }
            }

            var factsPath = Path.Combine(output, "facts.json");
            var footprintPath = Path.Combine(output, "footprint.json");

            // facts.json is THE RECORD and is always complete — written before the report budget is
            // applied, so nothing the exhibit trims can ever be missing from disk.
            // STREAMED, never Serialize()-to-string. facts.json is 620 MB on a real Windows Lab sweep,
            // and JsonSerializer.Serialize returns a string: 620M chars is ~1.24 GB of UTF-16 held in
            // one allocation, plus the UTF-8 conversion buffer WriteAllTextAsync then makes from it —
            // roughly 1.9 GB of transient peak to write a 620 MB file, on top of the fact list itself.
            // Measured cause of the 4 GB ceiling: a sweep whose facts occupy ~4.1 GB private bytes has
            // nothing left to spend on a second full copy of its own output. WriteFactsJsonAsync
            // writes fact by fact into the file, so peak is independent of output size.
            stageClock.Restart();
            var factsWrite = await WriteFactsJsonAsync(factsPath, allFacts, cancellationToken);
            RecordStageTime(footprint, $"facts.json write ({factsWrite.Bytes:N0} bytes, SHA-256 taken in-stream)", allFacts.Count, stageClock);
            footprint.Record(FootprintKind.Other, "report",
                "facts.json bytes per (module, sub-artifact), largest first: " +
                string.Join("; ", factsWrite.BytesByGroup.OrderByDescending(g => g.Value)
                    .Select(g => $"{g.Key.ModuleId} / {g.Key.SubArtifact} = {g.Value:N0}")) + ".");

            // The exhibit prints as a summary by default, so it must be able to point at the complete
            // record by hash. Hashed IN-STREAM — it attests the bytes WRITTEN, not a read-back (operator decision 2026-10-02): the
            // SHA-256 is fed the exact byte chunks handed to the file stream, in order, as they are written —
            // never the in-memory fact list. Then the hashed byte count is checked against the closed file's
            // length; on any mismatch the in-stream digest is discarded and the file is re-read from disk and
            // hashed instead, disclosed. A hash failure degrades to null and is disclosed; it never fails the scan.
            stageClock.Restart();
            var factsLength = new FileInfo(factsPath).Length;
            string? factsSha;
            if (factsLength == factsWrite.Bytes)
            {
                factsSha = factsWrite.Sha256;
                footprint.Record(FootprintKind.Other, "report",
                    $"facts.json SHA-256 {factsSha} was computed in-stream over the {factsWrite.Bytes:N0} byte(s) written to the " +
                    "file, in write order, and the hashed byte count equals the closed file's on-disk length " +
                    $"({factsLength:N0}). The file was not read back; `shasum -a 256 facts.json` reproduces this value.");
            }
            else
            {
                factsSha = await TryHashFileAsync(factsPath, footprint, cancellationToken);
                footprint.Record(FootprintKind.Other, "report",
                    $"facts.json in-stream hash REJECTED: {factsWrite.Bytes:N0} byte(s) were hashed but the closed file is " +
                    $"{factsLength:N0} byte(s) on disk. The in-stream digest was discarded and the file was re-read from " +
                    $"disk and hashed instead; the recorded SHA-256 ({factsSha ?? "none — re-read failed, see above"}) is " +
                    "over the persisted bytes.");
            }
            RecordStageTime(footprint, "facts.json hash verification", allFacts.Count, stageClock);
            metadata = metadata with { FactsFileFactCount = allFacts.Count, FactsFileSha256 = factsSha };

            // Case database: the same final fact list as facts.json, written only into --output, never the target.
            if (saveCaseDatabase)
            {
                stageClock.Restart();
                var dbBytes = TryExportCaseDatabase(Path.Combine(output, CaseDatabaseFileName), allFacts, footprint, metadata.EvidenceSource);
                RecordStageTime(footprint, $"Case database export ({CaseDatabaseFileName}, {(dbBytes?.ToString("N0", CultureInfo.InvariantCulture) ?? "not written")} bytes)", allFacts.Count, stageClock);
                if (dbBytes is { } written)
                    metadata = metadata with { CaseDatabaseFile = CaseDatabaseFileName, CaseDatabaseBytes = written };
            }
            else
            {
                footprint.Record(FootprintKind.Other, "report",
                    "Case database NOT exported for this run (declined by the operator): no case.sqlite was written. facts.json remains the complete record.");
            }

            // hashes/<module>.csv from the same final list as facts.json; before footprint.json and the manifest, so both cover it.
            stageClock.Restart();
            try
            {
                var hashOutcome = HashExport.Write(output, allFacts, cancellationToken);
                RecordStageTime(footprint, $"Per-module hash export ({HashExport.FolderName}/, {hashOutcome.RowsByModule.Values.Sum():N0} row(s))", allFacts.Count, stageClock);
                footprint.Record(FootprintKind.Other, "report", HashExport.Describe(hashOutcome));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                footprint.Record(FootprintKind.Other, "report",
                    $"{HashExport.FolderName}/ export FAILED — {ex.GetType().Name}: {ex.Message}. This run deleted the CSV files it had created, " +
                    "best effort, so a partial set is not read as the whole one; any file left in that folder is incomplete and must not be " +
                    "relied on. The scan continued; facts.json still carries every digest.");
            }

            // Gateway #19 layer 3 — the exhibit's volume budget. Applied AFTER facts.json is on disk.
            stageClock.Restart();
            var (reportFacts, truncations) = ReportBudget.Apply(allFacts, reportFactCap);
            RecordStageTime(footprint, "Report volume budget (ReportBudget), facts carried into report.html", reportFacts.Count, stageClock);
            footprint.Record(FootprintKind.Other, "report",
                ReportBudget.DescribeForFootprint(truncations, reportFactCap, allFacts.Count));
            // The inline subset of the hit previews: report.html's copy only, capped and most severe first.
            stageClock.Restart();
            footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId, ReportBudget.InlineThumbnails(reportFacts, output));
            RecordStageTime(footprint, "Hit preview inlining (ReportBudget.InlineThumbnails)", reportFacts.Count, stageClock);

            PurgeScratch(scratchRoot, footprint);
            footprint.Record(FootprintKind.Other, "report",
                $"{HashManifestFileName} is written LAST, after footprint.json and report.html: the SHA-256 of every regular file " +
                $"under this output folder except itself, one sha256sum-format line each, sorted by path (verify with `shasum -a 256 -c " +
                $"{HashManifestFileName}` from inside the folder). A file that cannot be hashed is listed as an UNREADABLE line with " +
                "the reason. Links, special files and '.forensight-snapshot-mount-*' folders are not entered. " +
                (HostFileStat.Device(output) is null
                    ? "The device check that keeps it off other mounted devices was UNAVAILABLE on this host (no usable stat(2)), so a " +
                      "different device mounted inside this folder would be walked like any other folder. "
                    : "Folders on another mounted device are not entered. ") +
                "Files whose SHA-256 this run already computed while writing them (facts.json in-stream, and carved bodies, RAM images " +
                "and page/hibernation exports whose facts carry a sha256 and a matching byte count) are listed from that digest rather " +
                "than read a second time. Because it is written after this log, its own success or failure cannot be recorded here: if " +
                "it is absent, the run could not write it.");
            await WriteFootprintAsync(output, footprint, cancellationToken);

            // The exhibit's footprint budget — same layer-3 job ReportBudget does for facts, and
            // applied for the same reason: 32,647 entries (16.4% of a real 93 MB report.html) were
            // 83% one repeated OCR-spawn line. Deliberately AFTER footprint.json is on disk, and the
            // disclosure is recorded after that again, so neither can inflate the complete record it
            // cites. The disclosure itself still rides into the exhibit, appended below.
            var completeFootprint = footprint.Snapshot().ToList();
            var (reportFootprint, footprintTrims) = FootprintBudget.Apply(completeFootprint);
            footprint.Record(FootprintKind.Other, "report", FootprintBudget.DescribeForFootprint(
                footprintTrims, FootprintBudget.DefaultPerTemplateCap, completeFootprint.Count));
            // Only when the budget actually collapsed something: an untrimmed exhibit carrying a
            // "budget NOT reached" row would hold one entry MORE than the complete record it cites.
            if (footprintTrims.Count > 0)
                reportFootprint.AddRange(footprint.Snapshot().Skip(completeFootprint.Count));
            metadata = metadata with { FootprintEntryTotalCount = completeFootprint.Count };

            var payload = new ReportPayload(metadata, reportFacts, reportFootprint, truncations);
            var reportPath = Path.Combine(output, "report.html");
            await ReportGenerator.WriteAsync(output, payload, cancellationToken);

            // Last write of the run. A failure here never fails the scan or rewrites footprint.json: the report is already complete.
            string? manifestError = null;
            try
            {
                // report.html is complete at this point; the phase says so, because hashing a phone backup (246k files) takes minutes.
                progress.SetPhase("Hashing the case folder into SHA256SUMS.txt — report.html is ready");
                await WriteHashManifestAsync(output, KnownDigests(allFacts, output, factsSha, factsLength), workers.Cap, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                manifestError = $"{HashManifestFileName} was NOT written — {ex.GetType().Name}: {ex.Message}";
                // A partial manifest would verify a subset as if it were the whole folder, so it is removed.
                var partial = Path.Combine(output, HashManifestFileName);
                try
                {
                    if (File.Exists(partial))
                        File.Delete(partial);
                }
                catch (Exception deleteEx) when (deleteEx is IOException or UnauthorizedAccessException)
                {
                    manifestError += $"; the partial {HashManifestFileName} could NOT be removed ({deleteEx.GetType().Name}: {deleteEx.Message}) — do not rely on it";
                }
            }

            progress.SetPhase("Complete");

            return new ScanRunResult(allFacts, footprint.Snapshot(), metadata, factsPath, footprintPath, reportPath) { HashManifestError = manifestError };
        }
        catch (Exception ex)
        {
            footprint.Record(FootprintKind.Other, "scan", TerminationDisclosure(ex, progress.Snapshot.Phase, output));
            if (analysisMemo is not null)
                await DrainMemoTasksAsync(analysisMemo);
            PurgeScratch(scratchRoot, footprint);
            try
            {
                await WriteFootprintAsync(output, footprint, CancellationToken.None);
            }
            catch (Exception writeEx)
            {
                throw new AggregateException(
                    "The scan terminated early AND the partial footprint log could not be persisted — this run " +
                    "has no on-disk disclosure record. Any side effects already caused on the target, including " +
                    "any network emissions, are recorded nowhere.", ex, writeEx);
            }
            throw;
        }
    }

    // Waits out any Task an analyzer parked in the scan memo (scan-start compile, background deletes) so nothing still touches the scratch root when it is purged; failures were the analyzer's to report.
    private static async Task DrainMemoTasksAsync(System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>> memo)
    {
        foreach (var shared in memo.Values)
        {
            if (!shared.IsValueCreated || shared.Value is not Task task)
                continue;
            try { await task.ConfigureAwait(false); }
            catch (Exception) { /* observed here so it never surfaces as unobserved; the analyzer reports its own failure */ }
        }
    }

    // Deletes this run's scratch root; idempotent, one retry, and a failure is disclosed in the footprint, never swallowed.
    internal static void PurgeScratch(string scratchRoot, FootprintLog footprint)
    {
        try
        {
            try
            {
                if (Directory.Exists(scratchRoot))
                    Directory.Delete(scratchRoot, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Retry once: clear read-only bits and give a just-released handle (AV, SQLite) a moment.
                if (!Directory.Exists(scratchRoot))
                    return; // the first delete finished the job before it threw
                foreach (var f in Directory.EnumerateFileSystemEntries(scratchRoot, "*", SearchOption.AllDirectories))
                    File.SetAttributes(f, FileAttributes.Normal);
                Thread.Sleep(200);
                Directory.Delete(scratchRoot, recursive: true);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            footprint.Record(FootprintKind.Other, "scan",
                $"FAILED to delete this run's scratch root '{scratchRoot}' at run end — {ex.GetType().Name}: {ex.Message}. " +
                "It sits inside --output (the operator's output media unless --output is on the target) and may still hold working copies of target " +
                "data (SQLite/WAL copies, decoded attachments, rasterized pages). Remove it manually before " +
                "the output media leaves the operator's custody.");
        }
    }

    /// <summary>Collectors allowed at once when nothing says otherwise (docs/PLAN-PARALLEL-SCAN.md §10).</summary>
    public const int DefaultParallelModules = 4;

    /// <summary>Runs the media probe once. No probe, or a throwing one, is an undetectable media type.</summary>
    internal static async Task<(bool? Rotational, string Detail)> ProbeMediaAsync(
        RotationalMediaProbe? probe, string target, FootprintLog footprint, CancellationToken cancellationToken)
    {
        if (probe is null)
            return (null, "no media probe was supplied");
        try
        {
            return await probe(target, footprint, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return (null, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>The cap and its disclosed reason. An explicit request wins; otherwise a rotational target
    /// disk gets 1 (seeks would thrash) and anything else — including "could not tell" — gets the default.</summary>
    internal static (int Cap, string Reason) ResolveParallelCap(int? requested, bool? rotational, string mediaDetail)
    {
        if (requested is { } n)
        {
            var cap = Math.Clamp(n, 1, MaxParallelModules);
            return (cap, $"{cap} (operator --parallel-modules)");
        }
        return rotational switch
        {
            true => (1, $"1 (auto: target disk is rotational — HDD; {mediaDetail})"),
            false => (DefaultParallelModules, $"{DefaultParallelModules} (default; target disk reported non-rotational — {mediaDetail})"),
            null => (DefaultParallelModules, $"{DefaultParallelModules} (default; media type undetectable: {mediaDetail})"),
        };
    }

    /// <summary>Highest --workers / --parallel-modules a machine accepts: twice / once its logical cores, so a many-core host is never held to a fixed ceiling.</summary>
    public static int MaxWorkers => Math.Max(2, Environment.ProcessorCount * 2);
    public static int MaxParallelModules => Math.Max(1, Environment.ProcessorCount);

    /// <summary>Worker threads per module's inner loops: an explicit request (clamped 1..MaxWorkers) wins; a rotational
    /// target gets 2 (more readers only add seeks); otherwise one fewer than the logical cores, 1..16.</summary>
    public static (int Cap, string Reason) ResolveWorkers(int? requested, bool? rotational, string mediaDetail)
    {
        if (requested is { } n)
        {
            var cap = Math.Clamp(n, 1, MaxWorkers);
            return (cap, $"{cap} (operator --workers)");
        }
        if (rotational == true)
            return (2, $"2 (auto: target disk is rotational — HDD; {mediaDetail})");
        var cores = Environment.ProcessorCount;
        var auto = Math.Clamp(cores - 1, 1, 16);
        return (auto, $"{auto} (auto: {cores} logical cores)");
    }

    /// <summary>Stable re-sort of the store's completion-ordered facts into registry order (collectors,
    /// then analyzers). Exact id match only — a prefix rule would rank "x.lab" with "x" and let completion
    /// order leak back in; anything unrecognised goes last, relative order kept.</summary>
    internal static IReadOnlyList<Fact> OrderByModule(IReadOnlyList<Fact> facts, IReadOnlyList<string> moduleOrder)
    {
        var rank = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < moduleOrder.Count; i++)
            rank.TryAdd(moduleOrder[i], i);
        return facts.OrderBy(f => rank.TryGetValue(f.ModuleId, out var r) ? r : moduleOrder.Count).ToList();
    }

    /// <summary>The collection phase (docs/PLAN-PARALLEL-SCAN.md §3.2). VolatileFirst modules run first and
    /// alone at every cap; then up to <paramref name="cap"/> modules at once in registry order, never two
    /// VolumeScan or two BulkOutput holders together. Cap 1 is otherwise the legacy one-at-a-time loop.
    /// ModulesRun always comes back in registry order, whatever order modules finished in.</summary>
    private static async Task<List<ModuleRun>> RunCollectorsAsync(
        IReadOnlyList<ICollectorModule> modules, CollectionContext context, EphemeralFactStore factStore,
        ProgressBroadcaster progress, FootprintLog footprint, ILicenseGate licenseGate, ModuleSkipControl? skipControl,
        int cap, CancellationToken cancellationToken, Action<int>? afterVolatileTier = null)
    {
        var slots = new ModuleRun?[modules.Count];
        var loads = modules.Select(m => m.LoadFor(context)).ToArray();
        var pending = Enumerable.Range(0, modules.Count).ToList();
        var running = new Dictionary<Task<ModuleRun>, int>();
        const ModuleLoad exclusive = ModuleLoad.VolumeScan | ModuleLoad.BulkOutput;

        // Q8 REDUNDANT re-verification at module dispatch (docs/gateways/licensing.md §7 Q8): not the launch
        // site, a SECOND crypto check — the gate re-derives the entitlement key from the licence + live
        // fingerprint and re-runs the AES-256-GCM decryption for THIS module id. There is no cached
        // "isEntitled" boolean to patch; a jump that skips the launch gate still hits this per-module crypto
        // gate. A non-entitled/failed module is skipped + disclosed, never a hard-crash of the whole run.
        // Always on this dispatcher thread, never inside a concurrently running collector's task.
        bool Entitled(int index)
        {
            var module = modules[index];
            if (licenseGate.ReVerifyEntitled(module.Id))
                return true;
            footprint.Record(FootprintKind.Other, module.Id,
                $"Licence gate: module '{module.Id}' is not entitled by the current licence (tier/LE gate, " +
                "re-verified at dispatch) — skipped. Its facts are absent from this report.");
            // Credited so the report still names it, with the reason it never ran.
            slots[index] = new(module.Id, module.DisplayName, ModuleRun.NotRunPrefix + "not entitled by the current licence.", NotRun: true);
            return false;
        }

        void SetPhase() => progress.SetPhase("Collecting: " + string.Join(" · ",
            running.Values.OrderBy(i => i).Select(i => modules[i].DisplayName)));

        void Start(int index)
        {
            // A scan-wide cancel never starts another module; the catch below drains the running ones.
            cancellationToken.ThrowIfCancellationRequested();
            var module = modules[index];
            if (cap > 1)
            {
                var others = running.Values.OrderBy(i => i).Select(i => modules[i].DisplayName).ToList();
                footprint.Record(FootprintKind.Other, module.Id,
                    $"Collector '{module.DisplayName}' started at {DateTimeOffset.UtcNow:O}" +
                    (others.Count > 0 ? $" (running concurrently with: {string.Join(", ", others)})." : " (no other module running)."));
            }
            // Task.Run: some collectors do their work synchronously inside CollectAsync and must not block dispatch.
            running[Task.Run(() => CollectOneAsync(module, context, factStore, progress, footprint, skipControl, cancellationToken))] = index;
            SetPhase();
        }

        async Task AwaitOneAsync()
        {
            var done = await Task.WhenAny(running.Keys);
            var index = running[done];
            running.Remove(done);
            slots[index] = await done; // only a scan-wide cancel escapes CollectOneAsync
            if (cap > 1)
                footprint.Record(FootprintKind.Other, modules[index].Id,
                    $"Collector '{modules[index].DisplayName}' finished at {DateTimeOffset.UtcNow:O}.");
            if (running.Count > 0)
                SetPhase();
        }

        try
        {
            // Wave 0, at every cap — order of volatility: a physical RAM capture goes first, alone, before
            // siblings allocate heap, churn the page cache or spawn processes into the image.
            foreach (var index in pending.Where(i => loads[i].HasFlag(ModuleLoad.VolatileFirst)).ToList())
            {
                pending.Remove(index);
                if (!Entitled(index))
                    continue;
                Start(index);
                await AwaitOneAsync();
            }
            afterVolatileTier?.Invoke(loads.Count(l => l.HasFlag(ModuleLoad.VolatileFirst)));

            while (pending.Count > 0 || running.Count > 0)
            {
                var held = running.Values.Aggregate(ModuleLoad.None, (acc, i) => acc | (loads[i] & exclusive));
                for (var p = 0; p < pending.Count && running.Count < Math.Max(1, cap);)
                {
                    var index = pending[p];
                    if ((loads[index] & exclusive & held) != 0)
                    {
                        p++;
                        continue;
                    }
                    pending.RemoveAt(p);
                    if (!Entitled(index))
                        continue;
                    Start(index);
                    held |= loads[index] & exclusive;
                }
                if (running.Count > 0)
                    await AwaitOneAsync();
            }
        }
        catch
        {
            // Every sibling stops touching the target before the exception leaves, so the termination
            // disclosure is the last thing that happens; their own outcomes are irrelevant now.
            try { await Task.WhenAll(running.Keys); }
            catch { /* the run is already ending with the first exception */ }
            throw;
        }

        return slots.Where(r => r is not null).Select(r => r!).ToList();
    }

    /// <summary>One collector, start to finish — the former loop body. Its own publish set and lock and its
    /// own context copy, so modules running at once can never clear or double-store each other's facts.
    /// Returns its ModuleRun credit — always, with an IncompleteReason when it failed or was skipped.</summary>
    private static async Task<ModuleRun> CollectOneAsync(
        ICollectorModule module, CollectionContext baseContext, EphemeralFactStore factStore,
        ProgressBroadcaster progress, FootprintLog footprint, ModuleSkipControl? skipControl,
        CancellationToken cancellationToken)
    {
        // Live fact publication (see CollectionContext.PublishFacts). Reference identity, not
        // value equality: two genuinely distinct facts can compare equal — a record with the same
        // fields — and dropping one of those would lose evidence. Per module, so it never grows
        // past one collector's output and no sibling can touch it.
        var publishedThisModule = new HashSet<Fact>(ReferenceEqualityComparer.Instance);
        var publishGate = new object();
        var context = baseContext with
        {
            PublishFacts = batch =>
            {
                // Collectors publish from worker threads (Parallel.ForEachAsync walks), and both
                // the set and the store have to see a consistent view of what is already in.
                lock (publishGate)
                {
                    var fresh = batch.Where(publishedThisModule.Add).ToList();
                    if (fresh.Count > 0)
                        factStore.AddRange(fresh);
                }
            },
            Progress = progress.ForModule(module.Id, module.DisplayName),
        };

        var moduleCts = skipControl?.Begin(module.Id, cancellationToken);
        try
        {
            var moduleToken = moduleCts?.Token ?? cancellationToken;
            IReadOnlyList<Fact>? facts = await module.CollectAsync(context, moduleToken);
            // Whatever the collector already published live is in the store; add only the rest,
            // so a module may publish, return, or both without ever double-storing a fact.
            int collectedByThisModule;
            lock (publishGate)
            {
                var unpublished = facts.Where(f => !publishedThisModule.Contains(f)).ToList();
                factStore.AddRange(unpublished);
                // Counted HERE, from the two sources a module can produce facts by, rather than
                // by diffing the store: EphemeralFactStore has no cheap Count and All() would
                // materialise every fact in the run (760 MB at the $MFT walk) once per module.
                collectedByThisModule = publishedThisModule.Count + unpublished.Count;
            }
            // Drop the collector's own list the moment it is stored. RunAsync is async, so
            // every local that lives across an await is hoisted into the state machine as a
            // FIELD — and fields are not liveness-tracked, so without this the previous
            // collector's output stays rooted while the NEXT collector runs (the $MFT timeline
            // walk alone is 310k facts, ~760 MB) and again through report generation.
            facts = null;

            // FINDING-SILENT-ZERO (2026-09-21). A collector that FAILS is disclosed below, and
            // one the operator SKIPS is disclosed above — but until now a collector that ran
            // clean and produced NOTHING was credited as a normal run and said nothing at all.
            // That is the one outcome an investigator cannot tell apart from a broken module,
            // and this codebase's own rule (degrade to empty, never throw) guarantees a broken
            // module lands exactly here. It is the runtime half of the Real-Host Verification
            // Gate: tests cannot catch it because a synthetic fixture never touches the real OS
            // path. Found when macos.artifacts.lab's Spotlight sub-artifact went from 38,127
            // records to ONE between two sweeps and nothing in the product remarked on it --
            // a person remembering the old number is not a control.
            // Absence of a section is invisible; a stated zero is not.
            if (collectedByThisModule == 0)
                footprint.Record(FootprintKind.Other, module.Id,
                    $"Collector '{module.DisplayName}' ran to completion successfully and produced " +
                    "ZERO facts. This is disclosed rather than left silent because an empty result and " +
                    "a broken collector are indistinguishable from the outside: both finish without " +
                    "error and both report nothing. Treat it as a result to be explained, not as a " +
                    "clean bill of health -- confirm the artifact this module reads genuinely does not " +
                    "exist on this host (the module's own per-artifact entries above say which paths it " +
                    "tried and whether each was absent, denied, or empty) before concluding there is " +
                    "nothing here to find.");

            return new(module.Id, module.DisplayName);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException) when (moduleCts is not null && moduleCts.IsCancellationRequested)
        {
            // The operator's Skip click, not a scan-wide cancel (that filter already ran and
            // lost above) and not a collector failure — contained exactly like one, reusing
            // the same IncompleteReason mechanism, but disclosed as what it actually was: an
            // exhibit must never look quietly incomplete. Credited unconditionally — the operator
            // deliberately cut a module they watched running short of zero results is still something the report must say.
            int published;
            lock (publishGate)
                published = publishedThisModule.Count;
            var skippedAt = DateTimeOffset.UtcNow;
            footprint.Record(FootprintKind.Other, module.Id,
                $"Collector '{module.DisplayName}' was SKIPPED by the operator at {skippedAt:O} while it " +
                $"was still running. {published:N0} fact(s) it had already collected before the skip are " +
                "kept in this report; the scan continued with the remaining modules. Anything this module " +
                "had not reached when it was skipped is absent from both this report and facts.json.");
            return new(module.Id, module.DisplayName,
                $"Operator skipped this module while it was running, at {skippedAt:O} — {published:N0} " +
                "fact(s) collected before the skip are in this report; anything not yet reached is absent.");
        }
        catch (Exception ex)
        {
            // Always credited as INCOMPLETE, never as a clean run and never dropped — the report builds
            // its module list from ModulesRun, so an uncredited module vanishes from the exhibit (and
            // takes any facts it published live with it) while the operator selected it.
            int published;
            lock (publishGate)
                published = publishedThisModule.Count;
            footprint.Record(FootprintKind.Other, module.Id,
                $"Collector '{module.DisplayName}' failed and was skipped for the rest of this run — " +
                $"{ex.GetType().Name}: {ex.Message}. Facts from other collectors are unaffected; " +
                "the report still generates. Anything it had already PUBLISHED live is kept — " +
                "partial evidence from a failed collector is still evidence. " +
                (published > 0
                    ? $"{published:N0} fact(s) it had already collected are in this report, which marks the " +
                      "module INCOMPLETE; whatever it had not reached when it failed is absent."
                    : "It had published nothing; the report lists it as a module whose collection failed."));
            return new(module.Id, module.DisplayName,
                $"Collection failed — {ex.GetType().Name}: {ex.Message}. " +
                (published > 0
                    ? $"{published:N0} fact(s) collected before the failure are in this report; anything this " +
                      "module had not reached is absent from BOTH this report and facts.json."
                    : "Nothing was collected, so this module's section is empty because it failed, not because the host is clean."));
        }
        finally
        {
            if (moduleCts is not null)
                skipControl!.End(module.Id, moduleCts);
            progress.EndModule(module.Id);
        }
    }

    // Planning.md §4 honest-footprint disclosure: merely RUNNING the tool marks the machine it runs
    // on, and that cannot be avoided without writing to the target. Recorded on every scan from the
    // one path both the CLI and GUI share, so no entry point can omit it.

    /// <summary>
    /// Turns a bare Windows drive specifier ("C:") into the volume root ("C:\\").
    ///
    /// REAL-HOST BUG, found by a full Lab sweep on Windows 11 ARM64: "C:" is a DRIVE-RELATIVE path,
    /// not the volume root. Windows keeps a separate current directory PER DRIVE, so
    /// <c>Path.GetFullPath("C:")</c> returns whatever that is for this process — measured as
    /// <c>C:\Users\Priyanshu</c> on the host, i.e. a value that depends on how the tool was
    /// launched — and <c>Directory.EnumerateFiles("C:")</c> walks that directory while returning
    /// unrooted results like <c>C:NTUSER.DAT</c>.
    ///
    /// The damage was silent, which is why it survived: <see cref="ForenSight"/>'s only walking
    /// collector (crossplatform.contentextraction) scoped its entire sweep to the tool's own working
    /// directory and emitted ZERO facts — no exception, no failed test, just "nothing found", which
    /// is a legitimate forensic result. A 25-minute Lab sweep produced 683,569 facts and not one of
    /// them was extracted document text or OCR.
    ///
    /// Normalising here rather than in the CLI covers the GUI too: <see cref="RunAsync"/> is the one
    /// composition point every caller routes through. It is safe for the volume-addressed consumers,
    /// which derive the drive from the first two characters (<c>RawVolume.DriveLetter</c>,
    /// <c>WindowsHiveAccess.DriveLetterOf</c>) and are unaffected by the trailing separator.
    ///
    /// Deliberately narrow: ONLY the exact two-character "X:" shape is rewritten. "C:foo" is left
    /// alone — it is still drive-relative, but rooting it would invent a path the operator never
    /// named, and a Unix path can never match this shape.
    /// </summary>
    internal static string RootBareDriveSpec(string target)
    {
        if (target is not { Length: 2 })
            return target;
        return char.IsLetter(target[0]) && target[1] == ':'
            ? target + Path.DirectorySeparatorChar
            : target;
    }

    internal static void RecordSelfExecutionFootprint(FootprintLog footprint, string target)
    {
        var detail = HostOsDetector.Current == HostOs.Windows
            ? "ForenSight's own execution leaves traces on the machine it executes on. These are caused by " +
              "Windows recording that a program ran, NOT by anything this tool writes, and they cannot be " +
              "suppressed without modifying the target — which this tool never does. Verified on Windows 11 " +
              "by an NTFS change-journal census of a full scan (2026-08-16): 'Windows\\Prefetch\\" +
              "TRIAGE.EXE-<hash>.pf' is created or updated, and the executed binary is recorded in " +
              "'Amcache.hve' (with its SHA-1) and in the AppCompat Shimcache at its real path. The licence " +
              "gate's own PowerShell child adds the entries listed under the 'licensing' module below. " +
              "The same census found NO write outside the report output folder attributable to any " +
              "collector. IMPORTANT: these traces land on the machine this process RUNS on. When that " +
              "machine is the evidence — a live on-scene triage — they are on the evidence, and this " +
              "paragraph is the disclosure of that fact. When the target is an attached/mounted volume, " +
              "they are on the examiner's own workstation instead."
            : HostOsDetector.Current == HostOs.Linux
            ? "ForenSight's own execution leaves traces on the machine it executes on. These are caused by " +
              "the OS recording that a program ran with elevated privilege, NOT by anything this tool writes, " +
              "and they cannot be suppressed without modifying the target — which this tool never does. " +
              "Verified on Ubuntu 26.04 (aarch64, sudo-rs) by a whole-rootfs modification census across a " +
              "full elevated scan (2026-08-17): the ONLY files modified anywhere outside the report output " +
              "folder were the host's own logs recording this session — 'sudo' writes the complete command " +
              "line (COMMAND=/path/to/triage scan …) plus a 'pam_unix(sudo:session): session opened for user " +
              "root' pair into '/var/log/auth.log' AND journald, and systemd records a 'session-N.scope' " +
              "start/stop with consumed CPU and peak memory into '/var/log/syslog' and journald. The census " +
              "found NO write outside the report output folder attributable to any collector. The licence " +
              "anti-rollback high-water mark ('.forensight-hwm') is written beside the LICENCE FILE on the " +
              "tool media, never onto the target — confirmed in the same census. Note the launch method " +
              "determines these entries: invoking from an already-root shell, or via 'systemd-run'/'pkexec', " +
              "produces different records than 'sudo' does. On a relatime-mounted filesystem (the default on " +
              "every mainstream distribution) reading an artifact generally does NOT advance its atime; on a " +
              "strictatime mount it does, and every collector that reads by file API discloses that above. " +
              "IMPORTANT: these traces land on the machine this process RUNS on. When that machine is the " +
              "evidence — a live on-scene triage — they are on the evidence, and this paragraph is the " +
              "disclosure of that fact. When the target is an attached/mounted volume, they are on the " +
              "examiner's own workstation instead."
            : HostOsDetector.Current == HostOs.MacOS
            ? "ForenSight's own execution leaves traces on the machine it executes on. These are caused by " +
              "macOS recording that a program ran, NOT by anything this tool writes, and they cannot be " +
              "suppressed without modifying the target — which this tool never does. Verified on macOS " +
              "(Darwin 25.x, Apple Silicon) by a differential census across a full '-m all' scan " +
              "(2026-08-27): the UNIFIED LOG records this process by name. One full scan produced 717 " +
              "entries attributed to process 'triage', each carrying the process name, PID, TID and " +
              "timestamp, emitted through 'libsystem_info.dylib' while resolving user and group " +
              "identities. They persist in the unified-log ring buffer under '/var/db/diagnostics' and " +
              "are recoverable afterwards with: log show --predicate 'process == \"forensight\"'. Every child " +
              "process the run spawns (system_profiler, ioreg, diskutil, ps, lsof, arp, networksetup, " +
              "socketfilterfw, dscl, last, mount, fdesetup, df — each itemised individually below) is " +
              "recorded the same way under its own name. The census found NO filesystem write outside the " +
              "report output folder attributable to any collector: the set of files modified during the " +
              "scan window, minus the set modified during an equal-length control window with no scan " +
              "running, contained nothing named 'triage' or 'forensight' and nothing attributable to a " +
              "collector — the remainder was ambient churn from unrelated applications and macOS's own " +
              "prediction and indexing daemons. The licence anti-rollback high-water mark " +
              "('.forensight-hwm') is written beside the LICENCE FILE on the tool media, never onto the " +
              "target — confirmed in the same census. 'com.apple.LaunchServices.QuarantineEventsV2' was " +
              "NOT modified, because this binary was compiled locally; a copy that arrives carrying a " +
              "download quarantine xattr WOULD add a Gatekeeper record on first launch, so distribute the " +
              "tool on physical media rather than by download if that record matters. NOT VERIFIED, " +
              "because the census ran unprivileged: '/private/var/db/analyticsd/', " +
              "'/private/var/db/SystemPolicyConfiguration/' (syspolicy/Gatekeeper), '/private/var/log/', " +
              "and the Data volume's '.Spotlight-V100' and '.fseventsd' stores — note that FSEvents on the " +
              "volume holding the OUTPUT folder almost certainly records the report files being written " +
              "there. Those five are gaps in our verification, NOT a claim that they are clean. IMPORTANT: " +
              "these traces land on the machine this process RUNS on. When that machine is the evidence — " +
              "a live on-scene triage — they are on the evidence, and this paragraph is the disclosure of " +
              "that fact. When the target is an attached/mounted volume, they are on the examiner's own " +
              "workstation instead."
            : $"ForenSight's own execution leaves traces on the machine it executes on. The specific " +
              $"artifacts have been enumerated by census on Windows, macOS and Linux only; no equivalent " +
              $"census has been run on {HostOsDetector.Current}, so this entry lists none for this host. " +
              "The ABSENCE of a list here is a gap in our verification, NOT a claim that running the tool " +
              "on this OS leaves no trace — it must never be read as one.";

        footprint.Record(FootprintKind.Other, "scan",
            detail + $" Target for this run: '{target}'.");
    }

    /// <summary>
    /// Write facts.json one fact at a time, as JSON Lines — one compact <see cref="Fact"/> object per
    /// line, no enclosing array. Same content and same completeness guarantee the array form carried;
    /// only the wrapper changed, so `wc -l`, `grep`, `jq -c` and every streaming parser work on a
    /// 1.18 GB record without loading it whole (PLAN-REPORT-SCALE.md Phase 4). It takes an IEnumerable,
    /// so the write path never needs the whole set as a List, and it pushes to the file every
    /// <see cref="FactsFlushThresholdBytes"/> bytes instead of accumulating the entire 620 MB output in
    /// one buffer. Typed on the element, so a stage returning something other than a List can no longer
    /// bind silently to the object-typed SerializeAsync overload.
    /// </summary>
    internal static async Task<(string Sha256, long Bytes, Dictionary<(string ModuleId, string SubArtifact), long> BytesByGroup)> WriteFactsJsonAsync(
        string path, IEnumerable<Fact> facts, CancellationToken cancellationToken)
    {
        using var sha = System.Security.Cryptography.IncrementalHash.CreateHash(System.Security.Cryptography.HashAlgorithmName.SHA256);
        long flushed = 0;
        var bytesByGroup = new Dictionary<(string, string), long>();
        await using var stream = new FileStream(
            path, FileMode.Create, FileAccess.Write, FileShare.None, bufferSize: 64 * 1024, useAsync: true);
        // Buffered in memory rather than writing straight to the FileStream: a line terminator can only
        // be appended once the fact's bytes are out of the writer, and Utf8JsonWriter.Flush() also flushes
        // the STREAM — one syscall per fact, 1.5M of them on a real Lab sweep. The ArrayBufferWriter is
        // reused for every line, so peak stays one flush threshold regardless of output size.
        var buffer = new System.Buffers.ArrayBufferWriter<byte>(FactsFlushThresholdBytes);
        await using var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = false,
            // Consecutive root-level values is exactly what JSON Lines is; the array validator forbids it.
            SkipValidation = true,
            // facts.json is JSON Lines, never HTML: relaxed escaping keeps non-ASCII text and '+' literal (same values
            // after parse). report.html's embedded JSON does NOT come through here and keeps the default safe encoder.
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });

        foreach (var fact in facts)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var before = buffer.WrittenCount;
            JsonSerializer.Serialize(writer, fact, ForenSightJsonContext.Default.Fact);
            writer.Flush();
            System.Buffers.BuffersExtensions.Write(buffer, "\n"u8);
            writer.Reset();
            System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(bytesByGroup, (fact.ModuleId, fact.SubArtifact), out _) += buffer.WrittenCount - before;
            // On bytes, not on a fact count: an extracted document body or a Gateway #16 base64
            // thumbnail makes one fact orders of magnitude larger than an $MFT row, so "every N facts"
            // would still let the buffer run to hundreds of MB on exactly the runs that can least
            // afford it.
            if (buffer.WrittenCount >= FactsFlushThresholdBytes)
            {
                sha.AppendData(buffer.WrittenSpan);
                flushed += buffer.WrittenCount;
                await stream.WriteAsync(buffer.WrittenMemory, cancellationToken);
                buffer.ResetWrittenCount();
            }
        }

        if (buffer.WrittenCount > 0)
        {
            sha.AppendData(buffer.WrittenSpan);
            flushed += buffer.WrittenCount;
            await stream.WriteAsync(buffer.WrittenMemory, cancellationToken);
        }
        return (Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant(), flushed, bytesByGroup);
    }

    // One "<stage> — N fact(s) in X s" footprint line, the same shape the collector tier lines use.
    private static void RecordStageTime(FootprintLog footprint, string stage, int facts, System.Diagnostics.Stopwatch clock) =>
        footprint.Record(FootprintKind.Other, "scan", $"{stage} — {facts:N0} fact(s) in {clock.Elapsed.TotalSeconds:F1} s.");

    /// <summary>Bytes allowed to accumulate in the JSON buffer before it is pushed to the file.</summary>
    private const int FactsFlushThresholdBytes = 256 * 1024;

    /// <summary>SHA-256 of a file just written, lowercase hex. Streams rather than reading the whole
    /// file — facts.json on a full scan runs to tens of MB. Returns null (disclosed) on any read
    /// failure: a missing completeness hash weakens the exhibit's provenance claim, but failing the
    /// whole scan over it would lose the evidence entirely.</summary>
    private static async Task<string?> TryHashFileAsync(string path, FootprintLog footprint, CancellationToken cancellationToken)
    {
        try
        {
            await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var sha = System.Security.Cryptography.SHA256.Create();
            return Convert.ToHexString(await sha.ComputeHashAsync(stream, cancellationToken)).ToLowerInvariant();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            footprint.Record(FootprintKind.Other, "report",
                $"Could not hash '{Path.GetFileName(path)}' ({ex.GetType().Name}) — the report's printed " +
                "summary will cite the complete record without a verifying SHA-256. The file itself is " +
                "unaffected; only the exhibit's provenance line is weaker.");
            return null;
        }
    }

    /// <summary>Exports case.sqlite and discloses the outcome; returns its size, or null when not written. Never throws (cancellation aside).</summary>
    internal static long? TryExportCaseDatabase(string dbPath, IReadOnlyList<Fact> facts, FootprintLog footprint, EvidenceSource? evidenceSource = null)
    {
        if (File.Exists(dbPath))
        {
            footprint.Record(FootprintKind.Other, "report",
                $"Case database NOT exported: '{dbPath}' already exists and was left untouched (never overwritten or deleted). " +
                "facts.json remains the complete record.");
            return null;
        }
        try
        {
            var bytes = EphemeralFactStore.ExportCaseDatabase(dbPath, facts, evidenceSource);
            footprint.Record(FootprintKind.Other, "report",
                $"Case database written: '{dbPath}' ({bytes:N0} bytes, {facts.Count:N0} fact row(s) in table 'facts' — " +
                "the same facts as facts.json, after system-noise removal). It is a SQLite copy of this run's final fact " +
                "list, written ONLY into the report output folder chosen by the operator, never to the target. The working " +
                "store the scan ran in is still in-memory and was discarded at the end of the run as before. Its SHA-256 is " +
                $"listed in {HashManifestFileName}.");
            return bytes;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // This run created the file, so a partial one is removed; a failed removal is disclosed too.
            var cleanup = "the partial file was removed";
            try { File.Delete(dbPath); }
            catch (Exception deleteEx) when (deleteEx is IOException or UnauthorizedAccessException)
            {
                cleanup = $"the partial file could NOT be removed ({deleteEx.GetType().Name}: {deleteEx.Message}) — treat '{dbPath}' as incomplete";
            }
            footprint.Record(FootprintKind.Other, "report",
                $"Case database export FAILED — {ex.GetType().Name}: {ex.Message}; {cleanup}. The scan continued; facts.json " +
                "and report.html are unaffected and facts.json remains the complete record.");
            return null;
        }
    }

    /// <summary>Digests this run already computed while writing its own output files, keyed by manifest path, with the
    /// byte count they cover. Only reused when the file on disk still has exactly that length.</summary>
    // Page/hibernation export lives inside the Windows Lab module, so it is matched by its sub-artifact too.
    private static readonly HashSet<(string, string)> DigestWriters = new() { ("windows.artifacts.lab", "Page & Hibernation Files — Export") };

    internal static Dictionary<string, (string Sha256, long Bytes)> KnownDigests(IEnumerable<Fact> facts, string output, string? factsSha, long factsLength)
    {
        var known = new Dictionary<string, (string, long)>(StringComparer.Ordinal);
        if (factsSha is not null)
            known["facts.json"] = (factsSha, factsLength);
        foreach (var f in facts)
        {
            if (!DigestWriters.Contains((f.ModuleId, f.SubArtifact)) && f.ModuleId is not ("crossplatform.carving" or "crossplatform.ramacquisition"))
                continue; // only the writers that hash the bytes they write; any other sha256 field describes something else
            var rel = f.Fields.GetValueOrDefault("relative_path") ?? f.Fields.GetValueOrDefault("exported_relative_path");
            var sha = f.Fields.GetValueOrDefault("sha256");
            var size = f.Fields.GetValueOrDefault("byte_count") ?? f.Fields.GetValueOrDefault("size_bytes");
            if (string.IsNullOrEmpty(rel) || Path.IsPathRooted(rel) || sha is not { Length: 64 }
                || !long.TryParse(size, NumberStyles.None, CultureInfo.InvariantCulture, out var bytes))
                continue;
            var full = Path.GetFullPath(Path.Combine(output, rel));
            if (!full.StartsWith(Path.GetFullPath(output) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                continue;
            known.TryAdd(Path.GetRelativePath(output, full).Replace('\\', '/'), (sha.ToLowerInvariant(), bytes));
        }
        return known;
    }

    /// <summary>Writes sha256sum-format SHA256SUMS.txt for every regular file under <paramref name="output"/> except itself, sorted by
    /// path. Links, special files, other devices and snapshot mounts are not entered; an unhashable entry becomes an UNREADABLE line.</summary>
    internal static async Task WriteHashManifestAsync(string output, IReadOnlyDictionary<string, (string Sha256, long Bytes)>? known, int maxDegree, CancellationToken cancellationToken)
    {
        var lines = new System.Collections.Concurrent.ConcurrentBag<(string Rel, string Line)>();
        var toHash = new List<(string Full, string Rel)>();
        var rootDevice = HostFileStat.Device(output);
        var pending = new Stack<string>();
        pending.Push(output);
        var options = new EnumerationOptions { RecurseSubdirectories = false, AttributesToSkip = 0, IgnoreInaccessible = false };

        while (pending.Count > 0)
        {
            var dir = pending.Pop();
            List<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(dir).EnumerateFileSystemInfos("*", options).ToList();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Unreadable(Rel(dir) + "/", $"directory could not be listed: {ex.GetType().Name}");
                continue;
            }
            foreach (var entry in entries)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var rel = Rel(entry.FullName);
                if (entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
                {
                    Unreadable(rel, "symbolic link or reparse point — not followed");
                    continue;
                }
                if (entry is DirectoryInfo)
                {
                    if (entry.Name.StartsWith(".forensight-snapshot-mount-", StringComparison.Ordinal))
                        Unreadable(rel + "/", "snapshot mount point — not entered");
                    else if (rootDevice is not null && HostFileStat.Device(entry.FullName) is { } dev && dev != rootDevice)
                        Unreadable(rel + "/", "another mounted device — not entered");
                    else
                        pending.Push(entry.FullName);
                    continue;
                }
                if (rel == HashManifestFileName)
                    continue;
                if (HostFileStat.IsRegularFile(entry.FullName) is false || entry.Attributes.HasFlag(FileAttributes.Device))
                {
                    Unreadable(rel, "not a regular file (pipe, socket or device) — not hashed");
                    continue;
                }
                toHash.Add((entry.FullName, rel));
            }
        }

        // Read in parallel (the run's --workers cap): a phone backup is ~200k small files, where one-at-a-time open/read/close
        // latency, not bandwidth, dominated (11 min for 246k files on a real iPhone case).
        await Parallel.ForEachAsync(toHash, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, maxDegree), CancellationToken = cancellationToken },
            async (f, ct) =>
            {
                try
                {
                    var length = new FileInfo(f.Full).Length;
                    string sha;
                    if (known is not null && known.TryGetValue(f.Rel, out var k) && k.Bytes == length)
                        sha = k.Sha256; // computed in-stream when this run wrote the file: read each store once
                    else if (length == 0)
                        sha = EmptySha256; // nothing to read, and never opens a zero-length special file
                    else
                    {
                        await using var stream = new FileStream(f.Full, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16, useAsync: true);
                        sha = Convert.ToHexString(await System.Security.Cryptography.SHA256.HashDataAsync(stream, ct)).ToLowerInvariant();
                    }
                    lines.Add((f.Rel, $"{sha}  {f.Rel}"));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Unreadable(f.Rel, $"{ex.GetType().Name}: {ex.Message}");
                }
            });

        // ponytail: names holding a newline or backslash would need sha256sum's '\' escaping; output names are tool-generated.
        var text = string.Concat(lines.OrderBy(l => l.Rel, StringComparer.Ordinal).Select(l => l.Line + "\n"));
        await File.WriteAllTextAsync(Path.Combine(output, HashManifestFileName), text, new System.Text.UTF8Encoding(false), cancellationToken);

        string Rel(string full) => Path.GetRelativePath(output, full).Replace('\\', '/');
        void Unreadable(string rel, string reason) => lines.Add((rel, $"UNREADABLE  {rel}  ({reason})"));
    }

    private const string EmptySha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private static Task WriteFootprintAsync(string output, FootprintLog footprint, CancellationToken cancellationToken) =>
        File.WriteAllTextAsync(
            Path.Combine(output, "footprint.json"),
            JsonSerializer.Serialize(footprint.Snapshot().ToList(), ForenSightJsonContext.Default.ListFootprintEntry),
            cancellationToken);

    private static string TerminationDisclosure(Exception ex, string phase, string output)
    {
        var cause = ex is OperationCanceledException
            ? $"SCAN CANCELLED BEFORE COMPLETION — the operator interrupted this run during phase '{phase}' " +
              $"at {DateTimeOffset.UtcNow:u}."
            : $"SCAN TERMINATED BEFORE COMPLETION — this run failed during phase '{phase}' at " +
              $"{DateTimeOffset.UtcNow:u} with {ex.GetType().Name}: {ex.Message}.";

        var facts = File.Exists(Path.Combine(output, "facts.json")) ? "present" : "NOT written";
        var report = File.Exists(Path.Combine(output, "report.html")) ? "present" : "NOT written";

        return cause +
            " THIS FOOTPRINT LOG IS PARTIAL: it contains every side effect ForenSight had recorded up to " +
            "that moment and nothing after it. Modules that had not started, or had not finished, " +
            "contributed nothing to it — the absence of an entry here is NOT evidence that the tool did " +
            "nothing of that kind. It must never be presented as the complete footprint of a finished " +
            $"scan. Output folder state at termination: facts.json {facts}, report.html {report}; an " +
            "incomplete scan deliberately produces no finished report, and any facts file present is " +
            "whatever an earlier stage had already written, not the scan's full result.";
    }

    /// <summary>Removes classifier-tagged system noise from the run's output, keeping anything an
    /// analyzer scored. Returns the survivors and discloses what went, per sub-artifact.</summary>
    internal static List<Fact> DropSystemNoise(IReadOnlyList<Fact> facts, FootprintLog footprint, string? outputDirectory = null, ISet<string>? removedCarvedBodies = null)
    {
        const string noiseClassField = "noise_class";
        static bool Scored(Fact f) =>
            f.Severity is not null and not Severity.Low || f.Classification == FactClassification.ThreatAnomaly;
        static bool Noise(Fact f) =>
            f.Fields.TryGetValue(noiseClassField, out var v) && !string.IsNullOrWhiteSpace(v);

        // FINDING-SCORED-FLOOR (2026-09-18). Scored() alone can NEVER be true for a collector-produced
        // row: collectors emit Severity = null by hard rule, ThreatAnomaly is set only by analyzers, and
        // no analyzer writes a severity back onto its source — every analyzer builds a NEW fact. Measured
        // on a real sweep: of 900 facts where Scored() held, 893 came from analyzers.keywordhash, 6 from
        // analyzers.liveioc, 1 from analyzers.posture (since retired), and ZERO from any collector. So the floor this
        // method's own disclosure promises had never once saved a row: a known-bad hash or YARA hit kept
        // the FINDING while the row it described — name, timestamps, size, record number — was deleted.
        //
        // Path is the only correlator a finding carries (Fact has no identity field), so exempt a stamped
        // row when a scored fact names the same path. Deliberately not narrowed by module/sub-artifact:
        // several modules legitimately describe one object, and over-keeping is the safe direction here.
        // An empty path must never match, or one pathless finding would exempt every pathless row.
        //
        // M-FINDING-2 (2026-09-21). Scored() must NOT build scoredPaths: its two clauses are two
        // different bars. The ThreatAnomaly arm exists so an analyzer's own finding is never dropped,
        // whatever its severity — a Low PII hit is still the analyzer's output and still ships. The
        // §2a EXEMPTION bar is narrower and stated plainly: "Medium or above". Reusing Scored() here
        // conflated them and let a Low finding exempt every stamped row sharing its path, while the
        // disclosure below promised Medium+. Measured on the macOS M0 sweep: 14 rescues, of which 11
        // were driven by a Low keywordhash hit — 21 of 507 exempted paths had no Medium+ scorer at all.
        static bool RescueBar(Fact f) => f.Severity is not null and not Severity.Low;

        var scoredPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // W-FINDING-2 (2026-09-21). Path is not the only correlator, and for the artifact this floor was
        // MOST needed on it is not available at all: 2,586 of 3,563 deleted $MFT records carry no
        // resolved path, because the directory that held them was itself deleted. Those are precisely
        // the rows a known-bad hash should save — an unallocated executable or a deleted photograph
        // whose parent chain is gone — and a path-keyed rescue can never reach one of them.
        //
        // So a scored finding's HASH is a correlator too. It is a stronger one than path: a digest
        // identifies content, not a location, and cannot collide the way a shared directory can. This
        // pays off only because deleted records now carry a real full-content digest at all
        // (MftDeletedCollector.TryHashContent) — before that this set would have had nothing to match.
        var scoredHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var scoredKeys = new HashSet<string>(StringComparer.Ordinal); // a finding's explicit "module|sub|process_name" pointer at its source row (phone indicator hits)
        foreach (var fact in facts)
        {
            if (!RescueBar(fact)) continue;
            if (fact.Fields.TryGetValue(RescueKeyField, out var rk) && !string.IsNullOrWhiteSpace(rk))
                scoredKeys.Add(rk);
            if (fact.Fields.TryGetValue("path", out var p) && !string.IsNullOrWhiteSpace(p))
                scoredPaths.Add(p);
            foreach (var copy in AlsoFoundAtPaths(fact.Fields.GetValueOrDefault("scoredAt")))   // a path whose own occurrence was Medium+ (or a copy of such a place) is rescued by the hit
                scoredPaths.Add(copy);
            foreach (var key in new[] { "sha256", "md5" })
                if (fact.Fields.TryGetValue(key, out var h) && !string.IsNullOrWhiteSpace(h))
                    scoredHashes.Add(h);
        }

        // D-RESCUE-VENDOR (2026-09-21). The rescue must NOT fire for a row stamped as vendor payload,
        // and the reason is CLAUDE.md §1's own scope for these findings: "Targeted scanning hits — YARA,
        // regex and PII hits INSIDE USER FILES AND NON-SYSTEM DIRECTORIES." A vendor payload root is
        // neither, so a hit there is out of scope by definition and cannot be the thing that saves the
        // row describing it.
        //
        // MEASURED on the W15 real-host run: of 425 Document Content rows stamped under W-VENDORROOT,
        // 93 survived because 178 Medium PII hits scored against them. Every one of those hits was an
        // EMAIL ADDRESS IN A COPYRIGHT HEADER inside software Git ships — 'kenw@sybase.com' (Unicode
        // Inc., 1999) in antiword's ISO-8859 tables, the Vim maintainers in vim91/doc. The engine was
        // right that those are email addresses. They are the vendor's notices, not a suspect's contacts,
        // and they were resurrecting the exact bundled documentation the rule exists to remove.
        //
        // The net is NOT weakened where it matters. §2a's whole point is that a suspect-writable bucket
        // — AppData, temp staging, a third-party sandbox — is CLASSIFIED rather than hard-excluded so a
        // scored hit inside it still surfaces. Those stamps are untouched here. Only a stamp that says
        // "this sits where the OS puts vendor payload", a location an unprivileged suspect cannot write
        // to, is made non-rescuable, because a finding there describes the vendor's file.
        static bool RescuableStamp(Fact f) =>
            !(f.Fields.TryGetValue("noise_reason", out var reason)
              && reason is not null
              && reason.Contains("vendor-pay", StringComparison.OrdinalIgnoreCase))
            && !(f.Fields.TryGetValue(noiseClassField, out var cls) && cls == "merged-into-carve");   // a merged naming row must go: its carve row already carries it (one object, one row)

        bool ScoredByPath(Fact f) =>
            (f.Fields.TryGetValue("path", out var p) && !string.IsNullOrWhiteSpace(p) && scoredPaths.Contains(p))
            || (f.Fields.TryGetValue("reconstructed_path", out var rp) && !string.IsNullOrWhiteSpace(rp) && scoredPaths.Contains(rp)) // Spotlight rows name their file here
            || (f.Fields.TryGetValue("same_content_as", out var lead) && !string.IsNullOrWhiteSpace(lead) && scoredPaths.Contains(lead)); // a digest-verified copy past the alsoFoundAt cap

        bool ScoredByHash(Fact f)
        {
            foreach (var key in new[] { "sha256", "md5" })
                if (f.Fields.TryGetValue(key, out var h) && !string.IsNullOrWhiteSpace(h) && scoredHashes.Contains(h))
                    return true;
            return false;
        }

        bool ScoredByKey(Fact f) =>
            f.Fields.TryGetValue("process_name", out var n) && !string.IsNullOrWhiteSpace(n) && scoredKeys.Contains($"{f.ModuleId}|{f.SubArtifact}|{n}");

        bool ScoredElsewhere(Fact f) => RescuableStamp(f) && (ScoredByPath(f) || ScoredByHash(f) || ScoredByKey(f));

        var kept = new List<Fact>(facts.Count);
        var droppedCarves = new List<Fact>();
        var dropped = new Dictionary<(string Module, string Sub), int>();
        var rescued = 0;
        var rescuedByKey = 0;
        var cited = 0;
        foreach (var fact in facts)
        {
            if (Noise(fact) && !Scored(fact))
            {
                if (ReportBudget.IsCited(fact))   // a correlated finding cites this row (gateway correlation-engine §3.8)
                {
                    cited++;
                    kept.Add(fact);
                    continue;
                }
                if (ScoredElsewhere(fact))
                {
                    rescued++;
                    if (!ScoredByPath(fact) && !ScoredByHash(fact)) rescuedByKey++;
                    kept.Add(fact);
                    continue;
                }
                var key = (fact.ModuleId, fact.SubArtifact);
                dropped[key] = dropped.GetValueOrDefault(key) + 1;
                if (fact.ModuleId == "crossplatform.carving" && fact.SubArtifact.StartsWith("Recovered ", StringComparison.Ordinal))
                    droppedCarves.Add(fact);
                continue;
            }
            kept.Add(fact);
        }

        if (outputDirectory is not null && droppedCarves.Count > 0)
        {
            var removed = RemoveOrphanedCarvedBodies(droppedCarves, kept, outputDirectory, footprint);
            removedCarvedBodies?.UnionWith(removed);
        }

        if (rescued > 0)
            footprint.Record(FootprintKind.Other, "report",
                $"System-noise drop: {rescued:N0} classified fact(s) were KEPT because an analyzer scored a " +
                "finding against the same path — the Medium-and-above floor, applied to the collector row the " +
                "finding describes and not only to the finding itself. Before 2026-09-18 this floor could never " +
                "fire for a collector row (a finding is a separate fact and carries the severity), so a scored " +
                "artifact's own row was removed along with the rest of its folder. Matching is by path, the only " +
                "correlator a finding carries; a row with no resolved path cannot be rescued this way and is " +
                "still governed by its own module's disclosure. TWO LIMITS, both deliberate: a row with no " +
                "resolved path cannot be rescued (the rescue is path-keyed), and a row stamped as VENDOR " +
                "PAYLOAD is not rescuable at all. The second is CLAUDE.md §1's own scope for these findings " +
                "— targeted PII/regex/YARA hits count INSIDE USER FILES AND NON-SYSTEM DIRECTORIES — so a hit " +
                "in a vendor payload root is out of scope by definition and cannot save the row describing " +
                "it. Measured cause: on a real host, 178 Medium PII hits on bundled software turned out to be " +
                "email addresses in COPYRIGHT HEADERS (the Unicode consortium, the Vim maintainers) and were " +
                "resurrecting the vendor documentation the rule exists to remove. Suspect-writable buckets — " +
                "AppData, temp staging, third-party sandboxes — are unaffected and still rescue normally, " +
                "which is the case §2a classifies rather than hard-excludes precisely so a planted artifact " +
                "surfaces.");

        if (rescuedByKey > 0)
            footprint.Record(FootprintKind.Other, "report",
                $"System-noise drop: {rescuedByKey:N0} of those rescued fact(s) were kept by the process-name key (rescue_key), not by a path or hash: " +
                "a phone indicator match names the process row it came from, and that row has no file path to match on.");

        if (cited > 0)
            footprint.Record(FootprintKind.Other, "report",
                $"System-noise drop: {cited:N0} classified fact(s) were KEPT because a correlated finding cites " +
                "them (their finding_refs field names that finding). A finding that points at a row the output no " +
                "longer holds could not be checked, so a cited row is always kept, whatever its noise stamp. Rows " +
                "excluded from correlation outright (outside --since, vendor payload, merged into a carve) are " +
                "never cited, so this keeps nothing those rules remove.");

        if (dropped.Count == 0)
            return kept;

        footprint.Record(FootprintKind.Other, "report",
            $"System-noise drop: {dropped.Values.Sum():N0} fact(s) classified as system noise were removed from " +
            "this run's output — they are in NEITHER facts.json NOR report.html. A deliberate, operator-directed " +
            "reduction so the record carries user activity rather than OS churn. Analyzer findings themselves are " +
            "never dropped, and a classified row is kept when a finding scored Medium or above names THE SAME PATH " +
            "— so an artifact any rule recognised keeps its own row, wherever it sat. The limit of that, stated " +
            "plainly: the rescue is keyed on path, because a finding carries no other reference to its source, so " +
            "a classified row with NO resolved path cannot be rescued by it. Per sub-artifact: " +
            string.Join("; ", dropped.OrderByDescending(kv => kv.Value)
                .Select(kv => $"{kv.Key.Module}/{kv.Key.Sub} {kv.Value:N0}")));
        return kept;
    }

    /// <summary>Deletes the carved/ body of each dropped Recovered * row that no surviving fact references.
    /// Only a regular file directly inside the canonical <c>&lt;output&gt;/carved</c> is ever deleted; relative_path is untrusted-shaped.
    /// Returns the relative paths of the bodies actually removed.</summary>
    private static HashSet<string> RemoveOrphanedCarvedBodies(List<Fact> droppedCarves, List<Fact> kept, string outputDirectory, FootprintLog footprint)
    {
        var carvedRoot = Path.GetFullPath(Path.Combine(outputDirectory, "carved"));
        string? Resolve(Fact f)
        {
            var rel = f.Fields.GetValueOrDefault("relative_path");
            if (string.IsNullOrWhiteSpace(rel) || rel.IndexOf('\0') >= 0 || Path.IsPathRooted(rel)) return null;
            var full = Path.GetFullPath(Path.Combine(outputDirectory, rel));
            return string.Equals(Path.GetDirectoryName(full), carvedRoot, StringComparison.Ordinal) ? full : null;
        }
        // Re-checked before EVERY delete: carved/ could be swapped for a link between the first check and this one.
        bool CarvedIsLink()
        {
            try { return new DirectoryInfo(carvedRoot).LinkTarget is not null; }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return true; }
        }

        var referenced = new HashSet<string>(StringComparer.Ordinal);
        foreach (var f in kept)
            if (f.ModuleId == "crossplatform.carving" && f.SubArtifact.StartsWith("Recovered ", StringComparison.Ordinal) && Resolve(f) is { } p)
                referenced.Add(p);

        var removedRel = new HashSet<string>(StringComparer.Ordinal);
        var removedList = new List<string>();
        var perFormat = new SortedDictionary<string, int>(StringComparer.Ordinal);
        int stillReferenced = 0, missing = 0, refused = 0;

        foreach (var f in droppedCarves)
        {
            var path = Resolve(f);
            if (path is null) { refused++; continue; }
            if (referenced.Contains(path)) { stillReferenced++; continue; }
            try
            {
                if (CarvedIsLink()) { refused++; continue; }
                var info = new FileInfo(path);
                if (!info.Exists) { missing++; removedRel.Add(f.Fields.GetValueOrDefault("relative_path")!); continue; }   // an absent body must not stay indexed either
                if (info.LinkTarget is not null || info.Attributes.HasFlag(FileAttributes.ReparsePoint)) { refused++; continue; }
                info.Delete();
                removedRel.Add(f.Fields.GetValueOrDefault("relative_path")!);
                var fmt = f.Fields.GetValueOrDefault("format") ?? "unknown format";
                perFormat[fmt] = perFormat.GetValueOrDefault(fmt) + 1;
                removedList.Add($"{Path.GetFileName(path)} (offset {f.Fields.GetValueOrDefault("offset")}, sha256 {f.Fields.GetValueOrDefault("sha256")})");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { refused++; }
        }

        footprint.Record(FootprintKind.Other, "report",
            $"Carved Files: {removedList.Count:N0} recovered bodies removed with their system-file rows (files inside <output>/carved that no remaining fact references; " +
            "the target was never touched)." +
            (perFormat.Count > 0 ? " Per format, removed after naming: " + string.Join("; ", perFormat.Select(kv => $"{kv.Key} {kv.Value:N0}")) +
                                   " — the per-format found → kept lines above count these as kept, so subtract them to reconcile with facts.json and carved/." : "") +
            (stillReferenced > 0 ? $" {stillReferenced:N0} dropped row(s) shared a body with a surviving row, which was kept." : "") +
            (missing > 0 ? $" {missing:N0} body file(s) were already absent." : "") +
            (refused > 0 ? $" {refused:N0} body path(s) were NOT deleted because they were outside carved/, a link, or unreadable." : "") +
            (removedList.Count > 0 ? " Removed: " + string.Join("; ", removedList.Take(500)) + (removedList.Count > 500 ? $"; …+{removedList.Count - 500:N0} more" : "") + "." : ""));
        return removedRel;
    }
}
