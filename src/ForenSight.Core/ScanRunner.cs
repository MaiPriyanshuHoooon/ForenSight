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
        IReadOnlyList<string>? walletPasswords = null,
        bool ocr = true,
        // Phone data categories to collect (PhoneDataCategories ids). Null = all.
        IReadOnlySet<string>? phoneCategories = null,
        // Gateway #16 §A.1: the PDF page renderer (lives in Modules). Null = PDF hits keep the snippet card.
        PdfPageRenderDelegate? pdfRenderer = null,
        // The selected-volume rule (MountBoundary, in Modules) for hit previews. Null = no hit path is opened for a preview (fails closed).
        TargetVolumeRuleDelegate? volumeRule = null,
        // Hash Collected Files: read every file the final results name (plus each artifact store) once, MD5 + SHA-256. Off here so in-process callers opt in; the CLI and GUI pass the operator's choice.
        bool hashCollectedFiles = false,
        NamedFileHashDelegate? namedFileHasher = null,
        bool scanMemoryKeys = false,
        bool ocrScreenshots = false,
        FindRetentionDelegate? findRetention = null)
    {
        ArgumentNullException.ThrowIfNull(module);
        return RunAsync(new[] { module }, analyzers, target, output, labMode, progress, footprint,
            cancellationToken, sidecarBaseDirectory, encryptionFileTriage, bitLockerRecoveryKey,
            activeNetworkSweep, screenshot, captureRam, contentExtraction, licenseGate, indexExporter,
            carveUnallocated, store, caseNumber, recoverFileVaultSnapshots, carveWholeDisk, templateId,
            externalIp, noiseClassifier, staleBefore, reportFactCap, hashAll, keepServicingArtifacts, allFilesystemRecords, includeSystemDeletions, allContainerLogs, allEventIds, allLogRecords, reverseDns, hashScopeRoots, contentScopeRoots, deletedScopeRoots, hideUnknownLocationDeleted, recoverMemorySwapFiles, skipControl, scanStartedAt, maxParallelModules, rotationalMediaProbe, carvePreflight, displayTimeZone, saveCaseDatabase, workerThreads, device, evidenceSource, iosBackupPassword, walletPasswords, ocr, phoneCategories, pdfRenderer, volumeRule, hashCollectedFiles, namedFileHasher, scanMemoryKeys, ocrScreenshots, findRetention);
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
        // Gateway #15 amendment W8 (docs/decisions/filesystem-system-artifacts-page-hibernation-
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
        // Candidate wallet passwords the operator supplied (memory only, never logged). Null/empty = none.
        IReadOnlyList<string>? walletPasswords = null,
        bool ocr = true,
        // Phone data categories to collect (PhoneDataCategories ids). Null = all.
        IReadOnlySet<string>? phoneCategories = null,
        // Gateway #16 §A.1: the PDF page renderer (lives in Modules). Null = PDF hits keep the snippet card.
        PdfPageRenderDelegate? pdfRenderer = null,
        // The selected-volume rule (MountBoundary, in Modules) for hit previews. Null = no hit path is opened for a preview (fails closed).
        TargetVolumeRuleDelegate? volumeRule = null,
        // Hash Collected Files: read every file the final results name (plus each artifact store) once, MD5 + SHA-256. Off here so in-process callers opt in; the CLI and GUI pass the operator's choice.
        bool hashCollectedFiles = false,
        NamedFileHashDelegate? namedFileHasher = null,
        bool scanMemoryKeys = false,
        bool ocrScreenshots = false,
        FindRetentionDelegate? findRetention = null)
    {
        ArgumentNullException.ThrowIfNull(modules);
        ArgumentNullException.ThrowIfNull(analyzers);

        var targetKind = device?.Kind ?? TargetKind.Computer;
        if (modules.FirstOrDefault(m => m.TargetKind != targetKind) is { } mismatched)
            throw new ArgumentException(
                $"Module '{mismatched.Id}' reads a {mismatched.TargetKind}, but this scan's target is a {targetKind}. " +
                "Phone scans run phone modules only; computer scans run computer modules only.", nameof(modules));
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

        // Q7 FAIL-CLOSED (docs/decisions/licensing.md §7 M2): a missing gate is NOT "no enforcement" —
        // it is a refusal. A field caller that forgets the argument must run NOTHING, never everything
        // unlicensed. No shipped assembly holds an "allow everything" gate; the tests carry their own.
        if (licenseGate is null)
            throw new InvalidOperationException(
                "A license check is required. Pass a verified license gate. A missing gate blocks the scan and no module runs.");

        // Second site to the CLI's own launch-time refusal: an invalid gate is a hard stop before
        // ScanRunner ever creates --output, so there is no path where an invalid-gate scan proceeds.
        if (licenseGate.Decision is { IsValid: false })
            throw new InvalidOperationException(
                $"License check failed ({licenseGate.Decision.Status}: {licenseGate.Decision.FailureReason}). " +
                "No module runs under an invalid license.");

        // An output root that is or contains a user area would blind the self-exclusion and write into the evidence.
        if (RunIdentity.RefuseOutput(output) is { } outputRefusal)
            throw new InvalidOperationException($"--output refused: {outputRefusal}. Choose a dedicated folder on the evidence drive.");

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
            $"Reports are saved to '{output}'. The scan writes only here and to the tool medium's own state files. The target is read-only.");
        footprint.Record(FootprintKind.Other, "scan",
            $"Report display time zone: '{DisplayTimeZone.Describe(zone)}' " +
            (systemZone is null ? "(chosen by the operator). "
                : systemZone.Resolved ? $"(the system time zone of this machine, used as the default; resolved from {systemZone.Detail}). "
                : $"(no zone was chosen and the system zone {systemZone.Detail}; the machine's zone is not recorded as UTC). ") +
            "Display only: report.html shows times in this zone with a switch to UTC. Every timestamp in " +
            "facts.json, the case database and any export stays in the collected UTC value. Zone offsets come from " +
            "data embedded in the program, so no host zone file was opened to resolve them.");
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
                $"This report was made by build {BuildInfo.ToolVersion}, but the installed version is {installedVersion}. The tool " +
                $"medium's '{ToolMedium.PointerFileName}' pointer names {installedVersion} as the installed version. " +
                "This happens when the program is started from its versions folder directly, or when the pointer " +
                "changed after the scan started. Validation is per version, so build " + BuildInfo.ToolVersion +
                " produced these results.");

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
                    $"Case folder '{CaseNumber.ToFolderName(caseNumber)}' already held a scan's output. " +
                    $"This scan was written to the sub-folder '{runStamp}'. The earlier report.html and facts.json were not changed.");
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
            $"Temporary working copies are kept in '{scratchRoot}' and deleted when the scan ends. They are locked database copies, wallet log copies, decoded attachments, " +
            "rasterised PDF pages, compiled YARA rules and the YARA scan list) are written here inside --output, " +
            "not to the host's temporary folder. If --output points at the target, these copies land on the target like the report does. " +
            "The content-search index is built in memory and is never written here in clear text. " +
            "Tesseract and YARA run with TMP, TEMP and TMPDIR set to this folder; whether each tool build honours them is not verified. " +
            "The folder is deleted when the scan ends, whether it completes, fails or is cancelled. A failed deletion is recorded in this log. " +
            "Deleted files are not wiped and can remain recoverable from the output media, so handle the output media as evidence. " +
            "If the scan is killed or loses power, the folder stays; delete it manually.");

        // One sidecar base for both phases: the collector's MAG24 size prefilter and the
        // analyzer's list/hashset/rule loading must read the SAME tool-media tree, or a hashset
        // could gate hashing in one place and be invisible in the other.
        var sidecar = SidecarBase.Resolve(sidecarBaseDirectory);
        // Hash the sidecar's reference sets now, on the tool drive, while collection reads the target.
        var sidecarDigests = SidecarDigests.StartFor(sidecar, includeKnownGood: labMode); // Live never loads known-good
        if (sidecarBaseDirectory is null && !string.Equals(sidecar, AppContext.BaseDirectory, StringComparison.Ordinal))
            footprint.Record(FootprintKind.Other, "scan",
                $"Reference data is read from '{sidecar}'. No reference-data folders were beside the program " +
                $"('{AppContext.BaseDirectory}'), so the nearest enclosing 'sidecar' folder was used. " +
                "Use --sidecar to name one.");

        // Gateway #17 (docs/decisions/gui-live-scan-facts-grid.md §5.2 item 2): a caller MAY hand in its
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
                : (Rotational: null, Detail: "not checked: both caps were given by the operator");
            var parallel = ResolveParallelCap(maxParallelModules, media.Rotational, media.Detail);
            var workers = ResolveWorkers(workerThreads, media.Rotational, media.Detail);
            int? workerCap = workerThreads is null ? null : workers.Cap;
            footprint.Record(FootprintKind.Other, "scan",
                $"Worker threads: {workers.Reason}. File hashing, YARA scanning and $MFT deleted-file hashing use up to this many threads " +
                "inside one module. Content extraction, file categories, journald, unified logs, Authenticode, $MFT record parsing and pattern matching " +
                "scale with the core count and are capped at this number only when --workers is given. The number of worker threads does not change what a module collects.");
            footprint.Record(FootprintKind.Other, "scan",
                $"Parallel modules: {parallel.Reason}. Up to this many modules run at the same time. " +
                "Two whole-volume walks never overlap, two bulk writers to the output folder never overlap, and a " +
                "RAM capture, when requested, runs first and alone. --parallel-modules 1 runs the rest one at a time in registry order, with no analyser work beside them.");
            if (parallel.Cap > 1)
                footprint.Record(FootprintKind.Other, "scan",
                    "Live system tables and parallel modules: the process, network connection and open-file tables " +
                    "(crossplatform.liveioc and other live-state modules) can list this program's own child processes, such as " +
                    "system_profiler, diskutil, lsof, vmmap and netsh, started by other modules at the same time. They were running on the host at that moment. " +
                    "Every such process is recorded with its PID in the Scan Activity Log, so a PID match identifies it. " +
                    "Use --parallel-modules 1 to collect the live tables with no other module running.");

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
                            $"{analyzer.DisplayName} analysis could not start its early work ({ex.GetType().Name}: {ex.Message}). It will do that work during analysis instead.");
                    }
                }
                if (analysisMemo.Values.Any(v => v.IsValueCreated && v.Value is Task))
                    footprint.Record(FootprintKind.Other, "scan",
                        $"YARA rule compiling began early, beside the other modules. The 'yr' child process started at {startedAt:O} " +
                        (volatileModules > 0 ? $"after the RAM capture ({volatileModules} module{(volatileModules == 1 ? "" : "s")}) finished " : "with no RAM capture in this scan ") +
                        "and overlaps the remaining modules (its PID is in the YARA entries). It never runs beside a RAM capture or at --parallel-modules 1.");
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
                ActiveNetworkSweepOptIn = activeNetworkSweep,
                ReverseDnsOptIn = reverseDns,
                ExternalIpOptIn = externalIp,
                ScreenshotOptIn = screenshot,
                CaptureRamOptIn = captureRam,
                ScanMemoryKeysOptIn = captureRam && (scanMemoryKeys || labMode),
                OcrScreenshotsOptIn = ocrScreenshots,
                ContentExtractionEnabled = contentExtraction,
                OcrEnabled = ocr,
                // Whole-disk carving turns carving on by itself; --no-carve vetoes both upstream.
                CarveUnallocatedOptIn = carveUnallocated || carveWholeDisk,
                CarveWholeDisk = carveWholeDisk,
                HashAllOptIn = hashAll,
                HashCollectedFilesOptIn = hashCollectedFiles,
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
                WalletPasswords = walletPasswords ?? Array.Empty<string>(),
                PhoneCategories = phoneCategories,
            };

            progress.SetPhase("Initialisation");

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
                    $"{module.DisplayName} module was skipped because another selected module covers it. '{module.SupersededBy}' was also selected and collects everything it does. " +
                    "Running both would list every artifact twice. Nothing is missing. " +
                    $"Run '{module.Id}' on its own to collect it separately.");
            var selectedModules = modules;
            modules = modules.Except(superseded).ToList();

            var ran = await RunCollectorsAsync(
                modules, context, factStore, progress, footprint, licenseGate, skipControl, parallel.Cap, cancellationToken, StartAnalyzerPrep);
            // Gateway #29 seam: post-volatile stages (RAM key scan) ran beside the siblings; they finish before analysis reads the store.
            while (context.Continuations.TryDequeue(out var stage))
            {
                progress.SetPhase(stage.DisplayName + ": finishing memory scan");
                try { factStore.AddRange(await stage.Work); }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                catch (Exception ex)
                {
                    footprint.Record(FootprintKind.Other, stage.ModuleId,
                        $"{stage.DisplayName}: the memory key and pattern scan stopped after an error and produced no artifacts ({ex.GetType().Name}). The memory image itself is unaffected.");
                }
            }
            // Every selected collector is credited, in selected order — superseded ones say which module covered them.
            var ranById = ran.DistinctBy(r => r.Id).ToDictionary(r => r.Id, StringComparer.Ordinal);
            var modulesRun = selectedModules.DistinctBy(m => m.Id).Select(m => ranById.TryGetValue(m.Id, out var r) ? r
                : new ModuleRun(m.Id, m.DisplayName, ModuleRun.NotRunPrefix +
                    $"included in {selectedModules.FirstOrDefault(s => s.Id == m.SupersededBy)?.DisplayName ?? m.SupersededBy}.",
                    NotRun: true)).ToList();

            var failedAnalyzers = new List<ModuleRun>();
            // Facts land in the store in completion order; restore registry order so output never depends on timing.
            var moduleOrder = modules.Select(m => m.Id).Concat(analyzers.Select(a => a.Id)).ToList();

            // The ONE full materialisation of the store this run makes; analyzer findings are appended below in store order.
            var stageClock = System.Diagnostics.Stopwatch.StartNew();
            var collectedFacts = factStore.All(workerCap ?? -1);
            footprint.Record(FootprintKind.Other, "scan",
                $"Analysis started with {collectedFacts.Count:N0} artifacts, read from the temporary store in {stageClock.Elapsed.TotalSeconds:F1} s.");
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
                    $"Analysis reads its reference lists from '{sidecar}' (keywords, keywords-regex, hashsets, yara and yara-rules are read from here, never from the target or the network).");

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
                            $"{analyzer.DisplayName} analysis finished in {analyzerClock.Elapsed.TotalSeconds:F1} s with {findings.Count:N0} finding{(findings.Count == 1 ? "" : "s")}.");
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
                            $"{analyzer.DisplayName} analysis stopped after an error and did not run for the rest of this scan ({ex.GetType().Name}: {ex.Message}). " +
                            "Artifacts already collected are unaffected and the report is still generated.");
                        failedAnalyzers.Add(new ModuleRun(analyzer.Id, analyzer.DisplayName, $"Analyser failed and did not run ({ex.GetType().Name}).", IsAnalyzer: true));   // not credited in ModulesRun; the coverage statements read it
                    }
                }

                // Release the analyzers' ordered copy and the scan memo. The Fact objects themselves are shared with
                // the output snapshot below (never materialised twice); this local lives across an await, so it is
                // a state-machine field that stays rooted until RunAsync completes unless nulled here.
                analysisContext = null;
                await DrainMemoTasksAsync(analysisMemo!);
                // The memo's disposables (the loaded hashsets) stay alive until Hash Collected Files has matched its late digests.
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
                PrivilegeLevel: Environment.IsPrivilegedProcess ? (HostOsDetector.Current == HostOs.Windows ? "Administrator" : "root") : "Standard user",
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
                $"{allFacts.Count:N0} artifacts and findings prepared for the report in {stageClock.Elapsed.TotalSeconds:F1} s.");

            // L2: the content-index export (Gateway #10) runs after the noise drop below, from THIS pre-classification snapshot minus the carve rows whose
            // bodies the drop removed, so index.db never lists a carved body that is no longer in carved/.
            var indexSnapshot = allFacts;

            // The evidence this report describes, enriched from the phone's own Device fact (model, OS) when a phone was read.
            metadata = metadata with
            {
                EvidenceSource = (evidenceSource ?? (device is null ? EvidenceSource.ForComputer(labMode) : EvidenceSource.ForDevice(device)))
                    .EnrichFrom(allFacts),
            };

            // Gateway #16 (docs/decisions/critical-hits-thumbnails.md §5 Option B, §6.1): the Critical Hits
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
            RecordStageTime(footprint, "Match preview pass", allFacts.Count, stageClock);

            // Gateway #19 §4 Option C, layer 2 — noise CLASSIFICATION. Deliberately here and not as an
            // IAnalyzerModule: analyzers emit new facts and never mutate existing ones, and this has to
            // tag the facts already collected. It only ever ADDS two fields; nothing is dropped, and
            // facts.json below is still written from this same complete list.
            stageClock.Restart();
            allFacts = noiseClassifier is null
                ? allFacts
                : noiseClassifier(allFacts, context.HostOs, staleBefore, sidecar, footprint, context.WorkerCap ?? -1, failedAnalyzers.Count == 0 ? modulesRun : modulesRun.Concat(failedAnalyzers).ToList(), runIdentity);
            if (noiseClassifier is not null)
                RecordStageTime(footprint, "System-activity classification", allFacts.Count, stageClock);

            // Content-extraction triage BY OUTCOME (user-locked): drop extracted files that produced
            // no hit AND live in a dependency/build tree, and shorten the stored body of no-hit
            // structured/config files. Runs HERE, after the analyzer, because "did this file yield
            // anything?" is only answerable once matching has happened — and the collector is
            // forbidden from making that judgement (§0.1). Never an extension filter: see the class
            // doc for why refusing to open .json/.txt would be the wrong fix twice over.
            stageClock.Restart();
            if (ContentSignalStage.MatchingRan(modulesRun))
                allFacts = ContentSignalStage.Apply(allFacts, footprint);
            RecordStageTime(footprint, "Content extraction outcome check", allFacts.Count, stageClock);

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
            RecordStageTime(footprint, "Exclusion of system activity, artifacts kept", allFacts.Count, stageClock);
            stageClock.Restart();
            allFacts = ThumbnailStage.AttachRecovered(allFacts, footprint, output, context.CapWorkers(Environment.ProcessorCount), cancellationToken, pdfRenderer, sidecar);
            RecordStageTime(footprint, "Recovered file previews", allFacts.Count, stageClock);

            // Keep-only-files-with-a-find (Gateway Review 30): after analysis, copy out the files and phone copies whose rows fed a Keys and Secrets item or an operator list hit.
            if (findRetention is not null)
            {
                stageClock.Restart();
                try
                {
                    allFacts = findRetention(allFacts, new FindRetentionRequest(output, target, device is not null, context, footprint, volumeRule?.Invoke(target, context.HostOs), cancellationToken)).ToList();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    footprint.Record(FootprintKind.Other, "scan", $"Copies of files with keys, secrets or keyword matches could not be kept ({ex.GetType().Name}: {ex.Message}); no copy was made and any phone copy was left to the scratch purge.");
                }
                RecordStageTime(footprint, "Keeping files with a find", allFacts.Count, stageClock);
            }

            // Hash Collected Files: after the noise drop, so only files the final results name are read. Never part of a phone scan.
            IReadOnlyList<StoreHash>? collectedStores = null;
            if (hashCollectedFiles && namedFileHasher is not null && device is null)
            {
                progress.SetPhase("Hashing Collected Files");
                stageClock.Restart();
                var droppedAsNoise = indexSnapshot.Count - allFacts.Count;
                var hashed = namedFileHasher(allFacts, HashExport.ExistingDigest, context, analysisMemo, cancellationToken);
                collectedStores = hashed.Stores;
                var stampedFacts = hashed.Facts;
                if (hashed.Findings.Count > 0)
                {
                    var findings = ThumbnailStage.Attach(hashed.Findings, footprint, output, context.CapWorkers(Environment.ProcessorCount), cancellationToken, pdfRenderer, sidecar,
                        volumeRule?.Invoke(target, context.HostOs));
                    stampedFacts = OrderByModule(stampedFacts.Concat(findings).ToList(), moduleOrder);
                    progress.ReportHits(findings.Count);
                }
                allFacts = stampedFacts;
                footprint.Record(FootprintKind.Other, "scan",
                    $"Hash Collected Files: {Math.Max(droppedAsNoise, 0):N0} artifacts excluded as system activity were not hashed. " +
                    "The search index (index.db), when exported, is built before this pass and carries no file digests.");
                RecordStageTime(footprint, "Hash Collected Files", allFacts.Count, stageClock);
                scanEnd = DateTimeOffset.UtcNow;
                metadata = metadata with { ScanEndUtc = scanEnd };
            }
            else if (hashCollectedFiles)
                footprint.Record(FootprintKind.Other, "scan", device is not null
                    ? "Hash Collected Files was requested but not run: a phone scan reads the device, not files on this computer."
                    : "Hash Collected Files was requested but not run: no hashing component was supplied.");
            if (analysisMemo is not null)
                foreach (var shared in analysisMemo.Values)
                    if (shared.IsValueCreated && shared.Value is IDisposable disposable)
                        disposable.Dispose();

            var indexFacts = removedBodies.Count == 0
                ? indexSnapshot
                : indexSnapshot.Where(f => !(f.ModuleId == "crossplatform.carving" && f.SubArtifact.StartsWith("Recovered ", StringComparison.Ordinal)
                                             && f.Fields.TryGetValue("relative_path", out var rp) && rp is not null && removedBodies.Contains(rp))).ToList();
            // Gateway #10 content-index export (docs/decisions/content-search-index.md §6). Runs BEFORE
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
                        "The search index was not exported because Lab Mode is off. It was requested, but no index.db was written; the search index is a Lab Mode feature.");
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
            RecordStageTime(footprint, $"facts.json write ({factsWrite.Bytes:N0} bytes, SHA-256 taken while writing)", allFacts.Count, stageClock);
            footprint.Record(FootprintKind.Other, "report",
                "Output size by module and artifact type, largest first: " +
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
                    $"The facts.json fingerprint was computed while the file was written. SHA-256 {factsSha} covers {factsWrite.Bytes:N0} bytes. " +
                    $"The hashed byte count equals the closed file's length ({factsLength:N0}). " +
                    "The file was not read back. `shasum -a 256 facts.json` reproduces this value.");
            }
            else
            {
                factsSha = await TryHashFileAsync(factsPath, footprint, cancellationToken);
                footprint.Record(FootprintKind.Other, "report",
                    $"facts.json was read back and hashed again. The hash taken while writing was rejected: {factsWrite.Bytes:N0} bytes were hashed but the closed file is " +
                    $"{factsLength:N0} bytes. The file was read back and hashed again. The recorded SHA-256 ({factsSha ?? "none; the read-back failed"}) " +
                    "covers the saved file.");
            }
            RecordStageTime(footprint, "facts.json hash check", allFacts.Count, stageClock);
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
                    "Case database not exported (declined by the operator). No case.sqlite was written. facts.json is the complete record.");
            }

            // hashes/<module>.csv from the same final list as facts.json; before footprint.json and the manifest, so both cover it.
            stageClock.Restart();
            try
            {
                var hashOutcome = HashExport.Write(output, allFacts, cancellationToken, collectedStores);
                RecordStageTime(footprint, $"Per-module hash export ({HashExport.FolderName}/, {hashOutcome.RowsByModule.Values.Sum():N0} rows)", allFacts.Count, stageClock);
                footprint.Record(FootprintKind.Other, "report", HashExport.Describe(hashOutcome));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                footprint.Record(FootprintKind.Other, "report",
                    $"The hash export could not be completed ({HashExport.FolderName}/: {ex.GetType().Name}: {ex.Message}). The scan tried to delete the CSV files it had created so a partial set is not taken as complete. " +
                    "Any file left in that folder is incomplete. The scan continued, and facts.json still holds every digest.");
            }

            // Gateway #19 layer 3 — the exhibit's volume budget. Applied AFTER facts.json is on disk.
            stageClock.Restart();
            var (reportFacts, truncations) = ReportBudget.Apply(allFacts, reportFactCap);
            var overflow = ReportBudget.Overflow(allFacts, reportFacts);
            RecordStageTime(footprint, "Report size limit, artifacts carried into report.html", reportFacts.Count, stageClock);
            footprint.Record(FootprintKind.Other, "report",
                ReportBudget.DescribeForFootprint(truncations, reportFactCap, allFacts.Count, overflow.Count));
            // The inline subset of the hit previews: report.html's copy only, capped and most severe first.
            stageClock.Restart();
            footprint.Record(FootprintKind.Other, ThumbnailStage.ModuleId, ReportBudget.InlineThumbnails(reportFacts, output));
            RecordStageTime(footprint, "Match preview inlining", reportFacts.Count, stageClock);

            PurgeScratch(scratchRoot, footprint);
            footprint.Record(FootprintKind.Other, "report",
                $"The hash list {HashManifestFileName} is written last, after footprint.json and report.html. It lists the SHA-256 of every regular file " +
                $"in this output folder except itself, one sha256sum line each, sorted by path (verify with `shasum -a 256 -c " +
                $"{HashManifestFileName}` from inside the folder). A file that cannot be hashed is listed as an UNREADABLE line with " +
                "the reason. Links, special files and '.forensight-snapshot-mount-*' folders are not entered. " +
                (HostFileStat.Device(output) is null
                    ? "The device check that keeps it off other mounted devices was unavailable on this host, so a " +
                      "device mounted inside this folder would be read like any other folder. "
                    : "Folders on another mounted device are not entered. ") +
                "Files hashed while being written (facts.json, carved files, RAM images and page or hibernation exports with a matching size) are listed from that digest and not read again. " +
                "This file is written after this log, so its own result cannot be recorded here. If it is missing, the scan could not write it.");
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

            var payload = new ReportPayload(metadata, reportFacts, reportFootprint, truncations, overflow);
            var reportPath = Path.Combine(output, "report.html");
            await ReportGenerator.WriteAsync(output, payload, cancellationToken);

            // Last write of the run. A failure here never fails the scan or rewrites footprint.json: the report is already complete.
            string? manifestError = null;
            try
            {
                // report.html is complete at this point; the phase says so, because hashing a phone backup (246k files) takes minutes.
                progress.SetPhase("Hashing the case folder into SHA256SUMS.txt (report.html is ready)");
                await WriteHashManifestAsync(output, KnownDigests(allFacts, output, factsSha, factsLength), workers.Cap, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                manifestError = $"{HashManifestFileName} was not written ({ex.GetType().Name}: {ex.Message})";
                // A partial manifest would verify a subset as if it were the whole folder, so it is removed.
                var partial = Path.Combine(output, HashManifestFileName);
                try
                {
                    if (File.Exists(partial))
                        File.Delete(partial);
                }
                catch (Exception deleteEx) when (deleteEx is IOException or UnauthorizedAccessException)
                {
                    manifestError += $"; the partial {HashManifestFileName} could not be removed ({deleteEx.GetType().Name}: {deleteEx.Message}). Do not rely on it";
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
                    "The scan ended early and the partial Scan Activity Log could not be saved. This scan has no saved activity record. " +
                    "Side effects already caused on the target, including any network traffic, are not recorded.", ex, writeEx);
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
                $"The temporary working folder '{scratchRoot}' could not be deleted at the end of the scan ({ex.GetType().Name}: {ex.Message}). " +
                "It is inside --output and may hold working copies of target data (database copies, decoded attachments, rasterised pages). " +
                "Delete it manually before the output media leaves custody.");
        }
    }

    /// <summary>Collectors allowed at once when nothing says otherwise (docs/manual/13-architecture.md §13.7a).</summary>
    public const int DefaultParallelModules = 4;

    /// <summary>Runs the media probe once. No probe, or a throwing one, is an undetectable media type.</summary>
    internal static async Task<(bool? Rotational, string Detail)> ProbeMediaAsync(
        RotationalMediaProbe? probe, string target, FootprintLog footprint, CancellationToken cancellationToken)
    {
        if (probe is null)
            return (null, "no media probe supplied");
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

    /// <summary>The collection phase (docs/manual/13-architecture.md §13.7a). VolatileFirst modules run first and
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

        // Q8 REDUNDANT re-verification at module dispatch (docs/decisions/licensing.md §7 Q8): not the launch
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
                $"{module.DisplayName} module did not run: the license does not cover it. This was checked again before it started ('{module.Id}'). Its artifacts are not in this report.");
            // Credited so the report still names it, with the reason it never ran.
            slots[index] = new(module.Id, module.DisplayName, ModuleRun.NotRunPrefix + "not covered by the current license.", NotRun: true);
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
                    $"{module.DisplayName} module started" +
                    (others.Count > 0 ? $" while these were also running: {string.Join(", ", others)}." : " with no other module running.") +
                    $" Exact start time: {DateTimeOffset.UtcNow:O}.");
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
                    $"{modules[index].DisplayName} module finished. Exact end time: {DateTimeOffset.UtcNow:O}.");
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
                    $"{module.DisplayName} module finished with no artifacts. An empty result and a module " +
                    "that could not read its data look the same. The module's own entries above state which paths " +
                    "were tried and whether each was absent, denied or empty.");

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
                $"{module.DisplayName} module was stopped by the operator. It was running when stopped at {skippedAt:O}. " +
                $"{published:N0} artifacts collected before the stop are in this report. The scan continued with the remaining modules. " +
                "Anything the module had not reached is not in this report or facts.json.");
            return new(module.Id, module.DisplayName,
                $"Stopped by operator at {skippedAt:O}; {published:N0} artifacts collected before the stop are in this report.");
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
                $"{module.DisplayName} module stopped after an error and did not run for the rest of this scan ({ex.GetType().Name}: {ex.Message}). " +
                "Other modules are unaffected and the report is still generated. " +
                (published > 0
                    ? $"{published:N0} artifacts it had already collected are in this report, marked incomplete. Anything it had not reached is missing."
                    : "It had collected nothing."));
            return new(module.Id, module.DisplayName,
                $"Completed with errors: {ex.GetType().Name}: {ex.Message}. " +
                (published > 0
                    ? $"{published:N0} artifacts collected before the error are in this report. Anything not reached is missing from this report and facts.json."
                    : "Nothing was collected. The empty section is a result of the error."));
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
        const string where = "These traces land on the machine this process RUNS on. When that machine is the evidence (a live on-scene scan), they are on the evidence. " +
                             "When the target is an attached volume, they are on the examiner's workstation.";
        var detail = HostOsDetector.Current == HostOs.Windows
            ? "Running this program leaves traces on the machine it runs on. Windows records that a program ran; the program does not write them, and they cannot be prevented without changing the target. " +
              "A change-journal check of a full scan on Windows 11 found: 'Windows\\Prefetch\\TRIAGE.EXE-<hash>.pf' created or updated, and the executed file recorded in " +
              "'Amcache.hve' (with its SHA-1) and in the AppCompat Shimcache at its real path. The license check's own PowerShell child process adds the entries listed under the 'licensing' module below. " +
              "The same check found no write outside the report output folder by any module. " + where
            : HostOsDetector.Current == HostOs.Linux
            ? "Running this program leaves traces on the machine it runs on. The operating system records that a program ran with elevated privilege; the program does not write them, and they cannot be prevented without changing the target. " +
              "A whole-filesystem check of a full elevated scan on Ubuntu 26.04 (aarch64, sudo-rs) found only the host's own logs recording the session: " +
              "'sudo' writes the full command line (COMMAND=/path/to/triage scan ...) and a 'pam_unix(sudo:session): session opened for user root' pair into '/var/log/auth.log' and journald, " +
              "and systemd records a 'session-N.scope' start and stop with CPU and peak memory in '/var/log/syslog' and journald. No module wrote outside the report output folder. " +
              "The license rollback marker ('.forensight-hwm') is written beside the license file on the tool media, never on the target. " +
              "The launch method changes these entries: a root shell, 'systemd-run' or 'pkexec' produces different records than 'sudo'. " +
              "Target files are read with O_NOATIME (file bodies, browser and other database copies, and document reads), so reading a file does not advance its access time on any mount; where the kernel refuses that flag (a file the process does not own, without CAP_FOWNER) the read falls back to a normal open, and the module states how many reads did. Raw block devices are read directly, which touches no file access time, and /proc and /sys are read as normal files. Listing a directory is not covered by that flag. " + where
            : HostOsDetector.Current == HostOs.MacOS
            ? "Running this program leaves traces on the machine it runs on. macOS records that a program ran; the program does not write them, and they cannot be prevented without changing the target. " +
              "A before-and-after check of a full '-m all' scan on macOS (Darwin 25.x, Apple Silicon) found the unified log records this process by name: one full scan produced 717 entries for process 'triage', " +
              "each with process name, PID, thread ID and timestamp, written through 'libsystem_info.dylib' while resolving user and group identities. " +
              "They stay in the unified-log ring buffer under '/var/db/diagnostics' and can be read with: log show --predicate 'process == \"forensight\"'. " +
              "Every child process the scan starts (system_profiler, ioreg, diskutil, ps, lsof, arp, networksetup, socketfilterfw, dscl, last, mount, fdesetup, df, each listed below) is recorded the same way under its own name. " +
              "The check found no filesystem write outside the report output folder by any module: files changed during the scan, minus files changed in an equal period with no scan, contained nothing named 'triage' or 'forensight' and nothing from a module. " +
              "The license rollback marker ('.forensight-hwm') is written beside the license file on the tool media, never on the target. " +
              "'com.apple.LaunchServices.QuarantineEventsV2' was not changed because this binary was built locally. A copy that arrives with a download quarantine attribute adds a Gatekeeper record on first launch, so copy the program on physical media if that record matters. " +
              "Not verified (the check ran unprivileged): '/private/var/db/analyticsd/', '/private/var/db/SystemPolicyConfiguration/' (Gatekeeper), '/private/var/log/', and the Data volume's '.Spotlight-V100' and '.fseventsd' stores. " +
              "FSEvents on the volume holding the output folder records the report files being written. These five locations are not verified, so none is stated to be clean. " + where
            : $"Running this program leaves traces on the machine it runs on. These have been checked on Windows, macOS and Linux only; no check has been run on {HostOsDetector.Current}, so none are listed for this host. " +
              "The absence of a list is a gap in verification and is not a claim that running the program on this OS leaves no trace.";

        footprint.Record(FootprintKind.Other, "scan",
            detail + $" Target: '{target}'.");
    }

    /// <summary>
    /// Write facts.json one fact at a time, as JSON Lines — one compact <see cref="Fact"/> object per
    /// line, no enclosing array. Same content and same completeness guarantee the array form carried;
    /// only the wrapper changed, so `wc -l`, `grep`, `jq -c` and every streaming parser work on a
    /// 1.18 GB record without loading it whole. It takes an IEnumerable,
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
        footprint.Record(FootprintKind.Other, "scan", $"{stage}: {facts:N0} artifacts in {clock.Elapsed.TotalSeconds:F1} s.");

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
                $"Could not fingerprint {Path.GetFileName(path)} ({ex.GetType().Name}). The printed summary will cite the complete record without a SHA-256. The file is unaffected.");
            return null;
        }
    }

    /// <summary>Exports case.sqlite and discloses the outcome; returns its size, or null when not written. Never throws (cancellation aside).</summary>
    internal static long? TryExportCaseDatabase(string dbPath, IReadOnlyList<Fact> facts, FootprintLog footprint, EvidenceSource? evidenceSource = null)
    {
        if (File.Exists(dbPath))
        {
            footprint.Record(FootprintKind.Other, "report",
                $"Case database was not saved: '{dbPath}' already exists and was left unchanged. facts.json is the complete record.");
            return null;
        }
        try
        {
            var bytes = EphemeralFactStore.ExportCaseDatabase(dbPath, facts, evidenceSource);
            footprint.Record(FootprintKind.Other, "report",
                $"Case database saved to the report folder: '{dbPath}' ({bytes:N0} bytes, {facts.Count:N0} rows in table 'facts', the same artifacts as facts.json after system activity was excluded). " +
                "It is a SQLite copy of the final list, written only to the report output folder and never to the target. " +
                $"The temporary store used during the scan was discarded at the end. Its SHA-256 is listed in {HashManifestFileName}.");
            return bytes;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // This run created the file, so a partial one is removed; a failed removal is disclosed too.
            var cleanup = "the partial file was removed";
            try { File.Delete(dbPath); }
            catch (Exception deleteEx) when (deleteEx is IOException or UnauthorizedAccessException)
            {
                cleanup = $"the partial file could not be removed ({deleteEx.GetType().Name}: {deleteEx.Message}); treat '{dbPath}' as incomplete";
            }
            footprint.Record(FootprintKind.Other, "report",
                $"Case database could not be saved ({ex.GetType().Name}: {ex.Message}); {cleanup}. The scan continued. facts.json and report.html are unaffected, and facts.json is the complete record.");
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
            ? $"The scan was stopped before it finished. The operator stopped it during '{phase}' " +
              $"at {DateTimeOffset.UtcNow:u}."
            : $"The scan failed before it finished. It failed during '{phase}' at " +
              $"{DateTimeOffset.UtcNow:u} ({ex.GetType().Name}: {ex.Message}).";

        var facts = File.Exists(Path.Combine(output, "facts.json")) ? "present" : "not written";
        var report = File.Exists(Path.Combine(output, "report.html")) ? "present" : "not written";

        return cause +
            " This Scan Activity Log is partial. It holds every side effect recorded up to that moment and nothing after it. " +
            "Modules that had not started or finished added nothing, so a missing entry does not show that no such action occurred. " +
            $"Output folder at termination: facts.json {facts}, report.html {report}. " +
            "An incomplete scan produces no finished report, and any facts.json present was written by an earlier stage.";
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
                $"System-noise drop: {rescued:N0} classified artifact{(rescued == 1 ? "" : "s")} kept because an analyser scored a finding of Medium or above " +
                "against the same path. A row with no resolved path cannot be kept this way. " +
                "A row from bundled vendor software is not kept even when a finding names it, because a match inside a vendor folder is outside the scope of user-file findings. " +
                "Folders a user can write to, such as AppData, temporary folders and third-party app folders, are kept normally.");

        if (rescuedByKey > 0)
            footprint.Record(FootprintKind.Other, "report",
                $"System-noise drop: {rescuedByKey:N0} of those kept artifacts were matched by process name, not by path or hash. " +
                "A phone indicator match names the process row it came from, and that row has no file path.");

        if (cited > 0)
            footprint.Record(FootprintKind.Other, "report",
                $"System-noise drop: {cited:N0} classified artifact{(cited == 1 ? "" : "s")} kept because a correlated finding cites " +
                "them. A cited artifact is always kept. Artifacts excluded from correlation (outside --since, vendor software, merged into a carved file) are never cited.");

        if (dropped.Count == 0)
            return kept;

        footprint.Record(FootprintKind.Other, "report",
            $"System-noise drop: {dropped.Values.Sum():N0} fact{(dropped.Values.Sum() == 1 ? "" : "s")} excluded as system activity; not in facts.json or the report. " +
            "Findings are never excluded. An artifact is kept when a finding of Medium or above names the same path. " +
            "Artifacts with no resolved path cannot be kept this way. By artifact type: " +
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
            $"{removedList.Count:N0} recovered files were removed with their system-file rows (files in <output>/carved that no remaining artifact references; " +
            "the target was not touched)." +
            (perFormat.Count > 0 ? " Removed by format: " + string.Join("; ", perFormat.Select(kv => $"{kv.Key} {kv.Value:N0}")) +
                                   ". The per-format counts above include these; subtract them to match facts.json and carved/." : "") +
            (stillReferenced > 0 ? $" {stillReferenced:N0} excluded rows shared a file with a remaining row, so the file was kept." : "") +
            (missing > 0 ? $" {missing:N0} files were already absent." : "") +
            (refused > 0 ? $" {refused:N0} file paths were not deleted because they were outside carved/, a link or unreadable." : "") +
            (removedList.Count > 0 ? " Removed: " + string.Join("; ", removedList.Take(500)) + (removedList.Count > 500 ? $"; …+{removedList.Count - 500:N0} more" : "") + "." : ""));
        return removedRel;
    }
}
