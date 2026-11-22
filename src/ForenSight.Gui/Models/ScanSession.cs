using ForenSight.Core;

namespace ForenSight.Gui.Models;

/// <summary>
/// Plain data bag carrying the operator's choices across wizard steps. Not observable itself
/// — each step's ViewModel owns the bindable state for its own screen and copies the final
/// choice in here when the operator moves on, so <see cref="LiveScanViewModel"/> has
/// everything it needs to call <see cref="ScanRunner.RunAsync"/> without reaching back into
/// sibling ViewModels.
/// </summary>
public sealed class ScanSession
{
    /// <summary>Where the licence lives: the ForenSight folder on a drive, or — for an Applications / local
    /// install with no bundle around it — ~/ForenSight, never the Applications folder itself.</summary>
    public static readonly string LicenseHome = ToolBundle.Found
        ? ToolBundle.Root
        : System.IO.Path.Combine(OperatorPaths.Home, "ForenSight");

    /// <summary>The canonical licence name in <see cref="LicenseHome"/> — what the operator manual and
    /// the Licensing tab's own notice tell people to use.</summary>
    public static readonly string CanonicalLicensePath = System.IO.Path.Combine(LicenseHome, "license.forensight");

    /// <summary>
    /// The licence file to check when the operator has not browsed to one: the canonical name if it
    /// is there, otherwise the single signed licence sitting beside the binary.
    ///
    /// Discovery used to be the canonical name and nothing else, which reads as "licence refused" on
    /// a stick that plainly has a licence on it — every licence this project issues is named
    /// "&lt;something&gt;.lic" (the CLI takes an explicit --license path, so it never had to care),
    /// and the GUI silently looked past all of them.
    ///
    /// Widening WHICH FILE is read is not a weakening of the gate: LicenseGate still verifies the
    /// Ed25519 signature against the embedded public key and matches the bound fingerprint against
    /// this host's tool media, so an unsigned or foreign licence fails exactly as before. Only the
    /// canonical name is auto-selected when several candidates exist — an ambiguous stick should
    /// make the operator choose rather than have one picked for them.
    /// </summary>
    /// <summary>The bundle root first — the folder the activation README tells the operator to put
    /// the licence in — then beside the binary, which is where earlier builds copied it on import.
    /// Sticks activated by those builds keep working without the operator touching anything.</summary>
    public static string DefaultLicensePath
    {
        get
        {
            var inBundle = ResolveDefaultLicensePath(LicenseHome);
            if (System.IO.File.Exists(inBundle))
                return inBundle;
            var besideBinary = ResolveDefaultLicensePath(AppContext.BaseDirectory);
            return System.IO.File.Exists(besideBinary) ? besideBinary : inBundle;
        }
    }

    /// <summary>The directory-scanning half of <see cref="DefaultLicensePath"/>, taking the folder
    /// as an argument so it is testable without depending on what happens to sit beside the test
    /// binary.</summary>
    public static string ResolveDefaultLicensePath(string baseDirectory)
    {
        var canonical = System.IO.Path.Combine(baseDirectory, "license.forensight");
        if (System.IO.File.Exists(canonical))
            return canonical;

        try
        {
            var candidates = System.IO.Directory
                .EnumerateFiles(baseDirectory)
                .Where(f => f.EndsWith(".lic", StringComparison.OrdinalIgnoreCase)
                         || f.EndsWith(".forensight", StringComparison.OrdinalIgnoreCase))
                .Order(StringComparer.Ordinal)
                .Take(2)
                .ToList();
            if (candidates.Count == 1)
                return candidates[0];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // An unreadable tool directory surfaces as a missing licence, which is the same outcome
            // the gate already discloses — never a throw out of a property.
        }

        return canonical;
    }

    public string? LicensePath { get; private set; }

    public event Action? LicensePathChanged;

    public void SetLicensePath(string? path)
    {
        LicensePath = path;
        LicensePathChanged?.Invoke();
    }

    public string EffectiveLicensePath => string.IsNullOrWhiteSpace(LicensePath) ? DefaultLicensePath : LicensePath;

    public bool LabMode { get; set; }
    public string TargetPath { get; set; } = "";

    /// <summary>The phone being examined (Gateways #26/#27), or null for this computer.</summary>
    public DeviceTarget? Device { get; set; }

    /// <summary>The phone discovery's footprint entries, replayed into the scan's footprint log.</summary>
    public IReadOnlyList<FootprintEntry> DiscoveryFootprint { get; set; } = Array.Empty<FootprintEntry>();

    /// <summary>What discovery saw of that phone (model, OS) — the report header's starting point.</summary>
    public EvidenceSource? EvidenceSource { get; set; }

    /// <summary>An iPhone owner's existing backup password. Memory only; cleared on Reset.</summary>
    public string? IosBackupPassword { get; set; }
    /// <summary>Phone data categories to collect; null = all.</summary>
    public IReadOnlySet<string>? PhoneCategories { get; set; }
    public string OutputDirectory { get; set; } = "";
    public IReadOnlyList<ICollectorModule> SelectedModules { get; set; } = Array.Empty<ICollectorModule>();

    /// <summary>Purely descriptive case/incident number (this round's addition) — copied from
    /// <c>TemplateSelectorViewModel.CaseNumber</c>, threaded to <see cref="ScanRunner.RunAsync"/>'s
    /// <c>caseNumber</c> param as null when blank.</summary>
    public string CaseNumber { get; set; } = "";

    /// <summary>IANA zone the report opens in; null = the machine's own zone (ScanRunner's default).</summary>
    public string? DisplayTimeZone { get; set; }

    /// <summary>Export case.sqlite beside the report — the GUI mirror of the CLI's default-on (--no-db to skip).</summary>
    public bool SaveCaseDatabase { get; set; } = true;

    /// <summary>Hash Collected Files: the GUI mirror of the CLI's --hash-collected. Off by default, available in Live Triage and Lab Mode.</summary>
    public bool HashCollectedFiles { get; set; }

    public string? TemplateId { get; set; }

    /// <summary>Operator-chosen modules-at-once from Settings, threaded to <see cref="ScanRunner.RunAsync"/>'s
    /// <c>maxParallelModules</c>. Null = Auto: the rotational-media probe decides (4, or 1 on an HDD).</summary>
    public int? MaxParallelModules { get; set; }

    /// <summary>Operator-chosen worker threads from Settings (<c>workerThreads</c>). Null = Auto (cores - 1, or 2 on an HDD).</summary>
    public int? WorkerThreads { get; set; }

    /// <summary>Operator-chosen reference-data folder from Settings (<c>sidecarBaseDirectory</c>). Null = the default resolution.</summary>
    public string? SidecarPath { get; set; }

    /// <summary>Opt-in §8 RAM capture (docs/gateways/ram-acquisition.md §6 Q6) — the GUI mirror of
    /// the CLI <c>--capture-ram</c> flag, threaded to <see cref="ScanRunner.RunAsync"/>.</summary>
    public bool CaptureRam { get; set; }

    /// <summary>Opt-in Gateway #18 template flags (§6.1) mirroring the CLI's own opt-in flags,
    /// threaded to <see cref="ScanRunner.RunAsync"/>. <c>activeNetworkSweep</c>/<c>screenshot</c>/
    /// <c>externalIp</c>/<c>reverseDns</c> are deliberately not carried here — ScanRunner's defaults
    /// (all false) handle it, so a GUI scan emits nothing onto the network and takes no picture of
    /// the operator's screen. That reasoning covers only the flags that REACH OUT; it was also
    /// suppressing <c>hashAll</c> and <c>wifiPasswords</c>, which are local-only and are now carried
    /// (see below) — a GUI operator could not widen hashing at all, with nothing said about why.</summary>
    public bool ContentExtraction { get; set; }
    /// <summary>OCR inside content extraction; false = CLI --no-ocr.</summary>
    public bool Ocr { get; set; } = true;
    public bool CarveUnallocated { get; set; }
    public bool EncryptionFileTriage { get; set; }
    public bool BitlockerRecoveryKey { get; set; }

    /// <summary>GUI mirror of <c>--hash-all</c>. Purely local compute - it lifts the 500MB per-file
    /// hashing cap and hands the Downloads/Desktop/removable sweep to size-less known-bad sets -
    /// so unlike the network opt-ins above there was never a reason for the GUI to withhold it.</summary>

    /// <summary>GUI mirror of <c>--wifi-passwords</c>. Reads stored wireless credentials from local
    /// OS state; it sends nothing, so it sits with the local opt-ins rather than the network ones.</summary>
    public bool WifiPasswords { get; set; }

    /// <summary>GUI mirror of <c>--recover-filevault-snapshots</c> (Gateway #11 amendment).</summary>
    public bool RecoverFileVaultSnapshots { get; set; }

    // ---- flags the GUI could not reach until the per-module options drawer existed -------------
    // The comment above explains why the three network opt-ins were withheld: a GUI scan had to
    // emit nothing onto the network. They are carried now, but ONLY because the operator has to
    // tick them next to a plain statement of what leaves the machine — the default is still off,
    // and the withholding-by-omission was itself a problem (an operator could not turn them on at
    // all, and nothing said why).
    public bool AllEventIds { get; set; }
    public bool AllLogRecords { get; set; }
    public bool AllContainerLogs { get; set; }
    public bool KeepServicingArtifacts { get; set; }
    public bool IncludeSystemDeletions { get; set; }
    public bool AllFilesystemRecords { get; set; }
    public bool CarveWholeDisk { get; set; }

    /// <summary>Days after which a fact is classified stale (GUI mirror of <c>--since</c>), or null
    /// for no cutoff. Stale facts are hidden behind the report's noise toggle, never dropped.</summary>
    public int? StaleAfterDays { get; set; }

    /// <summary>Per-sub-artifact row cap for the report (<c>--report-fact-cap</c>), or null for the
    /// built-in default.</summary>
    public int? ReportFactCap { get; set; }
    public bool Screenshot { get; set; }
    public bool ActiveNetworkSweep { get; set; }
    public bool ReverseDns { get; set; }
    public bool ExternalIp { get; set; }

    /// <summary>GUI mirror of <c>--hash-scope</c>: which roots the widened malware sweep may walk.
    /// Empty means every fixed volume.</summary>
    public IReadOnlyList<string> HashScopeRoots { get; set; } = Array.Empty<string>();

    /// <summary>GUI mirror of <c>--content-scope</c>: which roots Document Text may walk. Empty means the whole target.</summary>
    public IReadOnlyList<string> ContentScopeRoots { get; set; } = Array.Empty<string>();

    /// <summary>GUI mirror of <c>--deleted-scope</c>: report only deleted files originally under these folders.</summary>
    public IReadOnlyList<string> DeletedScopeRoots { get; set; } = Array.Empty<string>();

    /// <summary>GUI mirror of <c>--hide-unknown-deleted</c>: drop deleted-file records with no resolved
    /// original folder instead of keeping them. OFF by default.</summary>
    public bool HideUnknownLocationDeleted { get; set; }

    /// <summary>Passphrase for a saved search index, or null for no passphrase-keyed index. The
    /// index lands in <see cref="OutputDirectory"/> beside report.html so the Search screen can
    /// open it from the folder the operator already has.</summary>
    public string? IndexPassphrase { get; set; }

    /// <summary>Write a licence-keyed search index instead of a passphrase-keyed one. Mutually
    /// exclusive with <see cref="IndexPassphrase"/>; both unset means no index is written.</summary>
    public bool IndexLicenceBound { get; set; }

    /// <summary>The registry's OS-unfiltered analyzer list, copied in by the shell so the scan
    /// runs the identical collector→analyzer pipeline the CLI runs (§19 no divergent paths).</summary>
    public IReadOnlyList<IAnalyzerModule> Analyzers { get; set; } = Array.Empty<IAnalyzerModule>();

    public ScanRunResult? Result { get; set; }

    /// <summary>ScanRunResult doesn't carry the live Hits counter (that lives on the
    /// ProgressBroadcaster snapshot, not the persisted result) — LiveScanViewModel copies the
    /// final value here so the Result screen can show it without re-deriving anything.</summary>
    public long FinalHits { get; set; }

    public void Reset()
    {
        LabMode = false;
        TargetPath = "";
        Device = null;
        DiscoveryFootprint = Array.Empty<FootprintEntry>();
        EvidenceSource = null;
        IosBackupPassword = null;
        PhoneCategories = null;
        OutputDirectory = "";
        SelectedModules = Array.Empty<ICollectorModule>();
        CaseNumber = "";
        DisplayTimeZone = null;
        SaveCaseDatabase = true;
        HashCollectedFiles = false;
        TemplateId = null;
        MaxParallelModules = null;
        WorkerThreads = null;
        SidecarPath = null;
        CaptureRam = false;
        ContentExtraction = false;
        Ocr = true;
        CarveUnallocated = false;
        EncryptionFileTriage = false;
        BitlockerRecoveryKey = false;
        WifiPasswords = false;
        RecoverFileVaultSnapshots = false;
        AllEventIds = false;
        AllLogRecords = false;
        AllContainerLogs = false;
        KeepServicingArtifacts = false;
        IncludeSystemDeletions = false;
        AllFilesystemRecords = false;
        CarveWholeDisk = false;
        StaleAfterDays = null;
        ReportFactCap = null;
        Screenshot = false;
        ActiveNetworkSweep = false;
        ReverseDns = false;
        ExternalIp = false;
        HashScopeRoots = Array.Empty<string>();
        ContentScopeRoots = Array.Empty<string>();
        DeletedScopeRoots = Array.Empty<string>();
        HideUnknownLocationDeleted = false;
        IndexPassphrase = null;
        IndexLicenceBound = false;
        Result = null;
    }
}
