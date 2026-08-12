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
    public static readonly string DefaultLicensePath = System.IO.Path.Combine(AppContext.BaseDirectory, "license.forensight");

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
    public string OutputDirectory { get; set; } = "";
    public IReadOnlyList<ICollectorModule> SelectedModules { get; set; } = Array.Empty<ICollectorModule>();

    /// <summary>Purely descriptive case/incident number (this round's addition) — copied from
    /// <c>TemplateSelectorViewModel.CaseNumber</c>, threaded to <see cref="ScanRunner.RunAsync"/>'s
    /// <c>caseNumber</c> param as null when blank.</summary>
    public string CaseNumber { get; set; } = "";

    /// <summary>Id of the Gateway #18 scan template the operator picked, copied from
    /// <c>TemplateSelectorViewModel.Selected</c> and threaded to <see cref="ScanRunner.RunAsync"/>'s
    /// <c>templateId</c> so the report's scan-settings table can name the profile this run used.</summary>
    public string? TemplateId { get; set; }

    /// <summary>Opt-in §8 RAM capture (docs/gateways/ram-acquisition.md §6 Q6) — the GUI mirror of
    /// the CLI <c>--capture-ram</c> flag, threaded to <see cref="ScanRunner.RunAsync"/>.</summary>
    public bool CaptureRam { get; set; }

    /// <summary>Opt-in Gateway #18 template flags (§6.1) mirroring the CLI's own opt-in flags,
    /// threaded to <see cref="ScanRunner.RunAsync"/>. <c>activeNetworkSweep</c>/<c>screenshot</c>
    /// are deliberately not carried here — no GUI toggle exists for them, ScanRunner's defaults
    /// (both false) handle it.</summary>
    public bool ContentExtraction { get; set; }
    public bool CarveUnallocated { get; set; }
    public bool EncryptionFileTriage { get; set; }
    public bool BitlockerRecoveryKey { get; set; }

    /// <summary>GUI mirror of <c>--recover-filevault-snapshots</c> (Gateway #11 amendment).</summary>
    public bool RecoverFileVaultSnapshots { get; set; }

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
        OutputDirectory = "";
        SelectedModules = Array.Empty<ICollectorModule>();
        CaseNumber = "";
        TemplateId = null;
        CaptureRam = false;
        ContentExtraction = false;
        CarveUnallocated = false;
        EncryptionFileTriage = false;
        BitlockerRecoveryKey = false;
        RecoverFileVaultSnapshots = false;
        IndexPassphrase = null;
        IndexLicenceBound = false;
        Result = null;
    }
}
