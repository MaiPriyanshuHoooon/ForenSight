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
    public bool LabMode { get; set; }
    public string TargetPath { get; set; } = "";
    public string OutputDirectory { get; set; } = "";
    public ICollectorModule? SelectedModule { get; set; }

    /// <summary>Opt-in §8 RAM capture (docs/gateways/ram-acquisition.md §6 Q6) — the GUI mirror of
    /// the CLI <c>--capture-ram</c> flag, threaded to <see cref="ScanRunner.RunAsync"/>.</summary>
    public bool CaptureRam { get; set; }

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
        SelectedModule = null;
        CaptureRam = false;
        Result = null;
    }
}
