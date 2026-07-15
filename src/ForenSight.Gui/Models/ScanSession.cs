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
        Result = null;
    }
}
