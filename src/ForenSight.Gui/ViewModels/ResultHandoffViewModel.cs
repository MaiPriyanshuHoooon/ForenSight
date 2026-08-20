using System.Diagnostics;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.ViewModels;

/// <summary>UI.md §9.6 — result handoff: where the report landed, and a button that opens it
/// in the OS default browser. No divergent report logic here — <see cref="ScanSession.Result"/>
/// is exactly the <c>ScanRunResult</c> ForenSight.Core.ScanRunner produced.</summary>
public sealed partial class ResultHandoffViewModel : ViewModelBase
{
    private readonly ScanSession _session;

    [ObservableProperty]
    private string _reportPath = "";

    [ObservableProperty]
    private string _outputDirectory = "";

    [ObservableProperty]
    private int _factCount;

    [ObservableProperty]
    private long _hitCount;

    [ObservableProperty]
    private string? _statusMessage;

    public event Action? StartNewScanRequested;

    public ResultHandoffViewModel(ScanSession session)
    {
        _session = session;
    }

    /// <summary>Refresh from the session's latest result — called by the shell right before
    /// this screen is shown, since the result only exists once Live Scan completes.</summary>
    public void Refresh()
    {
        var result = _session.Result;
        if (result is null)
            return;

        ReportPath = result.ReportPath;
        // Derived from the report the run actually wrote, not from the folder the operator PICKED —
        // the scan nests its exhibit under a folder named for the case number, so "Open folder"
        // pointed at the parent would land the investigator one level above their own case.
        OutputDirectory = Path.GetDirectoryName(result.ReportPath) ?? _session.OutputDirectory;
        FactCount = result.Facts.Count;
        HitCount = _session.FinalHits;
        StatusMessage = null;
    }

    [RelayCommand]
    private void OpenReport()
    {
        try
        {
            Process.Start(new ProcessStartInfo(ReportPath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open report: {ex.Message}";
        }
    }

    [RelayCommand]
    private void OpenOutputFolder()
    {
        try
        {
            Process.Start(new ProcessStartInfo(OutputDirectory) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open folder: {ex.Message}";
        }
    }

    [RelayCommand]
    private void StartNewScan() => StartNewScanRequested?.Invoke();
}
