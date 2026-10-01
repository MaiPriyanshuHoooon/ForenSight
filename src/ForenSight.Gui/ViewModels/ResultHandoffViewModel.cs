using System.Diagnostics;
using System.IO;
using Avalonia.Threading;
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

    /// <summary>What the screen shows: the totals roll up to their real values with the live scan's odometer.</summary>
    [ObservableProperty]
    private long _displayedFactCount;

    [ObservableProperty]
    private long _displayedHitCount;

    private readonly Odometer _factOdometer = new();
    private readonly Odometer _hitOdometer = new();
    private DispatcherTimer? _odometerTimer;

    /// <summary>The scan ENGINE's duration — collection plus analysis, ending the millisecond the
    /// last analyzer finished. Read straight off the metadata the report also states, never measured
    /// again here, so the two can never disagree. Post-processing (writing facts.json, hashing it,
    /// applying the exhibit budget) is deliberately outside it: that is disk and report overhead, not
    /// scanning workload, and padding the figure with it made a fast engine read as a slow one.</summary>
    [ObservableProperty]
    private string _elapsedText = "—";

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
        DisplayedFactCount = _factOdometer.Snap(0);
        DisplayedHitCount = _hitOdometer.Snap(0);
        _odometerTimer?.Stop();
        _odometerTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
        _odometerTimer.Tick += (_, _) =>
        {
            DisplayedFactCount = _factOdometer.Step(FactCount);
            DisplayedHitCount = _hitOdometer.Step(HitCount);
            if (DisplayedFactCount == FactCount && DisplayedHitCount == HitCount)
                _odometerTimer?.Stop();
        };
        _odometerTimer.Start();
        ElapsedText = FormatElapsed(result.Metadata.ScanEndUtc - result.Metadata.ScanStartUtc);
        StatusMessage = null;
    }

    /// <summary>Same shape the report's own Elapsed tile uses, so the two read identically.</summary>
    private static string FormatElapsed(TimeSpan elapsed) =>
        elapsed < TimeSpan.Zero ? "—"
        : elapsed.TotalHours >= 1 ? $"{(int)elapsed.TotalHours}h {elapsed.Minutes}m {elapsed.Seconds}s"
        : elapsed.TotalMinutes >= 1 ? $"{elapsed.Minutes}m {elapsed.Seconds}s"
        : $"{elapsed.TotalSeconds:0.0}s";

    [RelayCommand]
    private void OpenReport()
    {
        try
        {
            OpenAsOperator(ReportPath);
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open report: {ex.Message}";
        }
    }

    /// <summary>
    /// Hands <paramref name="path"/> to the desktop AS THE INVOKING OPERATOR, not as root.
    ///
    /// The tool runs elevated, and a shell-execute open resolves the default application from the
    /// CURRENT user's association database — root's, not the operator's. So a report opened from an
    /// elevated run went to Safari on a machine whose owner uses Brave: the setting was never read,
    /// because it lives in the operator's account and root has its own. Same root cause, and the same
    /// SUDO_USER signal, as <see cref="Models.OperatorPaths"/> — which exists because an elevated run
    /// once wrote a finished Lab scan into /var/root/Desktop.
    ///
    /// Argument arrays throughout (Planning.md §4): the path is never concatenated into a shell string.
    /// Unelevated, or with no SUDO_USER, this is exactly the shell-execute call it always was.
    /// </summary>
    private static void OpenAsOperator(string path)
    {
        var sudoUser = Environment.GetEnvironmentVariable("SUDO_USER");
        var opener = OperatingSystem.IsMacOS() ? "/usr/bin/open"
            : OperatingSystem.IsLinux() ? "/usr/bin/xdg-open"
            : null;

        if (!Environment.IsPrivilegedProcess || string.IsNullOrWhiteSpace(sudoUser)
            || sudoUser == "root" || opener is null || !File.Exists(opener))
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
            return;
        }

        // Already root, so this drops privileges rather than asking for them — no prompt.
        var start = new ProcessStartInfo("/usr/bin/sudo") { UseShellExecute = false };
        foreach (var argument in new[] { "-u", sudoUser, opener, path })
            start.ArgumentList.Add(argument);
        Process.Start(start);
    }

    [RelayCommand]
    private void OpenOutputFolder()
    {
        try
        {
            OpenAsOperator(OutputDirectory);
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open folder: {ex.Message}";
        }
    }

    [RelayCommand]
    private void StartNewScan() => StartNewScanRequested?.Invoke();
}
