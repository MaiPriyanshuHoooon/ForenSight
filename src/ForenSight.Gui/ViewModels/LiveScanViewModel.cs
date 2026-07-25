using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// UI.md §9.4 live scan view. Runs the real <see cref="ScanRunner"/> — the identical
/// execution path the CLI uses — on a background task and streams the real
/// <see cref="ProgressBroadcaster"/> telemetry back to the UI thread. No percentage, no
/// invented total, no artificial delay (Planning.md §13.2): the marquee ProgressBar is
/// genuinely indeterminate and the counters below it are the real Phase/ItemsProcessed/Hits
/// snapshot, nothing simulated.
/// </summary>
public sealed partial class LiveScanViewModel : ViewModelBase
{
    // §15 launch gate (docs/gateways/licensing.md §7 Q7 / M1): the GUI scan path enforces the licence
    // exactly like the CLI. Default licence sidecar location on the tool media — resolved from the
    // running binary's own directory, never a hardcoded absolute path (§3). A polished refusal banner +
    // an in-wizard licence-file picker are the DEFERRED GUI-UX follow-up (DEFERRED-FEATURES.md §Gateway-#8);
    // this is the minimal fail-closed enforcement.
    private static readonly string LicenseSidecarPath = System.IO.Path.Combine(AppContext.BaseDirectory, "license.forensight");

    private readonly ScanSession _session;
    private CancellationTokenSource? _cts;

    [ObservableProperty]
    private string _phase = "Idle";

    [ObservableProperty]
    private long _itemsProcessed;

    [ObservableProperty]
    private long _hits;

    [ObservableProperty]
    private bool _isRunning;

    [ObservableProperty]
    private bool _isComplete;

    [ObservableProperty]
    private string? _errorMessage;

    public ObservableCollection<string> LogLines { get; } = new();

    /// <summary>Raised once the scan finishes successfully so the shell can advance to the
    /// Result step — this VM doesn't know about wizard navigation itself.</summary>
    public event Action? Completed;

    public LiveScanViewModel(ScanSession session)
    {
        _session = session;
    }

    public void Start()
    {
        if (IsRunning)
            return;

        LogLines.Clear();
        Phase = "Idle";
        ItemsProcessed = 0;
        Hits = 0;
        ErrorMessage = null;
        IsComplete = false;
        IsRunning = true;

        var module = _session.SelectedModule
            ?? throw new InvalidOperationException("No module selected — the wizard should not allow reaching Live Scan without one.");

        var progress = new ProgressBroadcaster();
        var footprint = new FootprintLog();
        progress.Updated += OnProgressUpdated;

        _cts = new CancellationTokenSource();
        var target = _session.TargetPath;
        var output = _session.OutputDirectory;
        var labMode = _session.LabMode;
        var captureRam = _session.CaptureRam;
        var token = _cts.Token;

        _ = RunAsync(module, _session.Analyzers, target, output, labMode, captureRam, progress, footprint, token);
    }

    private async Task RunAsync(
        ICollectorModule module, IReadOnlyList<IAnalyzerModule> analyzers, string target, string output,
        bool labMode, bool captureRam, ProgressBroadcaster progress, FootprintLog footprint, CancellationToken token)
    {
        try
        {
            // Q7 FAIL-CLOSED: verify the licence BEFORE any module runs. An invalid/absent licence
            // hard-refuses the scan (nothing is collected, nothing written). The same gate is passed
            // into ScanRunner so its launch assert + per-dispatch ReVerifyEntitled (Q8) also run.
            var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(
                LicenseSidecarPath, footprint, token, scanTargetPath: target);
            if (!gate.Decision.IsValid)
            {
                Dispatcher.UIThread.Post(() =>
                {
                    IsRunning = false;
                    ErrorMessage = $"Licence refused ({gate.Decision.Status}): {gate.Decision.FailureReason}";
                    LogLines.Add($"LICENCE REFUSED — no module runs (§15 Q7). {ErrorMessage}");
                    LogLines.Add($"Place a valid signed licence at '{LicenseSidecarPath}' and retry.");
                });
                return;
            }

            var result = await Task.Run(
                () => ScanRunner.RunAsync(module, analyzers, target, output, labMode, progress, footprint, token,
                    captureRam: captureRam, licenseGate: gate),
                token);
            _session.Result = result;
            _session.FinalHits = Hits;
            Dispatcher.UIThread.Post(() =>
            {
                IsRunning = false;
                IsComplete = true;
                Completed?.Invoke();
            });
        }
        catch (OperationCanceledException)
        {
            Dispatcher.UIThread.Post(() =>
            {
                IsRunning = false;
                LogLines.Add("Scan cancelled by operator.");
            });
        }
        catch (Exception ex)
        {
            Dispatcher.UIThread.Post(() =>
            {
                IsRunning = false;
                ErrorMessage = $"{ex.GetType().Name}: {ex.Message}";
                LogLines.Add($"ERROR: {ErrorMessage}");
            });
        }
        finally
        {
            progress.Updated -= OnProgressUpdated;
        }
    }

    private void OnProgressUpdated(ScanProgress snapshot)
    {
        // ProgressBroadcaster fires from whatever thread the collector is running on
        // (its own doc comment) — every UI touch here must go through the dispatcher.
        Dispatcher.UIThread.Post(() =>
        {
            var phaseChanged = Phase != snapshot.Phase;
            Phase = snapshot.Phase;
            ItemsProcessed = snapshot.ItemsProcessed;
            Hits = snapshot.Hits;
            LogLines.Add(phaseChanged
                ? $"[{DateTime.Now:HH:mm:ss}] Phase: {snapshot.Phase}"
                : $"[{DateTime.Now:HH:mm:ss}] {snapshot.Phase} — items={snapshot.ItemsProcessed} hits={snapshot.Hits}");
        });
    }

    [RelayCommand]
    private void Cancel() => _cts?.Cancel();
}
