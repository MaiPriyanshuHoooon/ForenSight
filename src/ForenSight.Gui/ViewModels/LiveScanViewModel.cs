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

    // Gateway #17 (docs/gateways/gui-live-scan-facts-grid.md §5.2, Option C): this VM owns the store
    // for exactly one scan's lifetime — handed to ScanRunner.RunAsync so it outlives that one call and
    // can be polled while the scan is still writing to it. Disposed/recreated in Start() (same spot
    // LogLines.Clear() etc. already reset per-run state), and disposed for good in Shutdown().
    private EphemeralFactStore? _factStore;
    private DispatcherTimer? _factPollTimer;
    private bool _factPollInFlight;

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

    /// <summary>Gateway #17 live facts grid — bulk-replaced (never incrementally diffed, the locked
    /// decision, §5.2 item 3) from <see cref="EphemeralFactStore.All"/> on a ~400ms poll while a scan
    /// is running. Binds raw <see cref="Fact"/> rows straight through, same shape the CLI's
    /// facts.json/report already carry — no GUI-only projection type.</summary>
    public ObservableCollection<Fact> LiveFacts { get; } = new();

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

        // Gateway #17: fresh store + LiveFacts per run, same reset spot as LogLines above. A leftover
        // store from a prior run (shouldn't normally happen — Start() no-ops while IsRunning) is
        // disposed first so nothing leaks.
        _factPollTimer?.Stop();
        _factStore?.Dispose();
        LiveFacts.Clear();
        _factStore = new EphemeralFactStore();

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

        // ~400ms bulk-replace poll (§5.2 item 3 — not an incremental diff). DispatcherTimer.Tick fires
        // on the UI thread this timer was created on; the store read itself is still offloaded so a
        // large fact count never blocks the UI thread for the read.
        _factPollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        _factPollTimer.Tick += OnFactPollTick;
        _factPollTimer.Start();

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
                    captureRam: captureRam, licenseGate: gate, store: _factStore),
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

            // §5.2 item 3: stop polling and do one last bulk refresh so the grid reflects every fact
            // the run produced, even one materialized between the last tick and completion. Marshaled
            // via the dispatcher like every other UI-thread touch in this method (DispatcherTimer.Stop
            // is a UI-thread-owned operation) — RefreshLiveFacts itself is thread-agnostic-safe.
            Dispatcher.UIThread.Post(() =>
            {
                _factPollTimer?.Stop();
                _factPollTimer = null;
            });
            RefreshLiveFacts();
        }
    }

    private void OnFactPollTick(object? sender, EventArgs e) => RefreshLiveFacts();

    /// <summary>One poll tick / the final post-scan refresh: read the store's current snapshot off the
    /// UI thread, then bulk-replace <see cref="LiveFacts"/> in one marshaled operation — never a
    /// per-item Dispatcher.Post+Add (explicitly flagged as a UI-thread-storm risk, §5.2/Gateway doc §4).
    /// Guarded against overlapping ticks: a slow store read (large fact count) just skips a tick rather
    /// than piling up concurrent reads.
    /// ponytail: if the completion-time call lands while a regular tick is still in flight, it's a
    /// no-op and the in-flight tick's own (slightly earlier) snapshot lands a moment later instead —
    /// at most one ~400ms-stale grid refresh, never a missing one. Upgrade to a queued re-run only if
    /// that staleness is ever observed to matter.</summary>
    private void RefreshLiveFacts()
    {
        var store = _factStore;
        if (store is null || _factPollInFlight)
            return;

        _factPollInFlight = true;
        _ = Task.Run(() => store.All()).ContinueWith(t =>
        {
            _factPollInFlight = false;
            if (!t.IsCompletedSuccessfully)
                return;

            var snapshot = t.Result;
            Dispatcher.UIThread.Post(() =>
            {
                // Guard against a cross-scan stale write: this read was kicked off against `store`,
                // but by the time it lands here Start() may already have disposed that store and
                // swapped in a new one for a second scan (IsRunning flips false, then the operator
                // starts again, before this background read's continuation gets scheduled). Without
                // this check, a leftover snapshot from the PREVIOUS scan would clobber the new scan's
                // in-progress LiveFacts with stale data — misleading during live triage even though it
                // never touches the persisted facts.json/report. Self-heals within one poll interval
                // regardless, this just stops the visible flicker/misattribution.
                if (!ReferenceEquals(store, _factStore))
                    return;

                LiveFacts.Clear();
                foreach (var fact in snapshot)
                    LiveFacts.Add(fact);
            });
        }, TaskScheduler.Default);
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

    /// <summary>Called once by the shell on window close (mirrors <c>ContentSearchViewModel.Shutdown</c>)
    /// so the store's in-memory SQLite connection is torn down even if the operator closes the app
    /// mid-scan rather than letting it run to completion. Cancels the in-flight scan FIRST: without this,
    /// a mid-scan window close left the background <see cref="ScanRunner.RunAsync"/> task orphaned —
    /// still reading the target with no operator-visible surface — until it happened to touch the
    /// just-disposed store and threw (caught cleanly by RunAsync's own catch, but only after however long
    /// that collector/analyzer took to next check the store). Cancel() is cooperative, not immediate, so
    /// this narrows the race rather than closing it outright — RunAsync's OperationCanceledException
    /// branch and RefreshLiveFacts' null-store guard (both already in place) handle whichever lands first.</summary>
    public void Shutdown()
    {
        _cts?.Cancel();
        _factPollTimer?.Stop();
        _factPollTimer = null;
        _factStore?.Dispose();
        _factStore = null;
    }
}
