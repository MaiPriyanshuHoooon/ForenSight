using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Linq;
using System.Text;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.ViewModels;

/// <summary>One row of the live "currently collecting" readout — a module/sub-artifact pair and how
/// many facts it has produced so far. Deliberately an aggregate, not a per-fact row: the raw fact
/// grid it replaces materialized tens of thousands of rows into the UI every poll tick.</summary>
public sealed partial class ScanActivityItem : ObservableObject
{
    public required string ModuleName { get; init; }
    public required string SubArtifact { get; init; }

    [ObservableProperty]
    private long _count;

    /// <summary>What the row shows: <see cref="Count"/> walked by the screen's odometer.</summary>
    [ObservableProperty]
    private long _displayedCount;

    internal readonly Odometer Odometer = new();
}

/// <summary>Walks a DISPLAYED count one frame toward the real one, for every counter on the live scan
/// screen. Two regimes, because they are two different things to read: a burst (the delta a 400ms poll
/// brings in during a heavy sweep) eases in proportionally, converging inside ~800ms at 60Hz; a trickle
/// of a hundred or fewer steps one per frame-pair (~32ms) so each item visibly ticks. The value only
/// ever moves TOWARD the real one and is clamped to it, so the screen never shows a number the scanner
/// has not actually reached.</summary>
internal sealed class Odometer
{
    private const long BurstDelta = 100; // above this, ease; at or below, tick one at a time
    private long _shown;
    private long _target = -1;
    private bool _burst;
    private int _tick;

    public long Step(long target)
    {
        if (_shown == target)
            return _shown;

        // A reset (or the pathological case of the real count going backwards) is not an animation.
        if (target < _shown)
            return Snap(target);

        // The regime is decided when a new target ARRIVES, not re-judged every frame. Judging it per
        // frame meant a burst eased down to within 100 and then switched to one-at-a-time for the
        // last stretch, so it took seconds to settle instead of finishing its ~800ms animation.
        if (target != _target)
        {
            _target = target;
            _burst = target - _shown > BurstDelta;
        }

        // 15% of the remaining gap per frame: fast at first, decelerating, never stalling short.
        if (_burst)
            return _shown = Math.Min(target, _shown + Math.Max(1L, (long)Math.Ceiling((target - _shown) * 0.15)));

        // Trickle: every other frame, so a slow scan reads as individual items arriving.
        if (++_tick % 2 == 0)
            _shown++;
        return _shown;
    }

    public long Snap(long target)
    {
        _target = target;
        _burst = false;
        return _shown = target;
    }
}

/// <summary>Per-module row state for the live scan's MODULES checklist (this round's addition,
/// companion to the circular spinner). <see cref="ModuleChecklistState.Skipped"/> is set ONLY at scan
/// completion by reconciling against <c>ScanRunResult.Metadata.ModulesRun</c> — never inferred live,
/// since a module simply not having started yet is indistinguishable from "will never run" until the
/// scan is actually done (§8 gate/license-skip and "hasn't reached it yet" look identical mid-scan).</summary>
public enum ModuleChecklistState { Pending, Running, Complete, Incomplete, Skipped }

/// <summary>One MODULES checklist row — one per <c>ScanSession.SelectedModules</c> entry, in the same
/// order <see cref="ScanRunner"/> itself iterates them. State is driven off
/// <see cref="ProgressBroadcaster.RunningModules"/> each poll tick (docs/manual/13-architecture.md §13.7a),
/// never off phase text — several modules can be Running at once.</summary>
public sealed partial class ModuleChecklistItem : ObservableObject
{
    public required string Id { get; init; }
    public required string DisplayName { get; init; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending), nameof(IsRunning), nameof(IsComplete), nameof(IsIncomplete), nameof(IsSkipped))]
    private ModuleChecklistState _state = ModuleChecklistState.Pending;

    [ObservableProperty]
    private long _count;

    /// <summary>What the row shows: <see cref="Count"/> walked by the screen's odometer.</summary>
    [ObservableProperty]
    private long _displayedCount;

    internal readonly Odometer Odometer = new();

    /// <summary>This module's own current activity line — the "Running now" strip's per-row detail.
    /// Empty once the module leaves the running set.</summary>
    [ObservableProperty]
    private string _activity = "";

    /// <summary>True from the moment this row's Skip is pressed until it actually leaves the running
    /// set — same cooperative-cancellation acknowledgement problem <c>IsCancelling</c> solves for the
    /// whole-scan Cancel button, scoped to one row instead.</summary>
    [ObservableProperty]
    private bool _isSkipping;

    // Pre-computed bool properties (same alternative-to-a-converter pattern
    // ContentSearchViewModel.SearchHitItem already uses for its IsSeverityLow-style flags) — the view
    // binds these directly instead of a State==Enum.Value converter per row.
    public bool IsPending => State == ModuleChecklistState.Pending;
    public bool IsRunning => State == ModuleChecklistState.Running;
    public bool IsComplete => State == ModuleChecklistState.Complete;
    public bool IsSkipped => State == ModuleChecklistState.Skipped;
    // Started but failed or was operator-skipped mid-run; the reason is the report's IncompleteReason.
    public bool IsIncomplete => State == ModuleChecklistState.Incomplete;

    /// <summary>The scan's IncompleteReason for this row, set at reconciliation; null for a clean run.</summary>
    [ObservableProperty]
    private string? _incompleteReason;
}

/// <summary>
/// UI.md §9.4 live scan view. Runs the real <see cref="ScanRunner"/> — the identical
/// execution path the CLI uses — on a background task and streams the real
/// <see cref="ProgressBroadcaster"/> telemetry back to the UI thread. No percentage, no
/// invented total, no artificial delay (Planning.md §13.2): the circular spinner is
/// genuinely indeterminate (continuous rotation, never tied to a count) and the counters
/// are the real Phase/ItemsProcessed/Hits snapshot, nothing simulated.
/// </summary>
public sealed partial class LiveScanViewModel : ViewModelBase
{
    private readonly ScanSession _session;
    private CancellationTokenSource? _cts;

    /// <summary>Lets "Skip module" abandon just the module currently running, distinct from <see
    /// cref="_cts"/> which aborts the whole scan — see <see cref="ModuleSkipControl"/>. Fresh per run,
    /// same reset spot as <see cref="_cts"/>.</summary>
    private ModuleSkipControl? _skipControl;

    // Gateway #17 (docs/decisions/gui-live-scan-facts-grid.md §5.2, Option C): this VM owns the store
    // for exactly one scan's lifetime — handed to ScanRunner.RunAsync so it outlives that one call and
    // can be polled while the scan is still writing to it. Disposed/recreated in Start() (same spot
    // LogLines.Clear() etc. already reset per-run state), and disposed for good in Shutdown().
    private EphemeralFactStore? _factStore;
    private DispatcherTimer? _factPollTimer;
    private bool _factPollInFlight;

    // Counters are PULLED at 2.5Hz (see PumpUi), so the real count arrives in blocks — 400ms of a
    // burst scan lands as one jump from 20,000 to 24,800. The odometer walks the DISPLAYED number
    // toward the real one at 60Hz so the operator sees it climb instead of teleport. It is a
    // rendering detail only: it never invents a fact, never runs ahead of the real count, and snaps
    // exact the moment the scan stops (UI.md's indeterminate-progress rule — nothing here implies a
    // total or a percentage, and the number shown is always one the scanner actually reached).
    private DispatcherTimer? _odometerTimer;
    private readonly Odometer _itemsOdometer = new();
    private readonly Odometer _hitsOdometer = new();
    private const int OdometerIntervalMs = 16; // ~60fps

    /// <summary>The running scan's broadcaster, read by the poll tick via its thread-safe
    /// <see cref="ProgressBroadcaster.Snapshot"/>. Counters are PULLED once per tick rather than
    /// pushed per event — see <see cref="OnProgressUpdated"/> for why that distinction matters.</summary>
    private ProgressBroadcaster? _progress;

    /// <summary>Phase TRANSITIONS only (a few dozen per scan), queued on the collector thread and
    /// drained on the UI thread by the poll tick. A queue rather than a direct UI call because
    /// <see cref="OnProgressUpdated"/> runs on collector threads and must never touch the dispatcher.</summary>
    private readonly ConcurrentQueue<string> _pendingPhases = new();

    /// <summary>Last phase observed on a collector thread, guarded by <see cref="_phaseGate"/> — the
    /// dedupe that turns ~100k progress events into a handful of queued transitions.</summary>
    private string _lastSeenPhase = "";
    private readonly object _phaseGate = new();

    /// <summary>Activity transitions, same queue-and-dedupe treatment as phases. This is what keeps
    /// the log moving during a long module: the log used to receive phase transitions only, so a
    /// collector that ran for half an hour wrote nothing to it for half an hour.</summary>
    private readonly ConcurrentQueue<string> _pendingActivities = new();
    private string _lastSeenActivity = "";

    /// <summary>Wall-clock gap between logged activity lines. A file-category walk changes activity
    /// once per directory group and a content sweep once per FILE — tens of thousands of lines. The
    /// headline still updates at the full poll rate; this only rations what is written to the log.</summary>
    private static readonly TimeSpan ActivityLogInterval = TimeSpan.FromSeconds(3);
    private DateTime _lastActivityLoggedAt = DateTime.MinValue;

    /// <summary>Live activity rows, indexed by (module, sub-artifact) so each poll UPDATES existing
    /// rows in place instead of clearing and rebuilding the collection (which would reset scroll
    /// position and fire a CollectionChanged storm every tick).</summary>
    private readonly Dictionary<(string ModuleId, string SubArtifact), ScanActivityItem> _activityIndex = new();

    /// <summary>Module id → friendly display name, so the activity readout can say "Browser Artifacts"
    /// rather than "crossplatform.browser". Seeded in <see cref="Start"/> from the selected modules.</summary>
    private readonly Dictionary<string, string> _moduleNames = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Hard cap on <see cref="LogLines"/>. It now only receives phase transitions (a few dozen
    /// a scan), but it is bound to a NON-virtualized ItemsControl, so an unbounded collection here is a
    /// UI-freeze risk by construction — this is the backstop that keeps that impossible.</summary>
    private const int MaxLogLines = 500;

    /// <summary>Module ids seen running as of the last poll tick — compared against the fresh
    /// <see cref="ProgressBroadcaster.RunningModules"/> snapshot each tick so a module that just left
    /// the set (and only that one) flips to Complete. Several ids can be present at once.</summary>
    private readonly HashSet<string> _previousRunning = new(StringComparer.Ordinal);

    /// <summary>The raw in-progress phase text ("Collecting: Browser Data", "Collecting: A · B", …),
    /// owned by ScanRunner alone. <see cref="StatusHeadline"/> is what the view actually displays.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private string _phase = "Idle";

    /// <summary>What the running module is doing right now — the sub-artifact it is on, the directory
    /// it is walking, how far into a carve surface it has read. Separate from <see cref="Phase"/>,
    /// which names the MODULE and is ScanRunner's alone: collectors used to overwrite the phase with
    /// their own label, so three of them announced "Artifact Carving" and an operator watching File
    /// Types hash a home directory was told the scan was carving.</summary>
    /// <summary>Named ActivityDetail, not Activity: <c>Activity</c> is already this VM's collection of
    /// live per-sub-artifact COUNT rows.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private string _activityDetail = "";

    [ObservableProperty]
    private long _itemsProcessed;

    /// <summary>What the screen shows. Trails <see cref="ItemsProcessed"/> by at most one poll
    /// interval and converges on it; the view binds to this, never to the raw counter.</summary>
    [ObservableProperty]
    private long _displayedItemsProcessed;

    [ObservableProperty]
    private long _hits;

    /// <summary>The ring's centre. A RAM capture runs first and alone and produces no facts for its whole
    /// run, so while it is the only module the ring shows the gigabytes it has written or hashed instead
    /// of a frozen "0 artifacts".</summary>
    public string RingValue => _phoneRing is { } phone
        ? phone.Percent ? $"{_phoneShown}%" : KbText(_phoneShown)
        : _ramRing switch
        {
            null => DisplayedItemsProcessed.ToString("N0"),
            { Label: "Capturing Memory" } => "RAM",
            _ => $"{_ramShown / 100.0:0.00} GiB",
        };

    public string RingLabel => _phoneRing?.Label ?? _ramRing?.Label ?? "Artifacts";

    // A phone backup / sysdiagnose / Collector stream produces no facts until it is parsed, so the ring rolls its progress instead.
    private (long Target, bool Percent, string Label)? _phoneRing;
    private readonly Odometer _phoneOdometer = new();
    private long _phoneShown;

    private static readonly System.Text.RegularExpressions.Regex PhoneActivity =
        new(@"^(?<what>[^:]{3,40}): (?:(?<pct>\d{1,3})%|(?<size>[\d.,]+) (?<unit>[KMG]?B) (?:received|copied))", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static string KbText(long kb) => kb switch
    {
        >= 1L << 20 => $"{kb / (double)(1L << 20):0.00} GB",
        >= 1L << 10 => $"{kb / 1024.0:0.0} MB",
        _ => $"{kb} KB",
    };

    internal void UpdatePhoneRing(IReadOnlyDictionary<string, string> running)
    {
        (long, bool, string)? ring = null;
        // Shortest id first, so the backup / Collector module names the stage over its log sibling.
        foreach (var (id, activity) in running.OrderBy(r => r.Key.Length))
        {
            if (!id.StartsWith("mobile.", StringComparison.Ordinal) || id == "mobile.discovery")
                continue;
            if (PhoneActivity.Match(activity) is { Success: true } m)
            {
                var label = string.Join(" ", m.Groups["what"].Value.Split(' ').Select((w, i) => i == 0 || w.Length == 0 ? w : char.ToUpperInvariant(w[0]) + w[1..]));
                if (m.Groups["pct"].Success)
                    ring = (long.Parse(m.Groups["pct"].Value, System.Globalization.CultureInfo.InvariantCulture), true, label);
                else if (double.TryParse(m.Groups["size"].Value.Replace(",", ""), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var n))
                    ring = ((long)(n * m.Groups["unit"].Value switch { "GB" => 1 << 20, "MB" => 1 << 10, "KB" => 1, _ => 1.0 / 1024 }), false, label);
                break;
            }
            // Before the first fact the phone is still being acquired — say so rather than show "0 artifacts".
            if (ItemsProcessed == 0)
                ring ??= id switch
                {
                    "mobile.ios" => (0, true, activity.Contains("waiting for the phone", StringComparison.Ordinal) ? "Unlock the Phone" : "Starting Backup"),
                    "mobile.android" => (0, false, "Starting Module"),
                    "mobile.ios.sysdiagnose" => (0, false, "iPhone Sysdiagnose"),
                    _ => (0, false, "Android Logs"),
                };
        }
        if (ring == _phoneRing)
            return;
        // A switch between percent and size restarts the roll; "STARTING BACKUP 0%" → "IPHONE BACKUP 21%" rolls on.
        if (ring is not { } r || _phoneRing is not { } old || r.Item2 != old.Percent)
            _phoneShown = _phoneOdometer.Snap(ring?.Item1 ?? 0);
        _phoneRing = ring;
        OnPropertyChanged(nameof(RingValue));
        OnPropertyChanged(nameof(RingLabel));
    }

    private void StepPhoneRing()
    {
        if (_phoneRing is not { } ring || _phoneShown == ring.Target)
            return;
        _phoneShown = _phoneOdometer.Step(ring.Target);
        OnPropertyChanged(nameof(RingValue));
    }

    // GiB in hundredths so the same odometer that rolls the artifact count rolls the RAM figure.
    private (long Hundredths, string Label)? _ramRing;
    private readonly Odometer _ramOdometer = new();
    private long _ramShown;


    partial void OnDisplayedItemsProcessedChanged(long value) => OnPropertyChanged(nameof(RingValue));

    private static readonly System.Text.RegularExpressions.Regex RamActivity =
        new(@"^(?<gib>[\d.,]+) GiB (?<verb>written|hashed)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    internal void UpdateRamRing(IReadOnlyDictionary<string, string> running)
    {
        (long, string)? ring = null;
        if (running.Count == 1 && running.TryGetValue("crossplatform.ramacquisition", out var activity))
        {
            var m = RamActivity.Match(activity);
            ring = m.Success && double.TryParse(m.Groups["gib"].Value.Replace(',', '.'),
                    System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var gib)
                ? ((long)Math.Round(gib * 100), "Memory " + char.ToUpperInvariant(m.Groups["verb"].Value[0]) + m.Groups["verb"].Value[1..])
                : (0, "Capturing Memory");
        }
        if (ring == _ramRing)
            return;
        _ramRing = ring;
        OnPropertyChanged(nameof(RingValue));
        OnPropertyChanged(nameof(RingLabel));
    }

    private void StepRamRing()
    {
        if (_ramRing is not { } ring || _ramShown == ring.Hundredths)
            return;
        _ramShown = _ramOdometer.Step(ring.Hundredths);
        OnPropertyChanged(nameof(RingValue));
    }

    /// <summary>What the screen shows for <see cref="Hits"/> — same odometer as the artifact count.</summary>
    [ObservableProperty]
    private long _displayedHits;

    /// <summary>This screen is revisitable after the scan ends (Back / sidebar step jump to
    /// step 4) — a plain phase-text label read naturally as "still going" days after a scan
    /// finished, since nothing about the string itself says "this is over". <see cref="StatusHeadline"/>
    /// is the single source both the header text AND the spinner ring's Classes bind to, so they
    /// can never show a live phase next to a frozen ring or vice versa.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    [NotifyCanExecuteChangedFor(nameof(CancelCommand))]
    private bool _isRunning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private bool _isComplete;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private string? _errorMessage;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private bool _licenceRefused;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    private string _licenceRefusalHeadline = "";

    [ObservableProperty]
    private string _licenceRefusalDetail = "";

    /// <summary>What the header actually shows: the live phase while running, otherwise an
    /// unambiguous terminal state. Cancellation sets neither <see cref="IsComplete"/> nor
    /// <see cref="ErrorMessage"/> (it only appends a log line) — anything not IsRunning and not
    /// IsComplete and without an error is, by elimination, a cancelled run.</summary>
    public string StatusHeadline => (IsRunning, IsComplete, LicenceRefused, ErrorMessage) switch
    {
        // "N running module(s)" rather than naming one: several can be mid-collection at once under
        // parallel scheduling, and a per-row Skip button (not this headline) is what an operator waits
        // on for any ONE of them — see RunningNow in LiveScanView.axaml.
        (true, _, _, _) when IsCancelling =>
            $"Stopping. Waiting for {RunningNow.Count} running module{(RunningNow.Count == 1 ? "" : "s")} to stop.",
        (true, _, _, _) => ActivityDetail.Length > 0 ? $"{Phase} — {ActivityDetail}" : Phase,
        (false, true, _, _) => "Scan Complete",
        (false, _, true, _) => LicenceRefusalHeadline,
        (false, false, false, { Length: > 0 }) => "Scan Failed",
        _ => "Scan Stopped by Operator",
    };

    /// <summary>Gateway #18: LIVE FACTS grid + LOG stream sit behind a "Show details" toggle,
    /// default SHOWN (round 3 — the ring is the at-a-glance surface, but the detail is what an
    /// investigator actually reads, and hiding it by default just cost a click). Purely a
    /// view-visibility flag; neither underlying collection/poll is touched by this (Gateway #17
    /// internals unchanged, they keep populating in the background regardless of visibility).</summary>
    [ObservableProperty]
    private bool _showDetails = true;

    [RelayCommand]
    private void ToggleDetails() => ShowDetails = !ShowDetails;

    public ObservableCollection<string> LogLines { get; } = new();

    /// <summary>The live "what am I collecting right now" readout: one row per module/sub-artifact
    /// with a running fact count, refreshed off <see cref="EphemeralFactStore.GroupCounts"/> on the
    /// same ~400ms poll. This REPLACES the former per-fact grid, which bound every collected fact
    /// (~40k rows) into the UI and was the single largest cause of the scan-time UI freeze.</summary>
    public ObservableCollection<ScanActivityItem> Activity { get; } = new();

    /// <summary>The circular-spinner companion's MODULES checklist — one row per module in THIS run,
    /// seeded Pending in <see cref="Start"/>, ticked Running/Complete off <see cref="RefreshRunningModules"/>,
    /// reconciled to Complete/Skipped once against the final <c>ScanRunResult.Metadata.ModulesRun</c>
    /// when the scan finishes.</summary>
    public ObservableCollection<ModuleChecklistItem> ModuleChecklist { get; } = new();

    /// <summary>docs/manual/13-architecture.md §13.7a "Running now" strip — the SAME <see cref="ModuleChecklistItem"/>
    /// instances as <see cref="ModuleChecklist"/>, filtered to whichever are Running right now, so a
    /// row's Count/Activity/IsSkipping stay one object no matter which collection displays it. Rows are
    /// added/removed by membership, never cleared and rebuilt, so scroll position and per-row state
    /// survive a tick — same pattern <see cref="ApplyActivity"/> already uses for <see cref="Activity"/>.</summary>
    public ObservableCollection<ModuleChecklistItem> RunningNow { get; } = new();

    /// <summary>Raised once the scan finishes successfully so the shell can advance to the
    /// Result step — this VM doesn't know about wizard navigation itself.</summary>
    public event Action? Completed;

    /// <summary>A phone scan hides the computer-only Full Disk Access banner.</summary>
    public bool IsPhoneTarget => _session.Device is not null;

    public LiveScanViewModel(ScanSession session)
    {
        _session = session;
        // The log panel renders LogText, a computed join over LogLines, so nothing repaints unless
        // that property says it changed. AppendLog raised it by hand — but four call sites add to
        // LogLines directly, including "Scan cancelled by operator" and "ERROR: …", and those lines
        // were written to the collection and never appeared on screen. Raised from the collection
        // itself so every caller is covered, including ones not written yet.
        LogLines.CollectionChanged += (_, _) => OnPropertyChanged(nameof(LogText));
    }

    public void RetryWithLicensePath(string path)
    {
        _session.SetLicensePath(path);
        Start();
    }

    /// <summary>When this screen opened — the instant the operator's wait begins, and what the
    /// report's elapsed time is measured from. Taken here rather than inside ScanRunner because
    /// licence re-verification, module setup and the self-execution footprint all run first, and
    /// charging none of that to the scan reported it as quicker than the operator experienced.</summary>
    private DateTimeOffset _screenOpenedAt;

    // Real elapsed time since the screen opened, ticked once a second while the scan runs (never an estimate of what is left).
    [ObservableProperty] private string _elapsedText = "00:00";
    private DispatcherTimer? _elapsedTimer;

    private string FormatElapsed()
    {
        var t = DateTimeOffset.UtcNow - _screenOpenedAt;
        return t.TotalHours >= 1 ? $"{(int)t.TotalHours}:{t.Minutes:00}:{t.Seconds:00}" : $"{t.Minutes:00}:{t.Seconds:00}";
    }

    partial void OnIsRunningChanged(bool value)
    {
        FullDiskAccessViewModel.SetScanRunning(value);
        _elapsedTimer?.Stop();
        _elapsedTimer = null;
        if (_screenOpenedAt == default) return;
        ElapsedText = FormatElapsed();
        if (!value) return;
        try
        {
            _elapsedTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _elapsedTimer.Tick += (_, _) => ElapsedText = FormatElapsed();
            _elapsedTimer.Start();
        }
        catch (Exception) { _elapsedTimer = null; } // no dispatcher (unit tests): the text just stays at its last value
    }

    public void Start()
    {
        if (IsRunning)
            return;

        _screenOpenedAt = DateTimeOffset.UtcNow;
        LogLines.Clear();
        OnPropertyChanged(nameof(LogText));
        Phase = "Idle";
        ItemsProcessed = 0;
        DisplayedItemsProcessed = _itemsOdometer.Snap(0);
        Hits = 0;
        DisplayedHits = _hitsOdometer.Snap(0);
        ErrorMessage = null;
        LicenceRefused = false;
        IsComplete = false;
        IsCancelling = false;
        IsRunning = true;

        // Gateway #17: fresh store + LiveFacts per run, same reset spot as LogLines above. A leftover
        // store from a prior run (shouldn't normally happen — Start() no-ops while IsRunning) is
        // disposed first so nothing leaks.
        _factPollTimer?.Stop();
        _factStore?.Dispose();
        Activity.Clear();
        _activityIndex.Clear();
        _pendingPhases.Clear();
        _lastSeenPhase = "";
        _factStore = new EphemeralFactStore();
        OnPropertyChanged(nameof(IsPhoneTarget));

        var modules = _session.SelectedModules;
        if (modules.Count == 0)
            throw new InvalidOperationException("No modules selected — the wizard should not allow reaching Live Scan without at least one.");

        // Seed the MODULES checklist, one row per module, same order ScanRunner.RunAsync itself
        // iterates modules in (registry order == SelectedModules order) — see RefreshRunningModules.
        _previousRunning.Clear();
        RunningNow.Clear();
        ModuleChecklist.Clear();
        _moduleNames.Clear();
        foreach (var module in modules)
        {
            ModuleChecklist.Add(new ModuleChecklistItem { Id = module.Id, DisplayName = module.DisplayName });
            _moduleNames[module.Id] = module.DisplayName;
        }
        foreach (var analyzer in _session.Analyzers)
            _moduleNames[analyzer.Id] = analyzer.DisplayName;

        var progress = new ProgressBroadcaster();
        var footprint = new FootprintLog();
        FullDiskAccess.DrainInto(footprint);
        foreach (var entry in _session.DiscoveryFootprint)
            footprint.Append(entry);
        if (FullDiskAccessViewModel.Instance.IsDenied)
            footprint.Record(FootprintKind.Other, "scan", FullDiskAccess.Warning);
        _progress = progress;
        progress.Updated += OnProgressUpdated;
        progress.Updated += OnActivityUpdated;

        _cts = new CancellationTokenSource();
        _skipControl = new ModuleSkipControl();
        var target = _session.TargetPath;
        var output = _session.OutputDirectory;
        var labMode = _session.LabMode;
        var captureRam = _session.CaptureRam;
        var contentExtraction = _session.ContentExtraction;
        var carveUnallocated = _session.CarveUnallocated;
        var encryptionFileTriage = _session.EncryptionFileTriage;
        var bitlockerRecoveryKey = _session.BitlockerRecoveryKey;
        var recoverFileVaultSnapshots = _session.RecoverFileVaultSnapshots;
        var caseNumber = string.IsNullOrWhiteSpace(_session.CaseNumber) ? null : _session.CaseNumber;
        var indexPassphrase = _session.IndexPassphrase;
        var indexLicenceBound = _session.IndexLicenceBound;
        var token = _cts.Token;

        // ~400ms bulk-replace poll (§5.2 item 3 — not an incremental diff). DispatcherTimer.Tick fires
        // on the UI thread this timer was created on; the store read itself is still offloaded so a
        // large fact count never blocks the UI thread for the read.
        _factPollTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(400) };
        _factPollTimer.Tick += OnFactPollTick;
        _factPollTimer.Start();

        _odometerTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(OdometerIntervalMs) };
        _odometerTimer.Tick += OnOdometerTick;
        _odometerTimer.Start();

        _ = RunAsync(modules, _session.Analyzers, target, output, labMode, captureRam, contentExtraction,
            carveUnallocated, encryptionFileTriage, bitlockerRecoveryKey, recoverFileVaultSnapshots, caseNumber,
            indexPassphrase, indexLicenceBound, progress, footprint, token);
    }

    private async Task RunAsync(
        IReadOnlyList<ICollectorModule> modules, IReadOnlyList<IAnalyzerModule> analyzers, string target, string output,
        bool labMode, bool captureRam, bool contentExtraction, bool carveUnallocated, bool encryptionFileTriage,
        bool bitlockerRecoveryKey, bool recoverFileVaultSnapshots, string? caseNumber, string? indexPassphrase, bool indexLicenceBound,
        ProgressBroadcaster progress, FootprintLog footprint, CancellationToken token)
    {
        try
        {
            // Q7 FAIL-CLOSED: verify the licence BEFORE any module runs. An invalid/absent licence
            // hard-refuses the scan (nothing is collected, nothing written). The same gate is passed
            // into ScanRunner so its launch assert + per-dispatch ReVerifyEntitled (Q8) also run.
            var licensePath = _session.EffectiveLicensePath;
            // Reading the medium's serial takes several seconds on Windows; say so rather than show a blank screen.
            progress.SetPhase("Verifying License");
            var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(
                licensePath, footprint, token, scanTargetPath: _session.Device is null ? target : null);
            if (!gate.Decision.IsValid)
            {
                Dispatcher.UIThread.Post(() =>
                {
                    IsRunning = false;
                    IsCancelling = false;
                    LicenceRefusalHeadline = gate.Decision.Status == LicenseStatus.Missing ? "No License Found" : "License Refused";
                    LicenceRefusalDetail = $"{System.Text.RegularExpressions.Regex.Replace(gate.Decision.Status.ToString(), "(?<=[a-z])(?=[A-Z])", " ")}: {gate.Decision.FailureReason} (checked '{licensePath}')";
                    LicenceRefused = true;
                });
                return;
            }

            // Saved search index (Lab Mode only — ScanRunner refuses to export outside it
            // regardless). Built here rather than in the wizard so the licence-bound key is derived
            // from the SAME verified licence the scan just passed its gate with.
            IContentIndexExporter? indexExporter = null;
            if (indexLicenceBound)
            {
                var (indexKey, keyDecision) = await ForenSight.Modules.Licensing.LicenseService.DeriveIndexKeyAsync(
                    licensePath, footprint, token);
                if (indexKey is null)
                {
                    Dispatcher.UIThread.Post(() =>
                        AppendLog($"Search index skipped. No license-bound key is available ({keyDecision.Status}). The scan continues."));
                }
                else
                {
                    indexExporter = ForenSight.Modules.Search.ContentIndexExporter.WithLicenceKey(indexKey, null);
                }
            }
            else if (!string.IsNullOrEmpty(indexPassphrase))
            {
                indexExporter = ForenSight.Modules.Search.ContentIndexExporter.WithPassphrase(indexPassphrase, null);
            }

            var result = await Task.Run(
                () => ScanRunner.RunAsync(modules, analyzers, target, output, labMode, progress, footprint, token,
                    encryptionFileTriage: encryptionFileTriage,
                    bitLockerRecoveryKey: bitlockerRecoveryKey,
                    captureRam: captureRam,
                    scanMemoryKeys: _session.ScanMemoryKeys,
                    ocrScreenshots: _session.OcrScreenshots,
                    contentExtraction: contentExtraction,
                    ocr: _session.Ocr,
                    licenseGate: gate,
                    indexExporter: indexExporter,
                    carveUnallocated: carveUnallocated,
                    store: _factStore,
                    skipControl: _skipControl,
                    scanStartedAt: _screenOpenedAt,
                    caseNumber: caseNumber,
                    recoverFileVaultSnapshots: recoverFileVaultSnapshots,
                    // The same post-analysis pass the CLI runs. Omitting it here was a real defect: a
                    // GUI-run scan produced a report with no noise classification at all.
                    noiseClassifier: ForenSight.Modules.Analyzers.AnalysisPostPass.Apply,
                    // Same PDF page renderer as the CLI (signed sidecar helper, snippet fallback).
                    pdfRenderer: ForenSight.Modules.Common.PdfPageRender.Render,
                    volumeRule: ForenSight.Modules.Common.MountBoundary.PathRule,
                    // Same media probe as the CLI: an HDD target collects one module at a time.
                    rotationalMediaProbe: ForenSight.Modules.Common.StorageMediaProbe.ProbeAsync,
                    // Same carve pre-flight as the CLI: refuse before --output exists if it sits on the carve surface.
                    carvePreflight: ForenSight.Modules.Crossplatform.CarvingModule.PreflightAsync,
                    maxParallelModules: _session.MaxParallelModules,
                    workerThreads: _session.WorkerThreads,
                    sidecarBaseDirectory: _session.SidecarPath,
                    hashScopeRoots: _session.HashScopeRoots,
                    contentScopeRoots: _session.ContentScopeRoots,
                    deletedScopeRoots: _session.DeletedScopeRoots,
                    hideUnknownLocationDeleted: _session.HideUnknownLocationDeleted,
                    allEventIds: _session.AllEventIds,
                    allLogRecords: _session.AllLogRecords,
                    allContainerLogs: _session.AllContainerLogs,
                    keepServicingArtifacts: _session.KeepServicingArtifacts,
                    includeSystemDeletions: _session.IncludeSystemDeletions,
                    allFilesystemRecords: _session.AllFilesystemRecords,
                    carveWholeDisk: _session.CarveWholeDisk,
                    staleBefore: _session.StaleAfterDays is > 0 ? DateTimeOffset.UtcNow.AddDays(-_session.StaleAfterDays.Value) : null,
                    reportFactCap: _session.ReportFactCap ?? ForenSight.Core.ReportBudget.DefaultPerSubArtifactCap,
                    screenshot: _session.Screenshot,
                    activeNetworkSweep: _session.ActiveNetworkSweep,
                    reverseDns: _session.ReverseDns,
                    externalIp: _session.ExternalIp,
                    templateId: _session.TemplateId,
                    displayTimeZone: _session.DisplayTimeZone,
                    saveCaseDatabase: _session.SaveCaseDatabase,
                    hashCollectedFiles: _session.HashCollectedFiles,
                    namedFileHasher: ForenSight.Modules.Common.NamedFileHasher.Run,
                    findRetention: ForenSight.Modules.Common.FindRetention.Apply,
                    device: _session.Device,
                    evidenceSource: _session.EvidenceSource,
                    iosBackupPassword: _session.IosBackupPassword,
                    phoneCategories: _session.PhoneCategories),
                token);
            _session.Result = result;
            if (result.HashManifestError is { } manifestError)
                Dispatcher.UIThread.Post(() => AppendLog($"Warning: {manifestError}. The report and facts.json are complete."));
            // progress.Snapshot.Hits, not the observable Hits property — Hits only updates on the
            // ~400ms PumpUi tick, so it can still be one tick stale here even though every
            // ReportHits() call is already done (RunAsync has returned). The broadcaster's own
            // snapshot is the authoritative, immediately-current count.
            _session.FinalHits = progress.Snapshot.Hits;
            Dispatcher.UIThread.Post(() =>
            {
                IsRunning = false;
                IsCancelling = false;
                IsComplete = true;
                ReconcileModuleChecklist(result);
                Completed?.Invoke();
            });
        }
        catch (OperationCanceledException)
        {
            var partialFootprint = Path.Combine(output, "footprint.json");
            var footprintWritten = File.Exists(partialFootprint);
            Dispatcher.UIThread.Post(() =>
            {
                IsRunning = false;
                IsCancelling = false;
                AppendLog("Scan stopped by operator. No report was generated for this run.");
                if (footprintWritten)
                    AppendLog($"Partial Scan Activity Log written to {partialFootprint}. It records the scan's side effects " +
                        "before the stop and marks the run as incomplete. Keep it with the case.");
            });
        }
        catch (Exception ex)
        {
            Dispatcher.UIThread.Post(() =>
            {
                IsRunning = false;
                IsCancelling = false;
                ErrorMessage = Named($"{ex.GetType().Name}: {ex.Message}");
                AppendLog($"Error: {ex.GetType().Name}: {ex.Message}");
            });
        }
        finally
        {
            progress.Updated -= OnProgressUpdated;
            progress.Updated -= OnActivityUpdated;

            // Stop polling and apply the final state in ONE marshaled callback, in that order:
            // PumpUi() first (so the last counters/phases/counts land — including anything produced
            // between the final tick and completion), then stop the timer. DispatcherTimer.Stop is a
            // UI-thread-owned operation, hence the dispatcher hop.
            Dispatcher.UIThread.Post(() =>
            {
                PumpUi();
                _factPollTimer?.Stop();
                _factPollTimer = null;
                // Snap BEFORE stopping: a scan that ends mid-animation must show its real final
                // count, not wherever the easing happened to be.
                StopOdometer();
            });
        }
    }

    /// <summary>Final, one-time reconciliation of every <see cref="ModuleChecklist"/> row against the
    /// scan's actual <c>ModulesRun</c> credit list — the ONLY place <see cref="ModuleChecklistState.Skipped"/>
    /// gets set (never inferred live; §8/§15 license-or-OS-gated modules and errored modules are
    /// indistinguishable from "hasn't started yet" until the run is actually over). Clean run → Complete;
    /// started but failed or operator-skipped → Incomplete; never started (NotRun, or not credited) → Skipped.
    /// Runs on the UI thread.</summary>
    private void ReconcileModuleChecklist(ScanRunResult result) => ReconcileModuleChecklist(ModuleChecklist, result.Metadata.ModulesRun);

    internal static void ReconcileModuleChecklist(IEnumerable<ModuleChecklistItem> checklist, IReadOnlyList<ModuleRun> modulesRun)
    {
        var byId = modulesRun.DistinctBy(m => m.Id, StringComparer.OrdinalIgnoreCase).ToDictionary(m => m.Id, StringComparer.OrdinalIgnoreCase);
        foreach (var item in checklist)
        {
            var run = byId.GetValueOrDefault(item.Id);
            item.IncompleteReason = run?.IncompleteReason;
            item.State = run is null || run.NotRun ? ModuleChecklistState.Skipped
                : run.IncompleteReason is null ? ModuleChecklistState.Complete
                : ModuleChecklistState.Incomplete;
        }
    }

    /// <summary>Drives <see cref="ModuleChecklist"/> and <see cref="RunningNow"/> off a real snapshot of
    /// which modules are running RIGHT NOW (docs/manual/13-architecture.md §13.7a) — up to
    /// <c>--parallel-modules</c> of them at once, so this can never assume a single running id the way
    /// phase-text matching used to. In the set → Running (+ its live activity line); left the set →
    /// Complete. Skipped is decided ONLY at scan end by <see cref="ReconcileModuleChecklist"/>.</summary>
    private void RefreshRunningModules(IReadOnlyDictionary<string, string> running, IReadOnlyCollection<string> finished)
    {
        // A module that started and ended between two ticks was never seen running: flip it straight to Complete.
        foreach (var id in finished)
            if (!running.ContainsKey(id) && ModuleChecklist.FirstOrDefault(m => m.Id == id) is { State: ModuleChecklistState.Pending } fast)
                fast.State = ModuleChecklistState.Complete;

        foreach (var (id, activity) in running)
        {
            var item = ModuleChecklist.FirstOrDefault(m => m.Id == id);
            if (item is null)
                continue;
            item.State = ModuleChecklistState.Running;
            item.Activity = activity;
            if (_previousRunning.Add(id))
                RunningNow.Add(item);
        }

        // Anything that WAS running last tick but is absent from this fresh snapshot just finished.
        // RemoveWhere both finds those ids AND drops them from _previousRunning in one pass.
        _previousRunning.RemoveWhere(id =>
        {
            if (running.ContainsKey(id))
                return false;
            var item = ModuleChecklist.FirstOrDefault(m => m.Id == id);
            if (item is not null)
            {
                if (item.State == ModuleChecklistState.Running)
                    item.State = ModuleChecklistState.Complete;
                item.Activity = "";
                item.IsSkipping = false;
                RunningNow.Remove(item);
            }
            return true;
        });

        OnPropertyChanged(nameof(StatusHeadline));
        SkipModuleCommand.NotifyCanExecuteChanged();
    }

    /// <summary>The single place scan telemetry reaches the UI. Everything the collector threads
    /// produce is PULLED here at ~2.5Hz — counters straight off the broadcaster's thread-safe
    /// snapshot, phase transitions off <see cref="_pendingPhases"/>, fact counts off an aggregate
    /// query — instead of each of ~100k progress events pushing its own dispatcher callback.</summary>
    private void OnFactPollTick(object? sender, EventArgs e) => PumpUi();

    /// <summary>One poll tick, on demand. The timer that normally drives <see cref="PumpUi"/> is a
    /// DispatcherTimer, and DispatcherTimer does not fire under the headless dispatcher the UI tests
    /// run on — so without this seam the live-telemetry claim could only be tested one layer below
    /// the screen. Test-only: nothing in the app calls it.</summary>
    internal void PumpForTest() => PumpUi();

    /// <summary>One odometer frame, on demand — same test seam as <see cref="PumpForTest"/>, because
    /// DispatcherTimer does not fire under the headless dispatcher the UI tests run on.</summary>
    internal void TickOdometerForTest() => StepOdometer();

    private void OnOdometerTick(object? sender, EventArgs e) => StepOdometer();

    /// <summary>One frame for every counter on the screen — see <see cref="Odometer"/>.</summary>
    private void StepOdometer()
    {
        DisplayedItemsProcessed = _itemsOdometer.Step(ItemsProcessed);
        DisplayedHits = _hitsOdometer.Step(Hits);
        StepRamRing();
        StepPhoneRing();
        foreach (var item in ModuleChecklist)
            item.DisplayedCount = item.Odometer.Step(item.Count);
        foreach (var row in Activity)
            row.DisplayedCount = row.Odometer.Step(row.Count);
    }

    /// <summary>Snap to the real count and stop animating. Called when the run ends.</summary>
    private void StopOdometer()
    {
        _odometerTimer?.Stop();
        _odometerTimer = null;
        DisplayedItemsProcessed = _itemsOdometer.Snap(ItemsProcessed);
        DisplayedHits = _hitsOdometer.Snap(Hits);
        foreach (var item in ModuleChecklist)
            item.DisplayedCount = item.Odometer.Snap(item.Count);
        foreach (var row in Activity)
            row.DisplayedCount = row.Odometer.Snap(row.Count);
    }

    /// <summary>Swaps any module id in a status line for its display name, the same names the sidebar of the report shows.</summary>
    private string Named(string text)
    {
        foreach (var (id, name) in _moduleNames.OrderByDescending(n => n.Key.Length))
            text = ReplaceOutsidePaths(text, id, name);
        return text;
    }

    // An id sitting in a path segment (next to / or \) is a folder name, not a module reference.
    internal static string ReplaceOutsidePaths(string text, string id, string name)
    {
        var sb = new System.Text.StringBuilder();
        var pos = 0;
        while (text.IndexOf(id, pos, StringComparison.OrdinalIgnoreCase) is var i and >= 0)
        {
            var end = i + id.Length;
            var inPath = (i > 0 && text[i - 1] is '/' or '\\') || (end < text.Length && text[end] is '/' or '\\');
            sb.Append(text, pos, i - pos).Append(inPath ? text.Substring(i, id.Length) : name);
            pos = end;
        }
        return sb.Append(text, pos, text.Length - pos).ToString();
    }

    private void PumpUi()
    {
        if (_progress is { } progress)
        {
            var snapshot = progress.Snapshot;
            Phase = Named(snapshot.Phase);
            ActivityDetail = Named(snapshot.Activity);
            ItemsProcessed = snapshot.ItemsProcessed;
            Hits = snapshot.Hits;
            var running = progress.RunningModules;
            RefreshRunningModules(running, progress.FinishedModules);
            UpdateRamRing(running);
            UpdatePhoneRing(running);
        }

        while (_pendingPhases.TryDequeue(out var phase))
            AppendLog($"[{DateTime.Now:HH:mm:ss}] {phase}");

        // Rationed to one line per ActivityLogInterval, and the queue is DRAINED either way, so a
        // content sweep changing activity once per file cannot flood the log or let a backlog build.
        // The newest activity wins — an operator reading the log wants where the scan is now.
        string? latestActivity = null;
        while (_pendingActivities.TryDequeue(out var activity))
            latestActivity = activity;
        if (latestActivity is not null && DateTime.UtcNow - _lastActivityLoggedAt >= ActivityLogInterval)
        {
            _lastActivityLoggedAt = DateTime.UtcNow;
            AppendLog($"[{DateTime.Now:HH:mm:ss}]   {latestActivity}");
        }

        RefreshActivity();
    }

    /// <summary>The whole log as one block of text, for the clipboard AND now for the panel itself —
    /// the log view binds one <c>SelectableTextBlock</c> to this rather than one control per line, which
    /// is what lets a drag select clear across every line in a single native selection (Avalonia has no
    /// selection that spans sibling text controls). Not an <c>[ObservableProperty]</c> because the
    /// backing state is <see cref="LogLines"/>; <see cref="AppendLog"/> raises the change manually.</summary>
    public string LogText => string.Join(Environment.NewLine, LogLines);

    /// <summary>Reverts to "Copy Log" a few seconds after a copy, so the confirmation is visible
    /// without becoming permanent.</summary>
    [ObservableProperty]
    private string _copyLogLabel = "Copy Log";

    /// <summary>Reverts to "Copy Table" a few seconds after a copy, same pattern as
    /// <see cref="CopyLogLabel"/>.</summary>
    [ObservableProperty]
    private string _copyActivityLabel = "Copy Table";

    /// <summary>The COLLECTING table as plain, aligned text for the clipboard — a case note wants
    /// readable columns, not a JSON dump. Column widths are computed from the current rows each time
    /// this is read (click-time only, never bound/polled), so it stays aligned however wide the module
    /// or sub-artifact names get.</summary>
    public string ActivityText
    {
        get
        {
            const string moduleHeader = "Module";
            const string subArtifactHeader = "Artifact Type";
            const string countHeader = "Artifacts Collected";

            if (Activity.Count == 0)
                return $"{moduleHeader}\t{subArtifactHeader}\t{countHeader}\n(no artifacts collected yet)";

            var moduleWidth = Math.Max(moduleHeader.Length, Activity.Max(a => a.ModuleName.Length));
            var subArtifactWidth = Math.Max(subArtifactHeader.Length, Activity.Max(a => a.SubArtifact.Length));

            var text = new StringBuilder();
            text.AppendLine($"{moduleHeader.PadRight(moduleWidth)}  {subArtifactHeader.PadRight(subArtifactWidth)}  {countHeader}");
            text.AppendLine(new string('-', moduleWidth + subArtifactWidth + countHeader.Length + 4));
            foreach (var row in Activity)
                text.AppendLine($"{row.ModuleName.PadRight(moduleWidth)}  {row.SubArtifact.PadRight(subArtifactWidth)}  {row.Count}");

            return text.ToString().TrimEnd('\r', '\n');
        }
    }

    /// <summary>Append one line, evicting the oldest past <see cref="MaxLogLines"/>. <see cref="LogText"/>
    /// is a plain get-only property (its real backing state is <see cref="LogLines"/>), so the panel's
    /// binding to it needs this manual raise — a few dozen times per scan, nowhere near the hot path.</summary>
    private void AppendLog(string line)
    {
        LogLines.Add(Named(line)); // every log line passes the one module-name formatter
        while (LogLines.Count > MaxLogLines)
            LogLines.RemoveAt(0);
        OnPropertyChanged(nameof(LogText));
    }

    /// <summary>Refresh the activity readout from an aggregate (module, sub-artifact) → count query,
    /// run off the UI thread. Rows are MERGED by key, never cleared and rebuilt, so the list grows
    /// monotonically as new sub-artifacts appear and scroll position survives a tick. Overlapping
    /// ticks are skipped rather than queued.</summary>
    private void RefreshActivity()
    {
        var store = _factStore;
        if (store is null || _factPollInFlight)
            return;

        _factPollInFlight = true;
        _ = Task.Run(() => store.GroupCounts()).ContinueWith(t =>
        {
            _factPollInFlight = false;
            if (!t.IsCompletedSuccessfully)
                return;

            var groups = t.Result;
            Dispatcher.UIThread.Post(() =>
            {
                // Cross-scan staleness guard: this read was kicked off against `store`, but Start()
                // may have disposed it and swapped in a new one for a second scan before this
                // continuation got scheduled. Without the check, the previous scan's numbers would
                // briefly clobber the new scan's readout.
                if (!ReferenceEquals(store, _factStore))
                    return;

                ApplyActivity(groups);
            });
        }, TaskScheduler.Default);
    }

    private void ApplyActivity(IReadOnlyList<FactGroupCount> groups)
    {
        var perModule = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);

        foreach (var group in groups)
        {
            if (group.ModuleId == "analyzers.correlation") continue;   // its records live in the report's Correlation view, not a module row
            var key = (group.ModuleId, group.SubArtifact);
            if (_activityIndex.TryGetValue(key, out var row))
            {
                row.Count = group.Count;
            }
            else
            {
                row = new ScanActivityItem
                {
                    ModuleName = _moduleNames.TryGetValue(group.ModuleId, out var name) ? name : group.ModuleId,
                    SubArtifact = group.SubArtifact,
                    Count = group.Count,
                };
                _activityIndex[key] = row;
                Activity.Add(row);
            }

            perModule[group.ModuleId] = perModule.GetValueOrDefault(group.ModuleId) + group.Count;
        }

        foreach (var item in ModuleChecklist)
            item.Count = perModule.GetValueOrDefault(item.Id);
    }

    /// <summary>
    /// HOT PATH — <see cref="ProgressBroadcaster"/> raises this once per item processed, which is
    /// ~100k times in a real scan, from whatever collector thread is running.
    ///
    /// It must NEVER touch the dispatcher. Posting a UI callback per event (what this used to do)
    /// queued ~100k callbacks that took minutes to drain: the app beachballed and became unscrollable
    /// for the whole scan, the artifact counter kept climbing long after the scan had actually
    /// finished and written its report, and completion never surfaced because `IsRunning = false` was
    /// queued *behind* that backlog. Counters are pulled from <see cref="ProgressBroadcaster.Snapshot"/>
    /// by <see cref="PumpUi"/> instead; only genuine phase TRANSITIONS (a few dozen a scan) are queued
    /// here, and even those do no UI work on this thread.
    /// </summary>
    private void OnProgressUpdated(ScanProgress snapshot)
    {
        // Lock-free fast path for the ~100k no-op calls; the lock is reached only on a real transition.
        if (string.Equals(snapshot.Phase, _lastSeenPhase, StringComparison.Ordinal))
            return;

        lock (_phaseGate)
        {
            if (string.Equals(snapshot.Phase, _lastSeenPhase, StringComparison.Ordinal))
                return;
            _lastSeenPhase = snapshot.Phase;
        }

        _pendingPhases.Enqueue(snapshot.Phase);
    }

    /// <summary>Same shape as <see cref="OnProgressUpdated"/>, for the activity line. Kept as its own
    /// handler rather than folded into that one because a phase change and an activity change are
    /// independent: a module's activity moves constantly while its phase never changes, which is the
    /// whole reason the two are separate fields.</summary>
    private void OnActivityUpdated(ScanProgress snapshot)
    {
        if (string.Equals(snapshot.Activity, _lastSeenActivity, StringComparison.Ordinal))
            return;

        lock (_phaseGate)
        {
            if (string.Equals(snapshot.Activity, _lastSeenActivity, StringComparison.Ordinal))
                return;
            _lastSeenActivity = snapshot.Activity;
        }

        if (snapshot.Activity.Length > 0)
            _pendingActivities.Enqueue(snapshot.Activity);
    }

    /// <summary>True from the moment Cancel is pressed until the run actually stops.
    ///
    /// Cancellation is cooperative: the token is set instantly, but the collector mid-flight only
    /// notices at its next check, and that can be a few seconds into a large file or a window of a
    /// carve surface. With no acknowledgement at all the screen carried on showing a live phase and a
    /// climbing counter, so a cancel that HAD registered was indistinguishable from a button that did
    /// nothing — and the natural next move is to press it again, or kill the app mid-write.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StatusHeadline))]
    [NotifyCanExecuteChangedFor(nameof(CancelCommand))]
    private bool _isCancelling;

    private bool CanCancel => IsRunning && !IsCancelling;

    [RelayCommand(CanExecute = nameof(CanCancel))]
    private void Cancel()
    {
        if (_cts is null || IsCancelling)
            return;
        IsCancelling = true;
        AppendLog($"[{DateTime.Now:HH:mm:ss}] Stop requested. Waiting for the running module to stop. " +
                  "Nothing was written to the target.");
        _cts.Cancel();
    }

    /// <summary>Per-row Skip (docs/manual/13-architecture.md §13.7a) — several modules can be running at once,
    /// so the button lives on each <see cref="RunningNow"/> row (<c>CommandParameter="{Binding Id}"</c>)
    /// rather than one global header button. <see cref="ModuleChecklistItem.IsSkipping"/> is the same
    /// per-row acknowledgement <see cref="IsCancelling"/> gives the whole scan, scoped to one row.</summary>
    private bool CanSkip(string id) =>
        IsRunning && !IsCancelling && ModuleChecklist.FirstOrDefault(m => m.Id == id) is { IsRunning: true, IsSkipping: false };

    [RelayCommand(CanExecute = nameof(CanSkip))]
    private void SkipModule(string id)
    {
        var item = ModuleChecklist.FirstOrDefault(m => m.Id == id);
        // A stale click — the module finished on its own in the gap between the click reaching here
        // and this call — is not an error, just a no-op; nothing to acknowledge or log.
        if (_skipControl is null || item is null || !CanSkip(id) || !_skipControl.RequestSkip(id))
            return;

        item.IsSkipping = true;
        var displayName = _moduleNames.TryGetValue(id, out var name) ? name : id;
        AppendLog($"[{DateTime.Now:HH:mm:ss}] Skip requested for '{displayName}'. Waiting for the module to stop. " +
                  "The scan continues with the remaining modules. Artifacts already collected are kept.");
        SkipModuleCommand.NotifyCanExecuteChanged();
    }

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
        StopOdometer();
        _factStore?.Dispose();
        _factStore = null;
    }
}
