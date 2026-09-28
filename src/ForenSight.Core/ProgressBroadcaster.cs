namespace ForenSight.Core;

/// <summary>
/// A real-telemetry progress snapshot (Planning.md §13.2). Indeterminate by design:
/// there is NO percentage and NO known total — only the live phase name and the real
/// counts of items processed and hits found so far.
/// </summary>
/// <param name="Phase">Which module(s) the run is on, owned by <see cref="ScanRunner"/> alone
/// (Initialization, "Collecting: File Types", "Collecting: A · B", Analysis, Report Generation).</param>
/// <param name="Activity">What a running module is doing RIGHT NOW, owned by the collector — a
/// sub-artifact name, a directory being walked, a carve position. Empty between modules.</param>
/// <param name="ItemsProcessed">Real count of items parsed so far.</param>
/// <param name="Hits">Real count of IoC/alert flags spotted so far.</param>
public readonly record struct ScanProgress(string Phase, string Activity, long ItemsProcessed, long Hits);

/// <summary>
/// Streams real scan telemetry to any subscriber (CLI stdout now, GUI later). No fake
/// percentages, no artificial delays, no implied total — collectors push actual counts
/// as work happens (§13.2). Thread-safe; collectors may report from worker threads.
///
/// Several collectors may run at once, so each gets a per-module CHILD (<see cref="ForModule"/>):
/// its counters forward into this one, its activity line is kept per module in
/// <see cref="RunningModules"/>, and it can never overwrite the run's phase.
/// </summary>
public sealed class ProgressBroadcaster
{
    private long _itemsProcessed;
    private long _hits;
    private volatile string _phase = "Idle";
    private volatile string _activity = "";

    // Set only on a per-module child: counters forward to the parent, activity is keyed by module id.
    private readonly ProgressBroadcaster? _parent;
    private readonly string _moduleId = "";
    private readonly string _moduleName = "";
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, string> _running = new(StringComparer.Ordinal);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> _finished = new(StringComparer.Ordinal);

    public ProgressBroadcaster() { }

    private ProgressBroadcaster(ProgressBroadcaster parent, string moduleId, string moduleName) =>
        (_parent, _moduleId, _moduleName) = (parent, moduleId, moduleName);

    /// <summary>Raised on every phase change and every counter increment. Carries a live snapshot.</summary>
    public event Action<ScanProgress>? Updated;

    /// <summary>Current snapshot without waiting for an event (a child answers with its parent's).</summary>
    public ScanProgress Snapshot => _parent?.Snapshot ??
        new(_phase, _activity, Interlocked.Read(ref _itemsProcessed), Interlocked.Read(ref _hits));

    /// <summary>Modules collecting right now (id → its current activity line) — pulled, never pushed.</summary>
    public IReadOnlyDictionary<string, string> RunningModules =>
        new Dictionary<string, string>(_running, StringComparer.Ordinal);

    /// <summary>Modules that have finished (any outcome) — lets a poller catch one that started and ended between ticks.</summary>
    public IReadOnlyCollection<string> FinishedModules => _finished.Keys.ToArray();

    /// <summary>ScanRunner only — the child a collector reports through; registers it as running.</summary>
    internal ProgressBroadcaster ForModule(string moduleId, string displayName)
    {
        _running[moduleId] = "";
        return new ProgressBroadcaster(this, moduleId, displayName);
    }

    /// <summary>ScanRunner only — the module left the running set.</summary>
    internal void EndModule(string moduleId)
    {
        _finished[moduleId] = 0;
        _running.TryRemove(moduleId, out _);
    }

    /// <summary>Transition to a new logical phase (§13.2 discrete checkpoints). ScanRunner's to call
    /// and no one else's: it names the MODULE(S). Clears the activity line, which belonged to the module
    /// that just finished. On a per-module child it is treated as <see cref="SetActivity"/>.</summary>
    public void SetPhase(string phase)
    {
        if (_parent is not null)
        {
            SetActivity(phase);
            return;
        }
        _phase = phase;
        _activity = "";
        Emit();
    }

    /// <summary>What the running module is doing right now — the sub-artifact it is on, the directory
    /// it is walking. This is what a collector calls; it must never overwrite the phase.
    ///
    /// It used to: nineteen collectors called <see cref="SetPhase"/> with their own label, so three
    /// different modules all announced "Artifact Carving" and an operator watching File Types hash a
    /// home directory was told the scan was carving. Worse, a long collector said nothing at all
    /// between those announcements, so the phase, the counters and the log all sat frozen for as long
    /// as the module ran, which reads as a hung scan.</summary>
    public void SetActivity(string activity)
    {
        if (_parent is not null)
        {
            _parent.SetModuleActivity(_moduleId, _moduleName, activity ?? "");
            return;
        }
        _activity = activity ?? "";
        Emit();
    }

    /// <summary>Increment the real items-processed counter as artifacts are parsed.</summary>
    public void ReportItems(long delta = 1)
    {
        if (_parent is not null)
        {
            _parent.ReportItems(delta);
            return;
        }
        Interlocked.Add(ref _itemsProcessed, delta);
        Emit();
    }

    /// <summary>Increment the real hits/alert counter the instant an IoC is spotted.</summary>
    public void ReportHits(long delta = 1)
    {
        if (_parent is not null)
        {
            _parent.ReportHits(delta);
            return;
        }
        Interlocked.Add(ref _hits, delta);
        Emit();
    }

    private void SetModuleActivity(string moduleId, string moduleName, string activity)
    {
        // A straggling worker thread of a module that already ended must not resurrect it or the activity line.
        if (!_running.TryGetValue(moduleId, out var previous))
            return;
        _running.TryUpdate(moduleId, activity, previous);
        // With several modules running, the last writer names itself so the one activity line says whose work it is.
        _activity = activity.Length == 0 || _running.Count <= 1 ? activity : $"{moduleName}: {activity}";
        Emit();
    }

    private void Emit() => Updated?.Invoke(Snapshot);
}
