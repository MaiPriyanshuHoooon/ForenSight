namespace ForenSight.Core;

/// <summary>
/// A real-telemetry progress snapshot (Planning.md §13.2). Indeterminate by design:
/// there is NO percentage and NO known total — only the live phase name and the real
/// counts of items processed and hits found so far.
/// </summary>
/// <param name="Phase">Which module the run is on, owned by <see cref="ScanRunner"/> alone
/// (Initialization, "Collecting: File Types", Analysis, Report Generation).</param>
/// <param name="Activity">What that module is doing RIGHT NOW, owned by the collector — a
/// sub-artifact name, a directory being walked, a carve position. Empty between modules.</param>
/// <param name="ItemsProcessed">Real count of items parsed so far.</param>
/// <param name="Hits">Real count of IoC/alert flags spotted so far.</param>
public readonly record struct ScanProgress(string Phase, string Activity, long ItemsProcessed, long Hits);

/// <summary>
/// Streams real scan telemetry to any subscriber (CLI stdout now, GUI later). No fake
/// percentages, no artificial delays, no implied total — collectors push actual counts
/// as work happens (§13.2). Thread-safe; collectors may report from worker threads.
/// </summary>
public sealed class ProgressBroadcaster
{
    private long _itemsProcessed;
    private long _hits;
    private volatile string _phase = "Idle";
    private volatile string _activity = "";

    /// <summary>Raised on every phase change and every counter increment. Carries a live snapshot.</summary>
    public event Action<ScanProgress>? Updated;

    /// <summary>Current snapshot without waiting for an event.</summary>
    public ScanProgress Snapshot =>
        new(_phase, _activity, Interlocked.Read(ref _itemsProcessed), Interlocked.Read(ref _hits));

    /// <summary>Transition to a new logical phase (§13.2 discrete checkpoints). ScanRunner's to call
    /// and no one else's: it names the MODULE. Clears the activity line, which belonged to the module
    /// that just finished.</summary>
    public void SetPhase(string phase)
    {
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
        _activity = activity ?? "";
        Emit();
    }

    /// <summary>Increment the real items-processed counter as artifacts are parsed.</summary>
    public void ReportItems(long delta = 1)
    {
        Interlocked.Add(ref _itemsProcessed, delta);
        Emit();
    }

    /// <summary>Increment the real hits/alert counter the instant an IoC is spotted.</summary>
    public void ReportHits(long delta = 1)
    {
        Interlocked.Add(ref _hits, delta);
        Emit();
    }

    private void Emit() => Updated?.Invoke(Snapshot);
}
