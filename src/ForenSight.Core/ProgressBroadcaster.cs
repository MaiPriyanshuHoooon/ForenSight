namespace ForenSight.Core;

/// <summary>
/// A real-telemetry progress snapshot (Planning.md §13.2). Indeterminate by design:
/// there is NO percentage and NO known total — only the live phase name and the real
/// counts of items processed and hits found so far.
/// </summary>
/// <param name="Phase">Current logical phase (Initialization, Command Execution, Artifact Carving, Report Generation).</param>
/// <param name="ItemsProcessed">Real count of items parsed so far.</param>
/// <param name="Hits">Real count of IoC/alert flags spotted so far.</param>
public readonly record struct ScanProgress(string Phase, long ItemsProcessed, long Hits);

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

    /// <summary>Raised on every phase change and every counter increment. Carries a live snapshot.</summary>
    public event Action<ScanProgress>? Updated;

    /// <summary>Current snapshot without waiting for an event.</summary>
    public ScanProgress Snapshot =>
        new(_phase, Interlocked.Read(ref _itemsProcessed), Interlocked.Read(ref _hits));

    /// <summary>Transition to a new logical phase (§13.2 discrete checkpoints).</summary>
    public void SetPhase(string phase)
    {
        _phase = phase;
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
