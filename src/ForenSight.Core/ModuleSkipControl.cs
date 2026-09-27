namespace ForenSight.Core;

/// <summary>Lets a caller (the GUI's per-module Skip) abandon ONE running module without touching the
/// scan-wide cancellation token that Cancel() uses — the scan-wide token aborts the whole run; this one
/// abandons a single module and the run continues. Several modules can collect at once, so every token
/// is keyed by module id (<see cref="Begin"/>/<see cref="End"/>), and a skip click that lands after that
/// module has already finished on its own is inert rather than reaching into whatever runs next.
///
/// Thread-safe: the GUI calls <see cref="RequestSkip"/> from the UI thread while ScanRunner's
/// dispatcher calls Begin/End from its own tasks.</summary>
public sealed class ModuleSkipControl
{
    private readonly object _gate = new();
    private readonly Dictionary<string, CancellationTokenSource> _running = new(StringComparer.Ordinal);

    /// <summary>ScanRunner only — registers the token for the module about to run.</summary>
    internal CancellationTokenSource Begin(string moduleId, CancellationToken scanToken)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
        lock (_gate)
            _running[moduleId] = cts;
        return cts;
    }

    /// <summary>ScanRunner only — called once that module's dispatch (success, failure, or skip) is
    /// over, so a skip click that lands after this can never bleed into another module.</summary>
    internal void End(string moduleId, CancellationTokenSource cts)
    {
        lock (_gate)
        {
            if (_running.TryGetValue(moduleId, out var current) && ReferenceEquals(current, cts))
                _running.Remove(moduleId);
        }
        cts.Dispose();
    }

    /// <summary>Cancels only <paramref name="moduleId"/>, if it is running. Returns false for a stale
    /// click — that module is not running (it already finished on its own), which the caller should
    /// just ignore rather than treat as an error.</summary>
    public bool RequestSkip(string moduleId)
    {
        lock (_gate)
        {
            if (!_running.TryGetValue(moduleId, out var cts))
                return false;
            cts.Cancel();
            return true;
        }
    }
}
