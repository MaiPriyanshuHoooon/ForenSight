namespace ForenSight.Core;

/// <summary>Lets a caller (the GUI's "Skip module" button) abandon whichever module ScanRunner is
/// CURRENTLY collecting, without touching the scan-wide cancellation token that Cancel() uses — the
/// scan-wide token aborts the whole run; this one abandons a single module and the run continues onto
/// the next. ScanRunner links a fresh token per module (<see cref="Begin"/>/<see cref="End"/>) so a
/// skip click that lands after a module has already finished on its own is inert rather than reaching
/// forward into whichever module runs next.
///
/// Thread-safe: the GUI calls <see cref="RequestSkip"/> from the UI thread while ScanRunner's
/// collection loop calls Begin/End from its own background task.</summary>
public sealed class ModuleSkipControl
{
    private readonly object _gate = new();
    private CancellationTokenSource? _current;

    /// <summary>ScanRunner only — registers the token for the module about to run.</summary>
    internal CancellationTokenSource Begin(CancellationToken scanToken)
    {
        var cts = CancellationTokenSource.CreateLinkedTokenSource(scanToken);
        lock (_gate)
            _current = cts;
        return cts;
    }

    /// <summary>ScanRunner only — called once that module's dispatch (success, failure, or skip) is
    /// over, so a skip click that lands after this can never bleed into the next module.</summary>
    internal void End(CancellationTokenSource cts)
    {
        lock (_gate)
        {
            if (ReferenceEquals(_current, cts))
                _current = null;
        }
        cts.Dispose();
    }

    /// <summary>Cancels only the module currently registered, if any. Returns false for a stale click —
    /// nothing was running to skip (the module already finished on its own between the click and this
    /// call), which the caller should just ignore rather than treat as an error.</summary>
    public bool RequestSkip()
    {
        lock (_gate)
        {
            if (_current is null)
                return false;
            _current.Cancel();
            return true;
        }
    }
}
