namespace ForenSight.Core;

/// <summary>
/// Run-scoped inputs and sinks handed to a collector. One-directional: the collector
/// READS <see cref="TargetPath"/> and pushes results/telemetry into these sinks. Nothing
/// here flows back toward the target (Planning.md §2.4).
/// </summary>
public sealed class CollectionContext
{
    /// <summary>The target volume/path to read (read-only). Resolve OS locations via
    /// <c>Environment.GetFolderPath</c>, never hardcoded absolute paths (§3).</summary>
    public required string TargetPath { get; init; }

    /// <summary>The report output directory — the ONLY location a collector may write to.</summary>
    public required string OutputDirectory { get; init; }

    /// <summary>Live Triage (default) vs Lab Mode (§2.4). Live does fast metadata/hash only;
    /// Lab unlocks heavy analysis meant to run later at HQ.</summary>
    public bool LabMode { get; init; }

    /// <summary>Real-telemetry sink. Collectors push actual item/hit counts and phase changes.</summary>
    public required ProgressBroadcaster Progress { get; init; }

    /// <summary>Side-effect disclosure sink. Collectors record every spawned PID, elevation
    /// used, raw-volume handle, and CLI child so the report can embed it (§4).</summary>
    public required FootprintLog Footprint { get; init; }

    /// <summary>The detected host OS, for convenience inside a collector. Defaults to the
    /// live-detected host; init-settable so tests can pin a specific OS without a real host.</summary>
    public HostOs HostOs { get; init; } = HostOsDetector.Current;

    /// <summary>Base directory of the tool's own sidecar data (keywords/, hashsets/, yara/ …) —
    /// the USB-sidecar model, same default and meaning as <see cref="AnalysisContext.SidecarBaseDirectory"/>.
    /// A collector consults this ONLY for read-only tool-media lookups (e.g. the MAG24 size
    /// prefilter derived from loaded known-bad hashsets); it is never a target path.</summary>
    public string SidecarBaseDirectory { get; init; } = AppContext.BaseDirectory;
}
