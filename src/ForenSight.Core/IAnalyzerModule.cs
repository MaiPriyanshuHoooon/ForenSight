namespace ForenSight.Core;

/// <summary>
/// Run-scoped inputs and sinks handed to an analyzer (docs/decisions/keyword-hash.md §0/§5 #1).
/// Analyzers are OS-agnostic and have ZERO target access by construction — unlike
/// <see cref="CollectionContext"/>, there is deliberately no <c>TargetPath</c> here. The only
/// inputs are facts already sitting in the ephemeral store, and local sidecar list/hashset/rule
/// files shipped on the tool's own media (never the target, never the network).
/// </summary>
public sealed class AnalysisContext
{
    /// <summary>Every fact collected so far for this run (<see cref="EphemeralFactStore.All"/>).
    /// An analyzer reads this and this alone — it never opens a target file itself.</summary>
    public required IReadOnlyList<Fact> Facts { get; init; }

    /// <summary>Live Triage (default) vs Lab Mode — Lab unlocks document text extraction,
    /// `--hash-all`, and external list/rule overrides on top of the sidecar defaults.</summary>
    public bool LabMode { get; init; }

    /// <summary>Real-telemetry sink. Analyzers push actual items-processed and live hit counts
    /// as findings are emitted (§13.2 — no fake percentages, no implied total).</summary>
    public required ProgressBroadcaster Progress { get; init; }

    /// <summary>Side-effect disclosure sink — loaded sidecar file names + SHA-256 + currency
    /// stamps, YARA child PIDs, absent-binary/rules skips, and known-good suppression counts all
    /// go here (docs/decisions/keyword-hash.md §0.2/§4A/§4B).</summary>
    public required FootprintLog Footprint { get; init; }

    /// <summary>Base directory to resolve sidecar `keywords/`, `keywords-regex/`, `hashsets/`,
    /// and `yara-rules/` folders from. Defaults to the running binary's own directory (the USB
    /// sidecar model); overridable so tests can point at a synthetic fixture tree without an env
    /// var dance.</summary>
    public string SidecarBaseDirectory { get; init; } = AppContext.BaseDirectory;

    /// <summary>This scan's shared sidecar digests (started at scan start). Null outside a scan run —
    /// callers then hash on demand.</summary>
    public SidecarDigests? SidecarDigests { get; init; }

    /// <summary>Objects one analyzer builds and a later one reuses within this scan (the loaded hashsets,
    /// parsed once instead of once per analyzer). ScanRunner owns it and disposes its values after analysis;
    /// null outside a real scan, where each analyzer builds and disposes its own.</summary>
    public System.Collections.Concurrent.ConcurrentDictionary<string, Lazy<object>>? ScanMemo { get; init; }

    /// <summary>This run's scratch root on the output media (<see cref="CollectionContext.ScratchRootFor"/>). ScanRunner
    /// always sets it; null only in in-process test harnesses.</summary>
    public string? ScratchDirectory { get; init; }

    /// <summary>Worker threads for a module's inner CPU/IO loops (hashing, YARA lanes). ScanRunner sets the resolved
    /// value; contexts built outside it keep the old fixed default of up to 4.</summary>
    public int Workers { get; init; } = Math.Clamp(Environment.ProcessorCount, 1, 4);

    /// <summary>The operator's explicit --workers value only; null = auto, so core-scaled loops keep their own formula.</summary>
    public int? WorkerCap { get; init; }

    /// <summary>The worker count this run used and why, for the report. Null outside ScanRunner.</summary>
    public (int Cap, string Reason)? WorkerThreads { get; init; }

    /// <summary>A core-scaled loop's own degree, lowered to the operator's --workers when one was given.</summary>
    public int CapWorkers(int formula) => WorkerCap is { } c ? Math.Min(formula, c) : formula;
}

/// <summary>
/// An analyzer: consumes already-collected <see cref="Fact"/>s from the ephemeral store and
/// emits scored finding facts. Analyzers NEVER touch the target system directly (that is a
/// collector's job) and are the only layer permitted to set <see cref="Fact.Severity"/>
/// (Planning.md §6, docs/decisions/keyword-hash.md §0/§5 #1).
/// </summary>
public interface IAnalyzerModule
{
    /// <summary>Stable dotted id, e.g. "analyzers.keywordhash".</summary>
    string Id { get; }

    /// <summary>Human-readable name shown in the module list and report.</summary>
    string DisplayName { get; }

    /// <summary>
    /// Analyze <paramref name="context"/>'s facts and return scored finding facts. MUST NOT
    /// touch the target system, MUST NOT write anywhere but through <paramref name="context"/>'s
    /// sinks, and MUST treat every matched value as untrusted (bounded regex, parameterized
    /// storage downstream).
    /// </summary>
    Task<IReadOnlyList<Fact>> AnalyzeAsync(AnalysisContext context, CancellationToken cancellationToken);

    /// <summary>Called once at scan start (before collection) with empty <see cref="AnalysisContext.Facts"/> so an analyzer can
    /// start fact-independent work (e.g. compiling YARA rules) that overlaps collection. Must not block; park started work in
    /// <see cref="AnalysisContext.ScanMemo"/> as a Task — ScanRunner awaits those before the scratch root is purged.</summary>
    void Prepare(AnalysisContext context, CancellationToken cancellationToken = default) { }
}
