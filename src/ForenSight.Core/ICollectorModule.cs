namespace ForenSight.Core;

/// <summary>
/// A collector: extracts structured <see cref="Fact"/>s from the target, nothing more.
/// Collectors emit facts only — no scoring, no severity, no judgment (Planning.md §6).
///
/// A cross-platform "parent" module (one registry entry) may fan out internally to per-OS
/// sub-collectors; from the registry's view it is still a single <see cref="ICollectorModule"/>
/// whose <see cref="SupportedOs"/> lists every OS it can serve.
/// </summary>
public interface ICollectorModule
{
    /// <summary>Stable dotted id, e.g. "crossplatform.osmetrics" or "windows.mft". The CLI/GUI
    /// address modules by this id; it never changes once shipped.</summary>
    string Id { get; }

    /// <summary>Human-readable name shown in the module list and report.</summary>
    string DisplayName { get; }

    /// <summary>Every host OS this module can collect on. The registry filters against
    /// <see cref="HostOsDetector.Current"/>; the UI renders only what survives that filter.</summary>
    IReadOnlySet<HostOs> SupportedOs { get; }

    /// <summary>
    /// True for a module that collects NOTHING outside Lab Mode — i.e. one whose
    /// <see cref="CollectAsync"/> opens with a <c>context.LabMode</c> guard and returns empty.
    /// Purely descriptive: this is NOT the gate (each module still enforces its own), it exists so
    /// the UI can group and label modules by mode instead of pattern-matching on module ids, and
    /// so adding a Lab module can't silently leave it mis-grouped.
    /// </summary>
    bool LabOnly => false;

    /// <summary>What this module reads: the computer (every module before phone triage), or a phone
    /// over USB (Gateways #26/#27). The registry filters on it the way it filters on
    /// <see cref="SupportedOs"/>, so a computer run never offers a phone module and vice versa.</summary>
    TargetKind TargetKind => TargetKind.Computer;

    /// <summary>
    /// The id of another module that collects EVERYTHING this one does, and more — so when both are
    /// selected for the same run, this one is redundant and <see cref="ScanRunner"/> skips it.
    /// Null (the default) for every module that has no such sibling.
    ///
    /// This is a claim about measured coverage, not about tiers, and it must be verified before it is
    /// declared. The two Windows tiers are the worked example of why: <c>windows.eventlogs.lab</c> IS
    /// a strict superset of <c>windows.eventlogs</c> — measured on the real host, every Live
    /// sub-artifact came back with an identical count from Lab (Logon Events 533/533, Process
    /// Execution 124/124, RDP Sessions 37/37, Service Installs 19/19) — so running both wrote 721
    /// duplicate facts into every full sweep. But <c>windows.artifacts</c> and
    /// <c>windows.artifacts.lab</c> are DISJOINT on the same host (Prefetch/Amcache/Shimcache vs.
    /// the $MFT walks), so a blanket "Lab supersedes Live" rule would have been wrong and would have
    /// silently dropped twelve artifacts. Declare it per module, from measurement.
    /// </summary>
    string? SupersededBy => null;

    /// <summary>Which shared resources this module holds for THIS run (it may depend on opt-ins), so
    /// the scheduler never overlaps two holders of the same one (docs/manual/13-architecture.md §13.7a).</summary>
    ModuleLoad LoadFor(CollectionContext context) => ModuleLoad.None;

    /// <summary>
    /// Collect facts from the target. MUST be read-only toward the target and MUST return
    /// an empty result set cleanly on an unsupported OS — never throw, never blindly execute
    /// a wrong-OS code path (§4 runtime OS gating). Report real telemetry and any side effects
    /// through <paramref name="context"/> as work happens.
    /// </summary>
    Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken);
}

/// <summary>Resources a collector holds while it runs — see <see cref="ICollectorModule.LoadFor"/>.</summary>
[Flags]
public enum ModuleLoad
{
    None = 0,
    /// <summary>Walks a whole volume (full $MFT / journal / surface): memory- and seek-heavy.</summary>
    VolumeScan = 1,
    /// <summary>Writes gigabytes into --output (RAM image, carved/, pagefile export).</summary>
    BulkOutput = 2,
    /// <summary>Order of volatility: runs first and alone, before any sibling touches the host.</summary>
    VolatileFirst = 4,
}
