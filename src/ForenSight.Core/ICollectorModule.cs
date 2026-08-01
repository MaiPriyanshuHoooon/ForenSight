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

    /// <summary>
    /// Collect facts from the target. MUST be read-only toward the target and MUST return
    /// an empty result set cleanly on an unsupported OS — never throw, never blindly execute
    /// a wrong-OS code path (§4 runtime OS gating). Report real telemetry and any side effects
    /// through <paramref name="context"/> as work happens.
    /// </summary>
    Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken);
}
