namespace ForenSight.Core;

/// <summary>
/// The single source of truth for which modules exist and which apply to this host.
/// The CLI and (later) the GUI render ONLY what this exposes — no OS checks are
/// hardcoded downstream (Planning.md §2.4, §5). OS detection lives here.
/// </summary>
public sealed class ModuleRegistry
{
    private readonly List<ICollectorModule> _modules = new();
    private readonly List<IAnalyzerModule> _analyzers = new();

    /// <summary>Register a collector. Duplicate ids are rejected.</summary>
    public ModuleRegistry Register(ICollectorModule module)
    {
        ArgumentNullException.ThrowIfNull(module);
        if (_modules.Any(m => string.Equals(m.Id, module.Id, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"Duplicate module id '{module.Id}'.", nameof(module));
        _modules.Add(module);
        return this;
    }

    /// <summary>Register an analyzer. Duplicate ids are rejected. Analyzers are OS-agnostic
    /// (docs/decisions/keyword-hash.md §5 #1) — no host-OS filtering exists for this list, unlike
    /// <see cref="ForHost"/> for collectors.</summary>
    public ModuleRegistry RegisterAnalyzer(IAnalyzerModule analyzer)
    {
        ArgumentNullException.ThrowIfNull(analyzer);
        if (_analyzers.Any(a => string.Equals(a.Id, analyzer.Id, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"Duplicate analyzer id '{analyzer.Id}'.", nameof(analyzer));
        _analyzers.Add(analyzer);
        return this;
    }

    /// <summary>All registered collector modules, regardless of host OS.</summary>
    public IReadOnlyList<ICollectorModule> All => _modules;

    /// <summary>All registered analyzers.</summary>
    public IReadOnlyList<IAnalyzerModule> Analyzers => _analyzers;

    /// <summary>Find an analyzer by exact (case-insensitive) id, or null.</summary>
    public IAnalyzerModule? FindAnalyzer(string id) =>
        _analyzers.FirstOrDefault(a => string.Equals(a.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Modules applicable to the given host OS (defaults to the detected host).
    /// Later filtering by license tier and live-vs-offline target hangs off this same
    /// method — add parameters here so the seam stays in one place, never in the UI.
    /// </summary>
    public IReadOnlyList<ICollectorModule> ForHost(HostOs? os = null, TargetKind targetKind = TargetKind.Computer)
    {
        var target = os ?? HostOsDetector.Current;
        return _modules.Where(m => m.SupportedOs.Contains(target) && m.TargetKind == targetKind).ToArray();
    }

    /// <summary>
    /// Modules applicable to the host AND entitled by the verified licence (docs/decisions/licensing.md
    /// §7 Q6, LOCKED). This is the single licence-tier/LE gate — the registry reads the entitlement,
    /// nothing downstream adds a second ad-hoc check. FAIL-CLOSED (§7 M2): a null entitlement is a hard
    /// error, NOT "no filtering" — a caller that forgets it must not silently expose every module. The
    /// in-process test harness that genuinely wants no filtering passes
    /// <see cref="UnenforcedLicenseGate.Instance"/> on purpose (its <see cref="IModuleEntitlement.Allows"/>
    /// returns true), making that intent visible and greppable.
    /// </summary>
    public IReadOnlyList<ICollectorModule> ForHost(HostOs? os, IModuleEntitlement entitlement, TargetKind targetKind = TargetKind.Computer)
    {
        ArgumentNullException.ThrowIfNull(entitlement,
            "A licence entitlement is required. Pass a verified entitlement, or UnenforcedLicenseGate.Instance " +
            "for the in-process test harness — a null entitlement fails closed.");
        return ForHost(os, targetKind).Where(m => entitlement.Allows(m.Id)).ToArray();
    }

    /// <summary>Find a module by exact (case-insensitive) id, or null.</summary>
    public ICollectorModule? Find(string id) =>
        _modules.FirstOrDefault(m => string.Equals(m.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Base registry. Real collector modules live in ForenSight.Modules, which references Core
    /// for the contract types — Core cannot reference them back without a circular project
    /// reference, so the actual composition root (registering every shipped module onto this
    /// instance) is ForenSight.Cli's Program.cs, shared identically by the future GUI
    /// (§19 CLI-first, no divergent code paths). Nothing lives inside Core to pre-seed.
    /// </summary>
    public static ModuleRegistry CreateDefault() => new();
}
