namespace ForenSight.Core;

/// <summary>
/// The single source of truth for which modules exist and which apply to this host.
/// The CLI and (later) the GUI render ONLY what this exposes — no OS checks are
/// hardcoded downstream (Planning.md §2.4, §5). OS detection lives here.
/// </summary>
public sealed class ModuleRegistry
{
    private readonly List<ICollectorModule> _modules = new();

    /// <summary>Register a collector. Duplicate ids are rejected.</summary>
    public ModuleRegistry Register(ICollectorModule module)
    {
        ArgumentNullException.ThrowIfNull(module);
        if (_modules.Any(m => string.Equals(m.Id, module.Id, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException($"Duplicate module id '{module.Id}'.", nameof(module));
        _modules.Add(module);
        return this;
    }

    /// <summary>All registered modules, regardless of host OS.</summary>
    public IReadOnlyList<ICollectorModule> All => _modules;

    /// <summary>
    /// Modules applicable to the given host OS (defaults to the detected host).
    /// Later filtering by license tier and live-vs-offline target hangs off this same
    /// method — add parameters here so the seam stays in one place, never in the UI.
    /// </summary>
    public IReadOnlyList<ICollectorModule> ForHost(HostOs? os = null)
    {
        var target = os ?? HostOsDetector.Current;
        return _modules.Where(m => m.SupportedOs.Contains(target)).ToArray();
    }

    /// <summary>Find a module by exact (case-insensitive) id, or null.</summary>
    public ICollectorModule? Find(string id) =>
        _modules.FirstOrDefault(m => string.Equals(m.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Base registry, pre-seeded with the modules that live inside Core itself (currently
    /// just the smoke-test placeholder). Real collector modules live in ForenSight.Modules,
    /// which references Core for the contract types — Core cannot reference them back
    /// without a circular project reference, so the actual composition root (registering
    /// every shipped module onto this instance) is ForenSight.Cli's Program.cs, shared
    /// identically by the future GUI (§19 CLI-first, no divergent code paths).
    /// </summary>
    public static ModuleRegistry CreateDefault()
    {
        var registry = new ModuleRegistry();
        registry.Register(new NoOpModule());
        return registry;
    }
}
