using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Windows;

namespace ForenSight.Modules;

/// <summary>
/// The one place the shipped module set is registered onto a <see cref="ModuleRegistry"/>.
/// <see cref="ForenSight.Core.ModuleRegistry.CreateDefault"/> can't pre-seed this itself
/// (Core can't reference Modules without a circular project reference), so both the CLI and
/// the GUI call this identical extension method as their composition root — the actual
/// "no divergent code paths" guarantee from Planning.md §19: there is exactly one list of
/// modules to fall out of sync, and it lives here, not copy-pasted per caller.
/// </summary>
public static class ModuleRegistration
{
    public static ModuleRegistry RegisterDefaults(this ModuleRegistry registry)
    {
        registry.Register(new OsMetricsModule());
        registry.Register(new BrowserArtifactsModule());
        registry.Register(new FileCategoryModule());
        registry.Register(new EncryptionDetectionModule());
        registry.Register(new LiveIocModule());
        registry.Register(new RamAcquisitionModule());
        registry.Register(new ContentExtractionModule());
        registry.Register(new DeletedFileRecoveryModule());
        registry.Register(new CarvingModule());
        registry.Register(new WindowsArtifactsModule());
        registry.Register(new WindowsArtifactsLabModule());
        registry.Register(new WindowsEventLogsModule());
        registry.Register(new WindowsEventLogsLabModule());
        registry.Register(new MacArtifactsModule());
        registry.Register(new MacArtifactsLabModule());
        registry.Register(new LinuxArtifactsModule());
        registry.Register(new LinuxArtifactsLabModule());
        registry.Register(new LinuxContainersModule());
        registry.Register(new LinuxContainersLabModule());
        registry.RegisterAnalyzer(new KeywordHashAnalyzerModule());
        registry.RegisterAnalyzer(new EncryptionSeverityAnalyzer());
        registry.RegisterAnalyzer(new LiveIocAnalyzer());
        registry.RegisterAnalyzer(new OsArtifactRiskAnalyzer());
        // Registered LAST: it correlates the findings the other analyzers and every collector
        // produced, so it must see a fully populated store.
        registry.RegisterAnalyzer(new MachinePostureAnalyzer());
        return registry;
    }
}
