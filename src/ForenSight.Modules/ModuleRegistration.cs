using ForenSight.Core;
using ForenSight.Modules.Analyzers;
using ForenSight.Modules.Crossplatform;
using ForenSight.Modules.Linux;
using ForenSight.Modules.MacOS;
using ForenSight.Modules.Mobile.Android;
using ForenSight.Modules.Mobile.Ios;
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
        // Phone triage (Gateways #26/#27): offered only for a --device target, never in a computer run.
        registry.Register(new AndroidPhoneModule());
        registry.Register(new AndroidSyslogsModule());
        registry.Register(new IosPhoneModule());
        registry.Register(new IosSysdiagnoseModule());
        registry.RegisterAnalyzer(new KeywordHashAnalyzerModule());
        registry.RegisterAnalyzer(new EncryptionSeverityAnalyzer());
        registry.RegisterAnalyzer(new LiveIocAnalyzer());
        registry.RegisterAnalyzer(new OsArtifactRiskAnalyzer());
        // R3-6: gives a carved body back its filename from a deleted $MFT record's cluster runs.
        // Must be an analyzer, not a collector step — the records it needs are stamped system noise
        // and removed AFTER this stage, so this is the only layer that can still see them.
        registry.RegisterAnalyzer(new CarvedNameAnalyzer());
        return registry;
    }
}
