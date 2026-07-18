using ForenSight.Core;
using ForenSight.Modules.Common;

namespace ForenSight.Modules.Crossplatform;

/// <summary>
/// File Category Scanner — Gateway Review #3 (docs/gateways/file-category.md), approved
/// 2026-07-17, Option C (embedded JSON catalog + Lab-Mode external override, single-pass
/// targeted parallel walk, magic-number confirm on name/path candidates only). One
/// registry-visible parent module whose facts are partitioned into per-category sub-artifacts
/// (SubArtifact = the catalog category, e.g. "Crypto Wallet Files") so the report's
/// data-driven three-level nav picks each category up automatically — mirrors
/// OsMetricsModule/BrowserArtifactsModule's parent-module shape, but fans out by CATALOG
/// CATEGORY rather than by per-OS sub-collector, since the walk engine itself is genuinely
/// cross-platform (only the catalog's root-resolution differs per OS).
///
/// v1 ships the 11 non-browser OUTRIDER categories (gateway §5 #5); Web Browsers are Gateway
/// #2's (crossplatform.browser), never duplicated here.
/// </summary>
public sealed class FileCategoryModule : ICollectorModule
{
    public string Id => "crossplatform.filecategory";
    public string DisplayName => "File Categories";

    public IReadOnlySet<HostOs> SupportedOs { get; } =
        new HashSet<HostOs> { HostOs.Windows, HostOs.MacOS, HostOs.Linux };

    public async Task<IReadOnlyList<Fact>> CollectAsync(CollectionContext context, CancellationToken cancellationToken)
    {
        // Runtime OS gate (§4): return empty cleanly on an unsupported host, never throw.
        if (!SupportedOs.Contains(context.HostOs))
            return Array.Empty<Fact>();

        context.Progress.SetPhase("Artifact Carving");

        return await FileCategoryEngine.ScanAsync(Id, context, cancellationToken);
    }
}
