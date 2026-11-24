namespace ForenSight.Modules.Common;

/// <summary>
/// Gateway #18 (docs/decisions/scan-templates.md §6.1 point 2): reads the embedded default scan-
/// template catalog's raw JSON text. This is the ONE seam bridging ForenSight.Core's
/// <c>TemplateResolver</c> (pure data-in/data-out — it never touches an assembly's embedded
/// resources itself) to the embedded catalog, which must live in ForenSight.Modules per this
/// project's existing embedded-resource precedent (<c>FileCategoryCatalog</c>/file-categories.json)
/// — Core cannot embed a Modules-project resource without a circular project reference. Mirrors how
/// <c>ModuleRegistration</c> bridges Core's <c>ModuleRegistry</c> to the real module set: the actual
/// composition (Core type + Modules data) happens at the ForenSight.Cli call site, not in either
/// project alone.
/// </summary>
public static class ScanTemplateCatalogSource
{
    private const string EmbeddedResourceName = "ForenSight.Modules.Resources.scan-templates.json";

    public static string ReadEmbeddedJson()
    {
        var assembly = typeof(ScanTemplateCatalogSource).Assembly;
        using var stream = assembly.GetManifestResourceStream(EmbeddedResourceName)
            ?? throw new InvalidOperationException($"Embedded catalogue '{EmbeddedResourceName}' not found.");
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
