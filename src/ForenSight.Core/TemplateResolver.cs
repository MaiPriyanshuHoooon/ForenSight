using System.Text.Json;

namespace ForenSight.Core;

/// <summary>One resolved <c>--template</c> lookup, or a clear failure reason (§4 point 9 — malformed
/// template JSON must produce a clear CLI error, never a stack trace).</summary>
public sealed record TemplateResolution(bool Ok, string? ErrorMessage, ScanTemplate? Template)
{
    public static TemplateResolution Fail(string message) => new(false, message, null);
    public static TemplateResolution Success(ScanTemplate template) => new(true, null, Normalize(template));

    private static ScanTemplate Normalize(ScanTemplate t) => t with
    {
        ModuleIds = t.ModuleIds ?? new List<string>(),
        Flags = t.Flags ?? new Dictionary<string, bool>(),
        KeywordRules = t.KeywordRules ?? new List<string>(),
    };
}

/// <summary>Result of expanding a resolved template's module-id list against the live registry
/// (§4 point 2 — the degrade requirement). <see cref="Runnable"/> is what actually gets passed to
/// <see cref="ScanRunner"/>; <see cref="SkippedIds"/> are template-named ids that are NOT in
/// <c>ModuleRegistry.ForHost(os, entitlement)</c>'s returned set (unentitled OR unsupported-OS OR
/// simply unknown to this build) — never a hard failure of the whole run.</summary>
public sealed record TemplateExpansion(IReadOnlyList<ICollectorModule> Runnable, IReadOnlyList<string> SkippedIds);

/// <summary>
/// Gateway #18 (docs/gateways/scan-templates.md §6.1, Option B) — small, auditable, pure data-in/
/// data-out (§5's own framing). Takes a <c>--template &lt;id-or-path&gt;</c> value + the sidecar
/// base dir + the embedded default catalog's JSON text, and resolves ONE <see cref="ScanTemplate"/>
/// or a clear failure. Never touches the target system; never grants module access itself — see
/// <see cref="Expand"/>, which is the only place a template's module-id list meets the real
/// registry gate.
/// </summary>
public static class TemplateResolver
{
    /// <summary>USB override catalog, relative to the sidecar base directory (§6.1 point 3 — same
    /// "USB override folder searched first" precedent as the keyword/hashset/yara sidecar folders,
    /// under a new templates/ subfolder). Filename matches Planning.md §13.1's own
    /// "triage_profile.json" naming.</summary>
    private const string UsbCatalogRelativePath = "templates/triage_profile.json";

    /// <summary>
    /// Resolution order (§6.1 point 3 / project brief order a-d):
    /// (a) a matching id in the USB override catalog (&lt;sidecar&gt;/templates/triage_profile.json);
    /// (b) a matching id in the embedded default catalog;
    /// (c) <paramref name="templateArg"/> treated as a literal filesystem path to a single-template
    ///     JSON file;
    /// (d) none of the above — a clear error, never a silent fallback.
    /// </summary>
    public static TemplateResolution Resolve(string templateArg, string? sidecarBaseDirectory, string embeddedCatalogJson)
    {
        if (string.IsNullOrWhiteSpace(templateArg))
            return TemplateResolution.Fail("No --template value supplied.");

        var sidecar = sidecarBaseDirectory ?? AppContext.BaseDirectory;
        var usbCatalogPath = Path.Combine(sidecar, UsbCatalogRelativePath.Replace('/', Path.DirectorySeparatorChar));

        // (a) USB override catalog, searched first.
        if (File.Exists(usbCatalogPath))
        {
            var (usbCatalog, usbError) = TryParseCatalogFile(usbCatalogPath);
            if (usbError is not null)
                return TemplateResolution.Fail($"USB template catalog '{usbCatalogPath}' is invalid JSON: {usbError}");
            var fromUsb = FindById(usbCatalog, templateArg);
            if (fromUsb is not null)
                return TemplateResolution.Success(fromUsb);
        }

        // (b) embedded default catalog.
        var (embedded, embeddedError) = TryParseCatalogJson(embeddedCatalogJson);
        if (embeddedError is not null)
            return TemplateResolution.Fail($"Embedded default template catalog is invalid JSON: {embeddedError}");
        var fromEmbedded = FindById(embedded, templateArg);
        if (fromEmbedded is not null)
            return TemplateResolution.Success(fromEmbedded);

        // (c) literal filesystem path to a single-template JSON file.
        if (File.Exists(templateArg))
        {
            var (single, singleError) = TryParseSingleTemplateFile(templateArg);
            if (singleError is not null)
                return TemplateResolution.Fail($"Template file '{templateArg}' is invalid JSON: {singleError}");
            if (single is not null)
                return TemplateResolution.Success(single);
        }

        // (d) nothing matched.
        return TemplateResolution.Fail(
            $"Unknown template '{templateArg}'. Not found by id in '{usbCatalogPath}' (if present), " +
            "not found by id in the embedded default catalog, and not a readable single-template JSON file path.");
    }

    /// <summary>
    /// Every template in the catalog — the embedded default catalog plus any USB override/addition
    /// catalog, merged by id with the SAME USB-wins precedence <see cref="Resolve"/> already applies
    /// per-id (point (a) before (b)). Used by the GUI template picker, which needs the whole list
    /// rather than one resolved id. Preserves the embedded catalog's own ordering; a USB-only template
    /// (an id not already in the embedded catalog) is appended at the end.
    /// </summary>
    public static IReadOnlyList<ScanTemplate> LoadAll(string? sidecarBaseDirectory, string embeddedCatalogJson)
    {
        var (embedded, embeddedError) = TryParseCatalogJson(embeddedCatalogJson);
        if (embeddedError is not null)
            throw new InvalidOperationException($"Embedded default template catalog is invalid JSON: {embeddedError}");

        var result = new List<ScanTemplate>(embedded?.Templates ?? new List<ScanTemplate>());

        var sidecar = sidecarBaseDirectory ?? AppContext.BaseDirectory;
        var usbCatalogPath = Path.Combine(sidecar, UsbCatalogRelativePath.Replace('/', Path.DirectorySeparatorChar));
        if (File.Exists(usbCatalogPath))
        {
            var (usbCatalog, usbError) = TryParseCatalogFile(usbCatalogPath);
            if (usbError is not null)
                return result;

            foreach (var t in usbCatalog?.Templates ?? new List<ScanTemplate>())
            {
                var idx = result.FindIndex(x => string.Equals(x.Id, t.Id, StringComparison.OrdinalIgnoreCase));
                if (idx >= 0)
                    result[idx] = t; // USB override, same id-precedence as Resolve's USB-first lookup
                else
                    result.Add(t); // USB-only addition
            }
        }

        return result;
    }

    /// <summary>
    /// Expand a resolved template's module-id list against the live registry (§4 point 2, the new
    /// degrade requirement). Deduplicates ids (first-seen order, same reasoning as the existing -m
    /// comma-list dedupe in Program.cs). Never a second access-control path (§4 point 1) — the sole
    /// authority for "is this id runnable" is <paramref name="registry"/>.ForHost(os, entitlement).
    /// </summary>
    public static TemplateExpansion Expand(ScanTemplate template, ModuleRegistry registry, HostOs os, IModuleEntitlement entitlement)
    {
        ArgumentNullException.ThrowIfNull(registry);
        ArgumentNullException.ThrowIfNull(entitlement);

        var runnableById = registry.ForHost(os, entitlement)
            .ToDictionary(m => m.Id, m => m, StringComparer.OrdinalIgnoreCase);

        var runnable = new List<ICollectorModule>();
        var skipped = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var id in template.ModuleIdsOrEmpty)
        {
            if (!seen.Add(id))
                continue; // same-id dedupe as the existing -m comma-list handling
            if (runnableById.TryGetValue(id, out var module))
                runnable.Add(module);
            else
                skipped.Add(id);
        }

        return new TemplateExpansion(runnable, skipped);
    }

    private static ScanTemplate? FindById(ScanTemplateCatalog? catalog, string id) =>
        catalog?.Templates?.FirstOrDefault(t => string.Equals(t.Id, id, StringComparison.OrdinalIgnoreCase));

    private static (ScanTemplateCatalog? Catalog, string? Error) TryParseCatalogFile(string path)
    {
        try
        {
            return TryParseCatalogJson(File.ReadAllText(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (null, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private static (ScanTemplateCatalog? Catalog, string? Error) TryParseCatalogJson(string json)
    {
        try
        {
            var catalog = JsonSerializer.Deserialize(json, ForenSightJsonContext.Default.ScanTemplateCatalog);
            return (catalog, null);
        }
        catch (JsonException ex)
        {
            return (null, ex.Message);
        }
    }

    private static (ScanTemplate? Template, string? Error) TryParseSingleTemplateFile(string path)
    {
        try
        {
            var json = File.ReadAllText(path);
            var template = JsonSerializer.Deserialize(json, ForenSightJsonContext.Default.ScanTemplate);
            if (template is null || string.IsNullOrWhiteSpace(template.Id))
                return (null, "missing required 'id' field.");
            return (template, null);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return (null, ex.Message);
        }
    }
}
