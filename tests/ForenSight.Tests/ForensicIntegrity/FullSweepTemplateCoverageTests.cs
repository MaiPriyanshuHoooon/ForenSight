using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// "Full Forensic Sweep" has to mean every module, or its name lies to the operator.
///
/// It had drifted: the catalog listed 15 modules while the registry shipped 19, silently omitting
/// windows.eventlogs{,.lab} and linux.containers{,.lab}. Nothing failed — a template names module
/// ids as REQUESTS, and ModuleRegistry.ForHost stays the sole authority, so an absent id is simply
/// never asked for. An operator picking the most thorough template on a Linux host with Docker and
/// Podman running got no container evidence at all and no indication anything was skipped.
///
/// The drift is structural: adding a module means touching ModuleRegistration, and nothing forced
/// a second edit to the catalog. This test is that force.
/// </summary>
public sealed class FullSweepTemplateCoverageTests
{
    private static ScanTemplate FullSweep()
    {
        var catalog = JsonSerializer.Deserialize<ScanTemplateCatalog>(
            ScanTemplateCatalogSource.ReadEmbeddedJson(),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });

        Assert.NotNull(catalog);
        var full = catalog!.Templates?.SingleOrDefault(t => t.Id == "full-forensic-sweep");
        Assert.NotNull(full);
        return full!;
    }

    [Fact]
    public void Full_forensic_sweep_requests_every_registered_collector()
    {
        // Templates select computer modules; phone modules run only with --device (Gateways #26/#27).
        var registered = new ModuleRegistry()
            .RegisterDefaults()
            .All
            .Where(m => m.TargetKind == TargetKind.Computer)
            .Select(m => m.Id)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var requested = FullSweep().ModuleIdsOrEmpty.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var missing = registered.Except(requested).OrderBy(x => x, StringComparer.Ordinal).ToList();

        Assert.True(missing.Count == 0,
            "full-forensic-sweep does not request these registered modules, so the most thorough " +
            "template silently collects nothing from them: " + string.Join(", ", missing) +
            ". Add them to src/ForenSight.Modules/Resources/scan-templates.json.");
    }

    /// <summary>The reverse direction: a template naming an id no module answers to is a typo that
    /// would be skipped and disclosed at runtime rather than reported here, where it is cheap.</summary>
    [Fact]
    public void Full_forensic_sweep_names_no_module_that_does_not_exist()
    {
        var registered = new ModuleRegistry()
            .RegisterDefaults()
            .All
            .Select(m => m.Id)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var unknown = FullSweep().ModuleIdsOrEmpty
            .Where(id => !registered.Contains(id))
            .OrderBy(x => x, StringComparer.Ordinal)
            .ToList();

        Assert.True(unknown.Count == 0,
            "full-forensic-sweep names module ids that no registered module provides: " +
            string.Join(", ", unknown));
    }
}
