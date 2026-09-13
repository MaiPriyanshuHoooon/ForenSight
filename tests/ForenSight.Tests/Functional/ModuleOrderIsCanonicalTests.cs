using ForenSight.Core;
using ForenSight.Modules;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>
/// The report narrates modules in COLLECTION order (ReportGenerator orders them by first-seen fact),
/// so collection order is a user-visible contract, not an implementation detail. It must come from
/// ModuleRegistration.RegisterDefaults — the one composition root — and never from the order the
/// operator happened to type on '-m'.
///
/// The bug this pins, seen on a real Windows report: '-m windows.artifacts,...,crossplatform.osmetrics'
/// put Windows Live at the top of the sidebar and OS Artifacts fourth, while the same machine scanned
/// with the ids typed the other way round came out in the documented order. Nothing failed — both
/// reports were complete and correct — the exhibit just changed shape depending on typing.
/// </summary>
public class ModuleOrderIsCanonicalTests
{
    [Fact]
    public void Registry_declares_the_documented_module_order()
    {
        var ids = new ModuleRegistry().RegisterDefaults().All.Select(m => m.Id).ToList();

        // The operator-specified order (UI.md sidebar / CLAUDE.md): context first, then the
        // cross-platform evidence families, then the per-OS collectors.
        string[] expectedPrefix =
        {
            "crossplatform.osmetrics",
            "crossplatform.browser",
            "crossplatform.filecategory",
            "crossplatform.encryption",
            "crossplatform.liveioc",
            "crossplatform.ramacquisition",
            "crossplatform.contentextraction",
            "crossplatform.deletedfiles",
        };
        Assert.Equal(expectedPrefix, ids.Take(expectedPrefix.Length));

        // Every per-OS collector sorts after every cross-platform one.
        var lastCrossPlatform = ids.FindLastIndex(id => id.StartsWith("crossplatform.", StringComparison.Ordinal));
        var firstOsSpecific = ids.FindIndex(id => !id.StartsWith("crossplatform.", StringComparison.Ordinal));
        Assert.True(firstOsSpecific > lastCrossPlatform,
            $"per-OS collectors must follow the cross-platform ones; got {string.Join(", ", ids)}");
    }

    [Fact]
    public void Ranking_a_reversed_selection_restores_registry_order()
    {
        var registry = new ModuleRegistry().RegisterDefaults();
        var canonical = registry.All.Select((m, i) => (m.Id, Index: i))
            .ToDictionary(x => x.Id, x => x.Index, StringComparer.OrdinalIgnoreCase);

        // Exactly what Program.cs does to the parsed '-m' list, applied to the worst case.
        var typedBackwards = registry.All.Reverse().ToList();
        var ranked = typedBackwards
            .OrderBy(m => canonical.TryGetValue(m.Id, out var at) ? at : int.MaxValue)
            .Select(m => m.Id)
            .ToList();

        Assert.Equal(registry.All.Select(m => m.Id).ToList(), ranked);
    }
}
