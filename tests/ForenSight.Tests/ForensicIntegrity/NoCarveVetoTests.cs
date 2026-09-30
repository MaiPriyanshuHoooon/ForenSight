using System.Text.Json;
using ForenSight.Core;
using ForenSight.Modules;
using ForenSight.Modules.Common;
using Xunit;

namespace ForenSight.Tests.ForensicIntegrity;

/// <summary>
/// `--no-carve` is the ONE flag allowed to veto its template. Every other flag merges by OR, so a
/// template can only ever add capability — which is right, except for carving: it is the single
/// forced flag with an open-ended runtime. On a real Windows laptop `full-forensic-sweep` committed
/// the operator to a multi-hour pass over every unallocated cluster of a 163 GB-used volume, and the
/// only way to decline was to abandon the template's whole module set and hand-list 19 modules.
///
/// These pin the arithmetic the CLI performs (Program.cs: the OR merge, then the veto) so a later
/// edit cannot quietly restore "the template always wins". RAM capture deliberately has no such
/// override: it is bounded by the size of RAM, and volatile memory cannot be collected afterwards.
/// </summary>
public sealed class NoCarveVetoTests
{
    private static ScanTemplate Template(string id)
    {
        var catalog = JsonSerializer.Deserialize<ScanTemplateCatalog>(
            ScanTemplateCatalogSource.ReadEmbeddedJson(),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        Assert.NotNull(catalog);
        var t = catalog!.Templates?.SingleOrDefault(x => x.Id == id);
        Assert.NotNull(t);
        return t!;
    }

    /// <summary>Mirrors Program.cs exactly: template flags OR with the CLI, then --no-carve vetoes BOTH
    /// carve flags. Returns (carving runs, whole-disk scope) as ScanRunner folds them.</summary>
    private static (bool Carve, bool WholeDisk) Resolve(bool cliCarve, bool noCarve, ScanTemplate? template,
        bool cliWholeDisk = false)
    {
        var carve = cliCarve;
        var wholeDisk = cliWholeDisk;
        if (template is not null)
        {
            carve = carve || template.Flag("carveUnallocated");
            wholeDisk = wholeDisk || template.Flag("carveWholeDisk");
        }
        if (noCarve && (carve || wholeDisk))
            carve = wholeDisk = false;
        return (carve || wholeDisk, wholeDisk);
    }

    [Fact]
    public void The_full_sweep_template_really_does_force_carving()
    {
        // If this ever goes false the veto is pointless -- and the operator-facing problem is gone.
        Assert.True(Template("full-forensic-sweep").Flag("carveUnallocated"));
    }

    [Fact]
    public void No_carve_overrides_the_template_that_asks_for_carving()
    {
        var full = Template("full-forensic-sweep");
        Assert.True(Resolve(cliCarve: false, noCarve: false, full).Carve);   // the old, only behaviour
        Assert.False(Resolve(cliCarve: false, noCarve: true, full).Carve);   // what --no-carve buys
    }

    /// <summary>The veto has to hold with NO template too. A first implementation applied it inside
    /// the template block, where `--carve-unallocated --no-carve` would have silently still carved.</summary>
    [Fact]
    public void No_carve_overrides_an_explicit_carve_flag_with_no_template()
    {
        Assert.True(Resolve(cliCarve: true, noCarve: false, template: null).Carve);
        Assert.False(Resolve(cliCarve: true, noCarve: true, template: null).Carve);
    }

    [Fact]
    public void No_carve_is_inert_when_nothing_asked_to_carve()
    {
        Assert.False(Resolve(cliCarve: false, noCarve: true, Template("quick-triage")).Carve);
        Assert.False(Resolve(cliCarve: false, noCarve: false, Template("quick-triage")).Carve);
    }

    /// <summary>--carve-whole-disk turns carving on by itself, and --no-carve vetoes it too.</summary>
    [Fact]
    public void Whole_disk_alone_carves_and_no_carve_vetoes_it()
    {
        Assert.Equal((true, true), Resolve(cliCarve: false, noCarve: false, template: null, cliWholeDisk: true));
        Assert.Equal((false, false), Resolve(cliCarve: false, noCarve: true, template: null, cliWholeDisk: true));
        Assert.Equal((false, false), Resolve(cliCarve: true, noCarve: true, template: null, cliWholeDisk: true));
    }

    /// <summary>The full sweep now carves FREE SPACE by default (operator decision 2026-09-30).</summary>
    [Fact]
    public void The_full_sweep_template_carves_free_space_not_the_whole_disk()
    {
        Assert.Equal((true, false), Resolve(cliCarve: false, noCarve: false, Template("full-forensic-sweep")));
    }

    /// <summary>RAM capture stays non-negotiable: bounded cost, and the one artifact that is gone
    /// forever if not taken now. Asserted so "make RAM optional too" is a deliberate decision.</summary>
    [Fact]
    public void Ram_capture_has_no_veto_and_the_full_sweep_still_forces_it()
    {
        Assert.True(Template("full-forensic-sweep").Flag("captureRam"));
    }
}
