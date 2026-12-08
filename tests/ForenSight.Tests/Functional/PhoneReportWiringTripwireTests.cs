using System.Text.Json;
using ForenSight.Core;
using Xunit;

namespace ForenSight.Tests.Functional;

/// <summary>Ties the report's archetype map and brief file to the phone sub-artifacts the collectors emit, so a new phone row cannot ship without its screen.</summary>
public sealed class PhoneReportWiringTripwireTests
{
    private static readonly string[] NewSubArtifacts = { "SIM Cards", "Setup and Reset History", "App Permissions", "Bluetooth Devices", "Calendar", "Notifications" };

    private static JsonElement Load(string rel) =>
        JsonDocument.Parse(File.ReadAllText(Path.Combine(new[] { CorrelationKit.RepoRoot() }.Concat(rel.Split('/')).ToArray()))).RootElement;

    private static (JsonElement Map, JsonElement Archetypes) Archetypes()
    {
        var root = Load("src/report-template/src/next/archetype-map.json");
        return (root.GetProperty("map"), root.GetProperty("archetypes"));
    }

    [Fact]
    public void Every_archetype_map_entry_names_a_defined_archetype_and_its_secondary_too()
    {
        var (map, archetypes) = Archetypes();
        var known = archetypes.EnumerateObject().Select(p => p.Name).ToHashSet();
        foreach (var e in map.EnumerateObject())
        {
            Assert.True(known.Contains(e.Value.GetProperty("archetype").GetString()!), $"{e.Name}: unknown archetype");
            if (e.Value.GetProperty("secondary").ValueKind == JsonValueKind.String)
                Assert.True(known.Contains(e.Value.GetProperty("secondary").GetString()!), $"{e.Name}: unknown secondary");
        }
    }

    [Fact]
    public void Every_new_phone_sub_artifact_has_a_screen_for_the_os_that_emits_it()
    {
        var (map, _) = Archetypes();
        foreach (var (kind, os) in new[] { (TargetKind.IosDevice, "ios"), (TargetKind.AndroidDevice, "android") })
            foreach (var sub in PhoneDataCategories.Map(kind).Keys.Intersect(NewSubArtifacts))
            {
                Assert.True(map.TryGetProperty(sub, out var e), $"{sub}: no archetype-map entry");
                Assert.Contains(os, e.GetProperty("os").EnumerateArray().Select(x => x.GetString()));
            }
    }

    [Fact]
    public void Every_phone_archetype_entry_names_a_sub_artifact_a_phone_module_can_emit()
    {
        var (map, _) = Archetypes();
        var ios = PhoneDataCategories.Map(TargetKind.IosDevice).Keys.ToHashSet();
        var android = PhoneDataCategories.Map(TargetKind.AndroidDevice).Keys.ToHashSet();
        foreach (var e in map.EnumerateObject().Where(x => x.Name is "SIM Cards" or "Setup and Reset History" or "App Permissions" or "Notifications" or "Bluetooth Devices" or "Calendar"))
        {
            var oses = e.Value.GetProperty("os").EnumerateArray().Select(x => x.GetString()).ToList();
            if (oses.Contains("ios")) Assert.True(ios.Contains(e.Name), $"{e.Name}: listed for ios but no iPhone parser emits it");
            if (oses.Contains("android")) Assert.True(android.Contains(e.Name), $"{e.Name}: listed for android but the Android module does not emit it");
        }
    }

    [Fact]
    public void Every_new_phone_sub_artifact_has_a_brief_with_summary_shows_and_matters()
    {
        var briefs = Load("src/report-template/src/modules/sub-artifact-briefs.json");
        foreach (var sub in NewSubArtifacts)
        {
            Assert.True(briefs.TryGetProperty(sub, out var b), $"{sub}: no brief");
            Assert.False(string.IsNullOrWhiteSpace(b.GetProperty("summary").GetString()), $"{sub}.summary is empty");
            Assert.False(string.IsNullOrWhiteSpace(b.GetProperty("matters").GetString()), $"{sub}.matters is empty");
            Assert.NotEmpty(b.GetProperty("shows").EnumerateArray());
        }
    }
}
