using System.Text.Json;
using System.Text.Json.Serialization;

namespace ForenSight.Gui.Models;

/// <summary>One saved performance preset: how many modules run at once, how many worker threads, and optionally a reference-data folder.</summary>
public sealed record PerformancePreset(string Name, int ParallelModules, int Workers, string? SidecarPath = null);

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, WriteIndented = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(List<PerformancePreset>))]
internal sealed partial class PresetJsonContext : JsonSerializerContext;

/// <summary>
/// <c>&lt;tool medium&gt;/settings/presets.json</c>. Read with a try/catch (a broken file is ignored and reported), written ONLY
/// when the operator clicks Save or Delete — never on launch, never as "last used".
/// </summary>
public static class PresetStore
{
    public static string PathFor(string root) => Path.Combine(root, "settings", "presets.json");

    /// <summary>Missing file = empty list, no error. A corrupt or unreadable file = empty list plus the reason.</summary>
    public static (List<PerformancePreset> Presets, string? Error) Load(string file)
    {
        if (!File.Exists(file))
            return (new List<PerformancePreset>(), null);
        try
        {
            var raw = JsonSerializer.Deserialize(File.ReadAllText(file), PresetJsonContext.Default.ListPerformancePreset) ?? new();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var clean = raw
                .Where(p => p is { Name: { } n } && !string.IsNullOrWhiteSpace(n))
                .Select(p => p with { Name = p.Name.Trim(), ParallelModules = Math.Clamp(p.ParallelModules, 1, 16), Workers = Math.Clamp(p.Workers, 1, 64) })
                .Where(p => seen.Add(p.Name))
                .ToList();
            return (clean, null);
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return (new List<PerformancePreset>(), $"Presets file {file} could not be read ({ex.Message}); it was ignored.");
        }
    }

    /// <summary>Returns an error message, or null on success. Creates the settings folder here and nowhere else.</summary>
    public static string? Save(string file, IReadOnlyList<PerformancePreset> presets)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, JsonSerializer.Serialize(presets.ToList(), PresetJsonContext.Default.ListPerformancePreset));
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"Could not write {file}: {ex.Message}";
        }
    }
}
