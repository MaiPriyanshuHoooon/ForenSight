using System.Text.Json;

namespace ForenSight.Modules.Common;

/// <summary>Tiny null-safe JSON accessors shared by every browser sub-collector that reads a
/// vendor JSON store (Chromium Preferences/Bookmarks, Firefox extensions.json/sessionstore).</summary>
internal static class JsonHelpers
{
    public static string? GetString(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value) &&
        value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public static bool? GetBool(JsonElement element, string property) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(property, out var value) &&
        (value.ValueKind == JsonValueKind.True || value.ValueKind == JsonValueKind.False)
            ? value.GetBoolean()
            : null;
}
