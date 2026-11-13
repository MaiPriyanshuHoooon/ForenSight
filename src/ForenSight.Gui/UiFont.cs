using Avalonia.Media;

namespace ForenSight.Gui;

/// <summary>The one GUI typeface (operator decision 2026-11-13): system font on macOS, bundled Inter elsewhere.</summary>
internal static class UiFont
{
    internal const string InterUri = "avares://ForenSight.Gui/Assets/Fonts#Inter";

    /// <summary>Runtime OS switch; the flag is injectable so tests can force either branch.</summary>
    internal static FontFamily Resolve(bool isMacOS) => isMacOS ? new FontFamily("System Font") : new FontFamily(InterUri);

    internal static FontFamily ForHost() => Resolve(OperatingSystem.IsMacOS());
}
