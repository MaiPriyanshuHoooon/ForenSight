using Avalonia.Controls;
using Avalonia.Media;

namespace ForenSight.Gui;

/// <summary>The one GUI typeface (operator decision 2026-11-13): system font on macOS, bundled Inter elsewhere.</summary>
internal static class UiFont
{
    internal const string InterUri = "avares://ForenSight.Gui/Assets/Fonts#Inter";

    /// <summary>Runtime OS switch; the flag is injectable so tests can force either branch.</summary>
    internal static FontFamily Resolve(bool isMacOS) => isMacOS ? new FontFamily("System Font") : new FontFamily(InterUri);

    /// <summary>Measured on macOS (Avalonia TextLayout, 12-17px, +tnum): the same string is 1/0.8818 wider in Inter than in SF Pro, so Inter sizes scale by 0.88; x-height then lands ~8% under SF.</summary>
    internal const double InterSizeScale = 0.88;

    /// <summary>Sets UiFontFamily and rescales every Fs* size resource (App.axaml bases) for the chosen family.</summary>
    internal static void Apply(IResourceDictionary res, bool isMacOS)
    {
        res["UiFontFamily"] = Resolve(isMacOS);
        var scale = isMacOS ? 1.0 : InterSizeScale;
        foreach (var (key, size) in BaseSizes(res)) res[key] = size * scale;
    }

    private static Dictionary<string, double>? _bases;

    private static Dictionary<string, double> BaseSizes(IResourceDictionary res) => _bases ??=
        res.Keys.OfType<string>().Where(k => k.StartsWith("Fs") && res[k] is double).ToDictionary(k => k, k => (double)res[k]!);

    internal static FontFamily ForHost() => Resolve(OperatingSystem.IsMacOS());
}
