using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;

namespace ForenSight.Gui.Models;

/// <summary>One selectable colour theme; Swatch is its accent, drawn as a dot on the picker.</summary>
public sealed partial class ThemeOption : ObservableObject
{
    public required string Key { get; init; }
    public required string Label { get; init; }
    public required string Swatch { get; init; }
    public required ThemeVariant Variant { get; init; }
    [ObservableProperty] private bool _isSelected;
}

/// <summary>Custom variants must be referenced from XAML through x:Static; the type converter only knows Dark and Light.</summary>
public static class AppThemeVariants
{
    public static readonly ThemeVariant Horizon = new("Horizon", ThemeVariant.Dark);
    public static readonly ThemeVariant Spruce = new("Spruce", ThemeVariant.Dark);
    public static readonly ThemeVariant Ember = new("Ember", ThemeVariant.Dark);
}

/// <summary>The five themes. Blue is Avalonia's Dark variant and Case File its Light variant, so the framework's own controls follow; the rest are custom variants of Dark.</summary>
public static class AppTheme
{
    public const string DefaultKey = "Horizon";

    public static IReadOnlyList<ThemeOption> CreateAll() => new[]
    {
        new ThemeOption { Key = "Blue", Label = "ForenSight Blue", Swatch = "#3d9bff", Variant = ThemeVariant.Dark },
        new ThemeOption { Key = "Horizon", Label = "Horizon", Swatch = "#0a64e6", Variant = AppThemeVariants.Horizon },
        new ThemeOption { Key = "Spruce", Label = "Spruce", Swatch = "#5ad8cc", Variant = AppThemeVariants.Spruce },
        new ThemeOption { Key = "Ember", Label = "Ember", Swatch = "#e9b27a", Variant = AppThemeVariants.Ember },
        new ThemeOption { Key = "CaseFile", Label = "Case File", Swatch = "#f2efe8", Variant = ThemeVariant.Light },
    };

    public static void Apply(ThemeOption option)
    {
        if (Application.Current is not { } app) return;
        if (Dispatcher.UIThread.CheckAccess()) app.RequestedThemeVariant = option.Variant;
        else Dispatcher.UIThread.Post(() => app.RequestedThemeVariant = option.Variant);
    }
}

/// <summary><c>&lt;tool medium&gt;/settings/theme.txt</c>, one line. Same rules as <see cref="PresetStore"/>: read tolerantly, written only on a click, only into an existing tool folder.</summary>
public static class ThemeStore
{
    public static string PathFor(string root) => Path.Combine(root, "settings", "theme.txt");

    public static string? Load(string file)
    {
        try { return File.Exists(file) ? File.ReadAllText(file).Trim() : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>Returns an error message, or null on success.</summary>
    public static string? Save(string file, string key)
    {
        var root = Path.GetDirectoryName(Path.GetDirectoryName(file));
        if (root is null || !Directory.Exists(root))
            return "The theme is used for this session only: there is no ForenSight folder on the tool medium to keep it in.";
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            var temp = file + ".tmp";
            File.WriteAllText(temp, key);
            File.Move(temp, file, overwrite: true);
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return $"Could not write {file}: {ex.Message}";
        }
    }
}
