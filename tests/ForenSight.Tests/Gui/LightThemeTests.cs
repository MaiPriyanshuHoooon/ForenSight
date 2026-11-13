using System.Text.RegularExpressions;
using System.Xml.Linq;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>UI.md §1a Light Glass: Dark and Light token sets stay in lockstep and the runtime switch really repaints.</summary>
[Collection("HeadlessAvalonia")]
public sealed class LightThemeTests
{
    private static readonly string Gui = Path.Combine(RepoRoot(), "src", "ForenSight.Gui");

    public LightThemeTests() => HeadlessAvaloniaBoot.Ensure();

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent;
        return dir!.FullName;
    }

    private static HashSet<string> Keys(string file, string variant)
    {
        var xk = XName.Get("Key", "http://schemas.microsoft.com/winfx/2006/xaml");
        var dict = XDocument.Load(Path.Combine(Gui, file)).Descendants()
            .Single(e => e.Name.LocalName == "ResourceDictionary" && (string?)e.Attribute(xk) == variant
                      && e.Parent!.Name.LocalName.EndsWith("ThemeDictionaries"));
        return dict.Elements().Select(e => (string?)e.Attribute(xk)).Where(k => k is not null).ToHashSet()!;
    }

    [Theory]
    [InlineData("App.axaml")]
    [InlineData("Styles/Theme.axaml")]
    public void Dark_and_Light_dictionaries_define_the_same_keys(string file)
    {
        var dark = Keys(file, "Dark");
        var light = Keys(file, "Light");
        Assert.NotEmpty(dark);
        Assert.Empty(dark.Except(light));
        Assert.Empty(light.Except(dark));
    }

    [Fact]
    public void Every_DynamicResource_resolves_under_both_variants()
    {
        var used = Directory.EnumerateFiles(Gui, "*.axaml", SearchOption.AllDirectories)
            .SelectMany(f => Regex.Matches(File.ReadAllText(f), @"\{DynamicResource\s+(\w+)").Select(m => m.Groups[1].Value))
            .ToHashSet();
        Assert.NotEmpty(used);

        var missing = new List<string>();
        OnUi(() =>
        {
            foreach (var variant in new[] { ThemeVariant.Dark, ThemeVariant.Light })
                foreach (var key in used)
                    if (!Application.Current!.TryGetResource(key, variant, out _)) missing.Add($"{variant}:{key}");
        });
        Assert.Empty(missing);
    }

    [Fact]
    public void Switching_RequestedThemeVariant_repaints_a_token_brush()
    {
        Color dark = default, light = default;
        OnUi(() =>
        {
            var app = Application.Current!;
            var border = new Border();
            border.Bind(Border.BackgroundProperty, border.GetResourceObservable("BgBaseBrush"));
            var window = new Window { Content = border, Width = 100, Height = 100 };
            window.Show();
            try
            {
                app.RequestedThemeVariant = ThemeVariant.Dark;
                dark = ((ISolidColorBrush)border.Background!).Color;
                app.RequestedThemeVariant = ThemeVariant.Light;
                light = ((ISolidColorBrush)border.Background!).Color;
            }
            finally { app.RequestedThemeVariant = ThemeVariant.Default; window.Close(); }
        });
        Assert.NotEqual(dark, light);
    }

    [Fact]
    public void Theme_choice_is_saved_only_into_an_existing_tool_folder()
    {
        using var dir = new TempDirectory();
        var missing = ForenSight.Gui.Models.ThemeStore.PathFor(Path.Combine(dir.Path, "no-such-tool-folder"));
        Assert.NotNull(ForenSight.Gui.Models.ThemeStore.Save(missing, "Spruce"));
        Assert.False(Directory.Exists(Path.Combine(dir.Path, "no-such-tool-folder")));

        var file = ForenSight.Gui.Models.ThemeStore.PathFor(dir.Path);
        Assert.Null(ForenSight.Gui.Models.ThemeStore.Save(file, "Spruce"));
        Assert.Equal("Spruce", ForenSight.Gui.Models.ThemeStore.Load(file));
    }

    private static void OnUi(Action a)
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() => { try { a(); } catch (Exception ex) { failure = ex; } done.Set(); });
        Assert.True(done.Wait(TimeSpan.FromSeconds(60)), "headless UI work timed out");
        Assert.True(failure is null, failure?.ToString());
    }
}
