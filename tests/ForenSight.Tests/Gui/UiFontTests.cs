using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Threading;
using ForenSight.Gui;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>Operator decision 2026-11-13: one family — system font on macOS, embedded Inter elsewhere — and it must really load.</summary>
[Collection("HeadlessAvalonia")]
public sealed class UiFontTests
{
    public UiFontTests() => HeadlessAvaloniaBoot.Ensure();

    private static T OnUi<T>(Func<T> f) => Dispatcher.UIThread.InvokeAsync(f).GetAwaiter().GetResult();

    [Theory]
    [InlineData(FontWeight.Normal)]
    [InlineData(FontWeight.Medium)]
    [InlineData(FontWeight.SemiBold)]
    [InlineData(FontWeight.Bold)]
    public void Windows_and_Linux_resolve_to_the_embedded_Inter(FontWeight weight)
    {
        var family = UiFont.Resolve(isMacOS: false);
        Assert.Contains("Inter", family.ToString());
        var ok = OnUi(() => FontManager.Current.TryGetGlyphTypeface(new Typeface(family, FontStyle.Normal, weight), out var g)
            && g.FamilyName == "Inter");
        Assert.True(ok, "embedded Inter did not load");
    }

    [Fact]
    public void Macos_resolves_to_the_system_font_not_Inter()
    {
        Assert.DoesNotContain("Inter", UiFont.Resolve(isMacOS: true).ToString());
        Assert.DoesNotContain("Plex", UiFont.ForHost().ToString());
    }

    [Fact]
    public void App_resources_use_one_family_for_text_and_values()
    {
        var (ui, mono) = OnUi(() => (Application.Current!.Resources["UiFontFamily"], Application.Current!.Resources["MonoFontFamily"]));
        Assert.Equal(UiFont.ForHost(), ui);
        Assert.Equal(ui, mono);
    }

    [Fact]
    public void No_gui_source_names_a_monospace_or_Plex_family()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(dir.FullName, "ForenSight.sln"))) dir = dir.Parent!;
        var gui = Path.Combine(dir.FullName, "src", "ForenSight.Gui");
        var banned = new[] { "Plex", "Consolas", "Cascadia", "Menlo", "SF Mono", "JetBrains", "monospace" };
        foreach (var f in Directory.EnumerateFiles(gui, "*.*", SearchOption.AllDirectories)
                     .Where(f => (f.EndsWith(".axaml") || f.EndsWith(".cs")) && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}")))
        {
            var text = File.ReadAllText(f);
            foreach (var b in banned) Assert.False(text.Contains(b), $"{f} names {b}");
        }
    }

    [Fact]
    public void Render_proof_screenshots_when_requested()
    {
        var outDir = Environment.GetEnvironmentVariable("FORENSIGHT_FONT_SHOTS");
        if (string.IsNullOrEmpty(outDir)) return;
        Directory.CreateDirectory(outDir);
        foreach (var (name, mac) in new[] { ("host-macos-system-font", true), ("forced-windows-linux-inter", false) })
            OnUi(() =>
            {
                var fam = UiFont.Resolve(mac);
                var panel = new StackPanel { Background = Brushes.White, Margin = new Thickness(16), Spacing = 6 };
                foreach (var w in new[] { FontWeight.Normal, FontWeight.Medium, FontWeight.SemiBold, FontWeight.Bold })
                    panel.Children.Add(new TextBlock { Text = $"{w}: Triage report 0123456789  C:\\Users\\x\\Downloads\\a.png", FontFamily = fam, FontWeight = w, FontSize = 16, Foreground = Brushes.Black, FontFeatures = FontFeatureCollection.Parse("+tnum") });
                var win = new Window { Width = 760, Height = 190, Content = panel };
                win.Show();
                Dispatcher.UIThread.RunJobs();
                AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                win.CaptureRenderedFrame()!.Save(Path.Combine(outDir, name + ".png"));
                win.Close();
                return 0;
            });
    }
}
