using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Media.TextFormatting;
using Avalonia.Threading;
using ForenSight.Gui;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;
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
            && g.FamilyName.StartsWith("Inter") && g.GlyphCount > 1000 && g.TryGetGlyph('0', out var gl) && gl != 0);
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
        var (ui, mono) = OnUi(() => (Application.Current!.Resources["UiFontFamily"], Application.Current!.Resources.ContainsKey("MonoFontFamily")));
        Assert.Equal(UiFont.ForHost(), ui);
        Assert.False(mono, "no separate value family may exist");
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
                    panel.Children.Add(new TextBlock { Text = $"{w}: Triage report 0123456789  C:\\Users\\x\\Downloads\\a.png", FontFamily = fam, FontWeight = w, FontSize = 16, Foreground = Brushes.Black, FontFeatures = new FontFeatureCollection { FontFeature.Parse("+tnum") } });
                var win = new Window { Width = 760, Height = 190, Content = panel };
                win.Show();
                Dispatcher.UIThread.RunJobs();
                AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                win.CaptureRenderedFrame()!.Save(Path.Combine(outDir, name + ".png"));
                win.Close();
                return 0;
            });
    }

    private const string Sample = "Triage report ready: 48,213 artifacts in /Users/examiner/Downloads/a.png 0123456789";

    private static (double W, double XH) Measure(FontFamily fam, double size, FontWeight w = FontWeight.Normal) => OnUi(() =>
    {
        var tf = new Typeface(fam, FontStyle.Normal, w);
        var tl = new TextLayout(Sample, tf, new FontFeatureCollection { FontFeature.Parse("+tnum") }, size, Brushes.White);
        return (tl.WidthIncludingTrailingWhitespace, InkXHeight(fam, w) * size / 100.0);
    });

    // Ink height of "xxxx" at 100px, read from rendered pixels (FontMetrics carries no x-height).
    private static double InkXHeight(FontFamily fam, FontWeight w)
    {
        var tb = new TextBlock { Text = "xxxx", FontFamily = fam, FontWeight = w, FontSize = 100, Foreground = Brushes.White, Background = Brushes.Black };
        tb.Measure(new Size(400, 200)); tb.Arrange(new Rect(0, 0, 400, 200));
        var bmp = new RenderTargetBitmap(new PixelSize(400, 200));
        bmp.Render(tb);
        var buf = new byte[400 * 200 * 4];
        var h = System.Runtime.InteropServices.GCHandle.Alloc(buf, System.Runtime.InteropServices.GCHandleType.Pinned);
        try { bmp.CopyPixels(new Avalonia.PixelRect(0, 0, 400, 200), h.AddrOfPinnedObject(), buf.Length, 400 * 4); } finally { h.Free(); }
        int top = -1, bot = -1;
        for (var y = 0; y < 200; y++)
            for (var x = 0; x < 400; x++)
                if (buf[(y * 400 + x) * 4] > 128) { if (top < 0) top = y; bot = y; break; }
        return bot - top + 1;
    }

    [Fact]
    public void Inter_scaled_width_matches_the_macos_system_font_within_2_percent()
    {
        if (!OperatingSystem.IsMacOS()) return;
        foreach (var size in new[] { 12.0, 13, 15, 17 })
        {
            var sf = Measure(UiFont.Resolve(true), size).W;
            var inter = Measure(UiFont.Resolve(false), size * UiFont.InterSizeScale).W;
            Assert.InRange(inter / sf, 0.98, 1.02);
        }
    }

    [Fact]
    public void Measure_inter_vs_system_font()
    {
        if (Environment.GetEnvironmentVariable("FORENSIGHT_FONT_MEASURE") is null) return;
        foreach (var size in new[] { 12.0, 13, 15, 17 })
        {
            var sf = Measure(UiFont.Resolve(true), size);
            var it = Measure(UiFont.Resolve(false), size);
            Console.Error.WriteLine($"MEASURE size={size} sfW={sf.W:F1} interW={it.W:F1} widthRatio(sf/inter)={sf.W / it.W:F4} sfXH={sf.XH:F2} interXH={it.XH:F2} xhRatio={sf.XH / it.XH:F4}");
        }
    }

    [Fact]
    public void Render_every_screen_in_both_fonts_when_requested()
    {
        var outDir = Environment.GetEnvironmentVariable("FORENSIGHT_GUI_SHOTS");
        if (string.IsNullOrEmpty(outDir)) return;
        OnUi(() =>
        {
            var vm = new MainWindowViewModel();
            SeedSampleData(vm);
            var win = new MainWindow { Width = 1440, Height = 900, DataContext = vm };
            Application.Current!.RequestedThemeVariant = Avalonia.Styling.ThemeVariant.Dark;
            win.Show();
            // Let the async licence/host probes land so no placeholder text is captured.
            for (var i = 0; i < 100; i++) { Dispatcher.UIThread.RunJobs(); Thread.Sleep(50); }
            var screens = new (string Name, AppSection Section, WizardStep Step)[]
            {
                ("1-template", AppSection.Scan, WizardStep.Template), ("2-scope", AppSection.Scan, WizardStep.Scope),
                ("3-modules", AppSection.Scan, WizardStep.Modules), ("4-live-scan", AppSection.Scan, WizardStep.LiveScan),
                ("5-result", AppSection.Scan, WizardStep.Result), ("6-licensing", AppSection.Licensing, WizardStep.Result),
                ("7-updates", AppSection.Updates, WizardStep.Result), ("8-settings", AppSection.Settings, WizardStep.Result),
            };
            foreach (var (folder, mac) in new[] { ("inter", false), ("sfpro", true) })
            {
                UiFont.Apply(Application.Current!.Resources, mac);
                var dir = Path.Combine(outDir, folder);
                Directory.CreateDirectory(dir);
                foreach (var (name, section, step) in screens)
                {
                    vm.LiveScanStep.IsRunning = step == WizardStep.LiveScan && section == AppSection.Scan;
                    vm.CurrentStep = step;
                    vm.CurrentSection = section;
                    Dispatcher.UIThread.RunJobs();
                    AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                    win.CaptureRenderedFrame()!.Save(Path.Combine(dir, name + ".png"));
                }
            }
            win.Close();
            return 0;
        });
    }

    private static void SeedSampleData(MainWindowViewModel vm)
    {
        var live = vm.LiveScanStep;
        live.Phase = "Collecting: Browser Data";
        live.ActivityDetail = "Reading Chrome history, Default profile";
        live.ItemsProcessed = live.DisplayedItemsProcessed = 48213;
        live.Hits = live.DisplayedHits = 17;
        live.IsRunning = true;
        string[] done = ["Installed Applications", "Recent Files", "Shell History", "User Accounts"];
        foreach (var d in done)
            live.ModuleChecklist.Add(new ModuleChecklistItem { Id = d, DisplayName = d, State = ModuleChecklistState.Complete, Count = 312, DisplayedCount = 312 });
        var run = new ModuleChecklistItem { Id = "browser", DisplayName = "Browser Data", State = ModuleChecklistState.Running, Count = 4120, DisplayedCount = 4120, Activity = "Chrome history, Default profile" };
        live.ModuleChecklist.Add(run);
        live.RunningNow.Add(run);
        foreach (var d in new[] { "Persistence", "Network Connections", "USB History" })
            live.ModuleChecklist.Add(new ModuleChecklistItem { Id = d, DisplayName = d });
        foreach (var (m, s, c) in new[] { ("Browser Data", "Visited sites", 3120L), ("Browser Data", "Downloads", 214L), ("Recent Files", "Recent documents", 188L), ("Shell History", "Commands", 940L) })
            live.Activity.Add(new ScanActivityItem { ModuleName = m, SubArtifact = s, Count = c, DisplayedCount = c });
        foreach (var l in new[] { "[12:04:01] Scan started, case 2026-CF-0042", "[12:04:03] Installed Applications: 312 facts", "[12:04:09] Shell History: 940 facts", "[12:04:14] Browser Data: reading Chrome history" })
            live.LogLines.Add(l);

        var r = vm.ResultStep;
        r.ReportPath = "/Users/examiner/cases/2026-CF-0042/report.html";
        r.OutputDirectory = "/Users/examiner/cases/2026-CF-0042";
        r.FactCount = r.HitCount > 0 ? r.FactCount : 48213;
        r.DisplayedFactCount = 48213;
        r.HitCount = r.DisplayedHitCount = 17;
        r.ElapsedText = "02:41";
        r.HasVerdict = true;
        r.VerdictKind = "REVIEW";
        r.VerdictWord = "REVIEW";
        r.VerdictScore = "62";
        r.VerdictConfidence = "Medium confidence";
        r.VerdictText = "Several indicators warrant a closer look at the lab.";
        r.VerdictReasons = ["Archive tool used to bundle Documents folder", "Encrypted container created on 2026-11-02", "USB storage device attached during the activity window"];
        r.VerdictActions = ["Image the attached USB device", "Preserve the encrypted container"];
        r.VerdictLenses = [new VerdictLens("Concealment", "70", 0.7, 0.9, null), new VerdictLens("Exfiltration", "55", 0.55, 0.8, null), new VerdictLens("Intent", "40", 0.4, 0.7, null)];
        r.SavedFiles.Add(new SavedFile("report.html", "2.4 MB", "9f2c41b7aa03d5e81c6b0e47f3a9d2c8b5e61f0a7d34c92e8b1a60f5d7c3e4a1"));
        r.SavedFiles.Add(new SavedFile("facts.json", "18.9 MB", "3b7e90d1c4a8f2650e9d13b6a7c84f0e2d5b91a3c6f87e04d2b59a1e8c70f3d6"));
    }
}
