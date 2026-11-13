using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.Threading;
using ForenSight.Gui;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;

// Usage: GuiShots <outDir> [themeKey ...]   (no theme key = Horizon, the default; keys: Dark Light Horizon Spruce Ember)
var outDir = args[0];
var themes = args.Length > 1 ? args[1..] : new[] { "" };
Directory.CreateDirectory(outDir);

AppBuilder.Configure<App>().UseSkia().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false }).SetupWithoutStarting();

if (outDir == "--fonts")
{
    var fm = Avalonia.Media.FontManager.Current;
    foreach (var n in new[] { ".AppleSystemUIFont", "SF Pro Text", "SF Pro", "SF Mono", "Menlo", "Segoe UI" })
        Console.WriteLine($"{n}: " + (fm.TryGetGlyphTypeface(new Typeface(n), out var g) ? g.FamilyName : "MISSING"));
    var chain = new Typeface(Application.Current!.FindResource("UiFontFamily") as FontFamily ?? FontFamily.Default);
    Console.WriteLine("chain -> " + (fm.TryGetGlyphTypeface(chain, out var c) ? c.FamilyName : "MISSING") + " | default=" + fm.DefaultFontFamily.Name);
    Console.WriteLine("mono chain -> " + (fm.TryGetGlyphTypeface(new Typeface((FontFamily)Application.Current!.FindResource("MonoFontFamily")!), out var m) ? m.FamilyName : "MISSING"));
    foreach (var spec in new[] { ".AppleSystemUIFont, Segoe UI", "System Font, Segoe UI", "System Font" })
    { var ff = FontFamily.Parse(spec); Console.WriteLine(spec + " => names " + string.Join("|", ff.FamilyNames) + " -> " + (fm.TryGetGlyphTypeface(new Typeface(ff), out var q) ? q.FamilyName : "MISSING")); }
    return;
}
foreach (var theme in themes)
{
    var vm = new MainWindowViewModel();
    var win = new MainWindow { DataContext = vm, Width = 1440, Height = 900 };
    if (theme.Length > 0) Application.Current!.RequestedThemeVariant = theme switch
    {
        "Dark" => ThemeVariant.Dark, "Light" => ThemeVariant.Light, "Horizon" => AppThemeVariants.Horizon, "Spruce" => AppThemeVariants.Spruce, "Ember" => AppThemeVariants.Ember, _ => ThemeVariant.Dark,
    };
    foreach (var o in vm.Settings.Themes) o.IsSelected = o.Variant == Application.Current!.RequestedThemeVariant;
    win.Show();
    string suffix = theme.Length > 0 ? "-" + theme.ToLowerInvariant() : "";

    void Shot(string name)
    {
        for (var i = 0; i < 6; i++) { Dispatcher.UIThread.RunJobs(); AvaloniaHeadlessPlatform.ForceRenderTimerTick(); Thread.Sleep(30); }
        win.CaptureRenderedFrame()?.Save(Path.Combine(outDir, name + suffix + ".png"));
        Console.WriteLine("wrote " + name + suffix);
    }

    // 1 Case (filled) and the empty/validation state
    Shot("01-case-empty");
    vm.TemplateStep.CaseNumber = "2026-CF-0042";
    Shot("02-case");
    vm.NextCommand.Execute(null); Shot("03-scope");
    vm.NextCommand.Execute(null);
    foreach (var m in vm.ModuleStep.Modules.Where(m => !m.LabOnly)) m.IsEnabled = true; // the shot shows a selected set, as after picking a template
    Shot("04-modules");
    win.Height = 1700; Shot("04b-modules-tall");
    win.Height = 2700; vm.ModuleStep.SetLabMode(true); foreach (var m in vm.ModuleStep.Modules.Where(m => m.LabOnly)) m.IsEnabled = true; Shot("04c-modules-lab-tall");
    vm.ModuleStep.SetLabMode(false); win.Height = 900;

    // 5 Scan (state injected into the real VM; the scan itself is never started)
    var ls = vm.LiveScanStep;
    foreach (var (id, name, state, n) in new[]
    {
        ("crossplatform.osmetrics", "Machine summary", ModuleChecklistState.Complete, 1204L),
        ("crossplatform.encryption", "Disk encryption detection", ModuleChecklistState.Complete, 212L),
        ("windows.artifacts", "Windows artifacts", ModuleChecklistState.Running, 5971L),
        ("crossplatform.browser", "Browser artifacts", ModuleChecklistState.Running, 4211L),
        ("crossplatform.liveioc", "Live indicators", ModuleChecklistState.Complete, 386L),
        ("windows.eventlogs", "Windows event logs", ModuleChecklistState.Pending, 0L),
    })
    {
        var item = new ModuleChecklistItem { Id = id, DisplayName = name, State = state, Count = n, DisplayedCount = n };
        if (state == ModuleChecklistState.Running) { item.Activity = "Reading Prefetch entries"; ls.RunningNow.Add(item); }
        ls.ModuleChecklist.Add(item);
    }
    ls.Activity.Add(new ScanActivityItem { ModuleName = "Windows artifacts", SubArtifact = "Prefetch", Count = 187, DisplayedCount = 187 });
    ls.Activity.Add(new ScanActivityItem { ModuleName = "Browser artifacts", SubArtifact = "Chrome history", Count = 4211, DisplayedCount = 4211 });
    foreach (var l in new[] { "12:44:10 Started osmetrics", "12:44:14 Finished osmetrics, 1,204 facts", "12:44:15 Critical BitLocker active on C:", "12:44:20 Amcache: 412 programs" }) ls.LogLines.Add(l);
    ls.Phase = "Collecting: Windows artifacts"; ls.ItemsProcessed = ls.DisplayedItemsProcessed = 15236; ls.Hits = ls.DisplayedHits = 3;
    ls.IsRunning = true;
    vm.CurrentStep = WizardStep.LiveScan; Shot("05-scan");
    ls.IsRunning = false; ls.IsComplete = true;

    // 6 Result
    var r = vm.ResultStep;
    r.ReportPath = "/Volumes/Tool/ForenSight/cases/2026-CF-0042/report.html"; r.OutputDirectory = "/Volumes/Tool/ForenSight/cases/2026-CF-0042";
    r.FactCount = 48312; r.DisplayedFactCount = 48312; r.HitCount = 3; r.DisplayedHitCount = 3; r.ElapsedText = "6m 42s";
    r.HasVerdict = true; r.VerdictWord = "SEIZE"; r.VerdictScore = "85"; r.VerdictConfidence = "High confidence";
    r.VerdictText = "Active disk encryption and two live indicators mean evidence can vanish at power-off. Capture memory before anything else.";
    r.VerdictLenses = new[] { new VerdictLens("Encryption", "18", 18, 1, null), new VerdictLens("Live indicators", "16", 16, 1, null), new VerdictLens("User activity", "9", 9, 0.55, null) };
    r.VerdictReasons = new[] { "BitLocker is active on C: and unlocked now.", "A known-bad program is running." };
    r.VerdictActions = new[] { "Capture memory now.", "Cut the network link.", "Image C: while unlocked." };
    r.VerdictKind = "SEIZE";
    var outDir2 = Path.Combine(Path.GetTempPath(), "gui-shots-case"); Directory.CreateDirectory(outDir2);
    var sums = new List<string>();
    foreach (var (n, kb) in new[] { ("report.html", 8400), ("facts.json", 61000), ("case.sqlite", 74000), ("footprint.log", 212) })
    {
        var bytes = new byte[kb * 1024L > 3_000_000 ? 3_000_000 : kb * 1024]; new Random(n.Length).NextBytes(bytes); File.WriteAllBytes(Path.Combine(outDir2, n), bytes);
        sums.Add(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)).ToLowerInvariant() + "  " + n);
    }
    File.WriteAllLines(Path.Combine(outDir2, "SHA256SUMS.txt"), sums);
    r.OutputDirectory = outDir2; r.LoadSavedFiles();
    vm.CurrentStep = WizardStep.Result; Shot("06-result");
    win.Height = 1300; Shot("06b-result-tall"); win.Height = 900;

    vm.GoToLicensingCommand.Execute(null); Shot("07-licence");
    vm.GoToSettingsCommand.Execute(null); Shot("08-settings");
    vm.GoToUpdatesCommand.Execute(null); Shot("09-updates");

    win.Close();
}
Environment.Exit(0);
