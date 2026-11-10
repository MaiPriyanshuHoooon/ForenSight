using System.Collections.ObjectModel;
using System.Diagnostics;
using ForenSight.Core;
using System.IO;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.ViewModels;

/// <summary>One line of SHA256SUMS.txt: the file, its size, and its SHA-256 (ShortHash is for display, Hash for the tooltip and copying).</summary>
public sealed record SavedFile(string Name, string Size, string Hash)
{
    public string ShortHash => Hash.Length >= 12 ? $"SHA-256 {Hash[..4]} {Hash[4..8]} … {Hash[^4..]}" : Hash;
}

public sealed record VerdictLens(string Name, string ScoreText, double Value, double BarOpacity, string? Note);

/// <summary>UI.md §9.6 — result handoff: where the report landed, and a button that opens it
/// in the OS default browser. No divergent report logic here — <see cref="ScanSession.Result"/>
/// is exactly the <c>ScanRunResult</c> ForenSight.Core.ScanRunner produced.</summary>
public sealed partial class ResultHandoffViewModel : ViewModelBase
{
    private readonly ScanSession _session;

    [ObservableProperty]
    private string _reportPath = "";

    [ObservableProperty]
    private string _outputDirectory = "";

    [ObservableProperty]
    private int _factCount;

    [ObservableProperty]
    private long _hitCount;

    /// <summary>What the screen shows: the totals roll up to their real values with the live scan's odometer.</summary>
    [ObservableProperty]
    private long _displayedFactCount;

    [ObservableProperty]
    private long _displayedHitCount;

    private readonly Odometer _factOdometer = new();
    private readonly Odometer _hitOdometer = new();
    private DispatcherTimer? _odometerTimer;

    /// <summary>The scan ENGINE's duration — collection plus analysis, ending the millisecond the
    /// last analyzer finished. Read straight off the metadata the report also states, never measured
    /// again here, so the two can never disagree. Post-processing (writing facts.json, hashing it,
    /// applying the exhibit budget) is deliberately outside it: that is disk and report overhead, not
    /// scanning workload, and padding the figure with it made a fast engine read as a slow one.</summary>
    [ObservableProperty]
    private string _elapsedText = "—";

    [ObservableProperty]
    private string? _statusMessage;

    // Triage Verdict card (triage-verdict.md §6.9) — read from the fact, never recomputed here.
    [ObservableProperty] private bool _hasVerdict;
    [ObservableProperty] private string _verdictWord = "";
    [ObservableProperty] private string _verdictText = "";
    [ObservableProperty] private string _verdictScore = "";
    [ObservableProperty] private string _verdictConfidence = "";
    [ObservableProperty] private string _verdictLabel = "";
    [ObservableProperty] private string _verdictCaveat = "";
    [ObservableProperty] private string _verdictNotExamined = "";
    [ObservableProperty] private string _verdictTierNote = "";
    [ObservableProperty] private IBrush _verdictBrush = Brushes.Gray;
    [ObservableProperty] private IReadOnlyList<VerdictLens> _verdictLenses = [];
    [ObservableProperty] private IReadOnlyList<string> _verdictReasons = [];
    [ObservableProperty] private IReadOnlyList<string> _verdictActions = [];

    /// <summary>Files the scan wrote into the report folder, with their SHA-256, read back from the SHA256SUMS.txt the scan itself produced.</summary>
    public ObservableCollection<SavedFile> SavedFiles { get; } = new();
    public bool HasSavedFiles => SavedFiles.Count > 0;

    public void LoadSavedFiles()
    {
        SavedFiles.Clear();
        try
        {
            var manifest = Path.Combine(OutputDirectory, ScanRunner.HashManifestFileName);
            if (File.Exists(manifest))
                foreach (var line in File.ReadLines(manifest))
                {
                    var parts = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length != 2 || parts[0].Length < 16) continue;
                    var name = parts[1].TrimStart('*', ' ').Trim();
                    if (name.Contains('/') || name.Contains('\\')) continue;
                    var path = Path.Combine(OutputDirectory, name);
                    SavedFiles.Add(new SavedFile(name, File.Exists(path) ? SizeText(new FileInfo(path).Length) : "", parts[0]));
                }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { /* manifest unreadable: the list stays empty */ }
        OnPropertyChanged(nameof(HasSavedFiles));
    }

    private static string SizeText(long b) => b >= 1 << 30 ? $"{b / 1073741824.0:0.#} GB" : b >= 1 << 20 ? $"{b / 1048576.0:0.#} MB" : $"{Math.Max(1, b / 1024)} KB";

    public event Action? StartNewScanRequested;

    public ResultHandoffViewModel(ScanSession session)
    {
        _session = session;
    }

    /// <summary>Refresh from the session's latest result — called by the shell right before
    /// this screen is shown, since the result only exists once Live Scan completes.</summary>
    public void Refresh()
    {
        var result = _session.Result;
        if (result is null)
            return;

        ReportPath = result.ReportPath;
        // Derived from the report the run actually wrote, not from the folder the operator PICKED —
        // the scan nests its exhibit under a folder named for the case number, so "Open folder"
        // pointed at the parent would land the investigator one level above their own case.
        OutputDirectory = Path.GetDirectoryName(result.ReportPath) ?? _session.OutputDirectory;
        FactCount = result.Facts.Count;
        HitCount = _session.FinalHits;
        DisplayedFactCount = _factOdometer.Snap(0);
        DisplayedHitCount = _hitOdometer.Snap(0);
        _odometerTimer?.Stop();
        _odometerTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
        _odometerTimer.Tick += (_, _) =>
        {
            DisplayedFactCount = _factOdometer.Step(FactCount);
            DisplayedHitCount = _hitOdometer.Step(HitCount);
            if (DisplayedFactCount == FactCount && DisplayedHitCount == HitCount)
                _odometerTimer?.Stop();
        };
        _odometerTimer.Start();
        ElapsedText = FormatElapsed(result.Metadata.ScanEndUtc - result.Metadata.ScanStartUtc);
        StatusMessage = null;
        LoadSavedFiles();
        LoadVerdict(result.Facts);
    }

    private static IBrush Token(string key, IBrush fallback) =>
        Application.Current?.TryFindResource(key, Application.Current.ActualThemeVariant, out var v) == true && v is IBrush b ? b : fallback;

    private static IEnumerable<JsonElement> Items(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) yield break;
        JsonDocument doc;
        try { doc = JsonDocument.Parse(json); } catch (JsonException) { yield break; }
        using (doc)   // callers materialise each element before the iterator ends
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Array) yield break;
            foreach (var e in doc.RootElement.EnumerateArray()) yield return e;
        }
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) ? v.ToString() : null;

    private static double Num(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.TryGetDouble(out var d) ? d : 0;

    private void LoadVerdict(IReadOnlyList<ForenSight.Core.Fact> facts)
    {
        var fact = facts.FirstOrDefault(f => f.ModuleId == "analyzers.correlation" && f.SubArtifact == "Triage Verdict");
        HasVerdict = fact is not null;
        if (fact is null) return;

        string F(string k) => fact.Fields.TryGetValue(k, out var v) ? v ?? "" : "";
        var verdict = F("verdict");
        VerdictWord = verdict switch { "SEIZE" => "SEIZE", "REVIEW" => "REVIEW ON SCENE", "LOW" => "LOW PRIORITY", _ => verdict };
        VerdictText = F("verdict_text");
        VerdictScore = F("score");
        VerdictLabel = F("label");
        VerdictTierNote = F("tier_explanation");
        VerdictCaveat = verdict == "LOW" ? F("caveat") : "";
        var conf = F("confidence");
        VerdictConfidence = conf.Length > 0 ? $"{conf} confidence" : "";
        VerdictBrush = verdict switch
        {
            "SEIZE" when F("override") == "critical_ioc" => Token("CriticalRedBrush", Brushes.Red),
            "SEIZE" => Token("HighRoseBrush", Brushes.IndianRed),
            "REVIEW" => Token("WarningAmberBrush", Brushes.Orange),
            _ => Token("SuccessEmeraldBrush", Brushes.SeaGreen),
        };

        VerdictLenses = Items(F("lenses")).Select(l =>
        {
            var state = Str(l, "state");
            var note = Str(l, "state_note");
            var un = state == "unassessed";
            return new VerdictLens(Str(l, "name") ?? "", un ? "—" : $"{Num(l, "score"):0}", Num(l, "score"),
                state == "partial" ? 0.55 : 1, string.IsNullOrEmpty(note) ? null : note);
        }).ToList();
        VerdictReasons = Items(F("reasons")).Select(r => Str(r, "text") ?? "").Where(t => t.Length > 0).Take(3).ToList();
        VerdictActions = Items(F("actions")).Select(a => Str(a, "text") ?? "").Where(t => t.Length > 0).ToList();
        var notExamined = Items(F("not_examined")).Select(n => n.ToString()).Where(t => t.Length > 0).ToList();
        VerdictNotExamined = notExamined.Count > 0 ? "Not examined: " + string.Join(" · ", notExamined) : "";
    }

    /// <summary>Same shape the report's own Elapsed tile uses, so the two read identically.</summary>
    private static string FormatElapsed(TimeSpan elapsed) =>
        elapsed < TimeSpan.Zero ? "—"
        : elapsed.TotalHours >= 1 ? $"{(int)elapsed.TotalHours}h {elapsed.Minutes}m {elapsed.Seconds}s"
        : elapsed.TotalMinutes >= 1 ? $"{elapsed.Minutes}m {elapsed.Seconds}s"
        : $"{elapsed.TotalSeconds:0.0}s";

    [RelayCommand]
    private void OpenReport()
    {
        try
        {
            OpenAsOperator(ReportPath);
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open report: {ex.Message}";
        }
    }

    /// <summary>
    /// Hands <paramref name="path"/> to the desktop AS THE INVOKING OPERATOR, not as root.
    ///
    /// The tool runs elevated, and a shell-execute open resolves the default application from the
    /// CURRENT user's association database — root's, not the operator's. So a report opened from an
    /// elevated run went to Safari on a machine whose owner uses Brave: the setting was never read,
    /// because it lives in the operator's account and root has its own. Same root cause, and the same
    /// SUDO_USER signal, as <see cref="Models.OperatorPaths"/> — which exists because an elevated run
    /// once wrote a finished Lab scan into /var/root/Desktop.
    ///
    /// Argument arrays throughout (Planning.md §4): the path is never concatenated into a shell string.
    /// Unelevated, or with no SUDO_USER, this is exactly the shell-execute call it always was.
    /// </summary>
    private static void OpenAsOperator(string path)
    {
        var sudoUser = Environment.GetEnvironmentVariable("SUDO_USER");
        var opener = OperatingSystem.IsMacOS() ? "/usr/bin/open"
            : OperatingSystem.IsLinux() ? "/usr/bin/xdg-open"
            : null;

        if (!Environment.IsPrivilegedProcess || string.IsNullOrWhiteSpace(sudoUser)
            || sudoUser == "root" || opener is null || !File.Exists(opener))
        {
            Process.Start(new ProcessStartInfo(path) { UseShellExecute = true });
            return;
        }

        // Already root, so this drops privileges rather than asking for them — no prompt.
        var start = new ProcessStartInfo("/usr/bin/sudo") { UseShellExecute = false };
        foreach (var argument in new[] { "-u", sudoUser, opener, path })
            start.ArgumentList.Add(argument);
        Process.Start(start);
    }

    [RelayCommand]
    private void OpenOutputFolder()
    {
        try
        {
            OpenAsOperator(OutputDirectory);
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open folder: {ex.Message}";
        }
    }

    [RelayCommand]
    private void StartNewScan() => StartNewScanRequested?.Invoke();
}
