using System.Collections.ObjectModel;
using System.Runtime.InteropServices;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// The Settings page: machine facts, the performance caps (Auto by default, or Custom / a saved preset) and the
/// reference-data folder. It is the ONE source the scan reads — <see cref="MainWindowViewModel"/> copies the
/// effective values into <see cref="ScanSession"/> when the scan starts. Auto yields nulls so Core runs the
/// disk probe; every launch starts in Auto (no "last used" memory); the presets file is written only on Save/Delete.
/// </summary>
public sealed partial class SettingsViewModel : ViewModelBase
{
    public const string AutoLabel = "Auto (this machine)";
    public const string CustomLabel = "Custom";
    // Ceilings follow this machine's logical cores (ScanRunner applies the same limits).
    public int MaxModules { get; } = ScanRunner.MaxParallelModules;
    public int MaxWorkers { get; } = ScanRunner.MaxWorkers;
    public string ModulesRangeLabel => $"MODULES AT ONCE (1–{MaxModules})";
    public string WorkersRangeLabel => $"WORKER THREADS (1–{MaxWorkers})";

    private readonly string _presetsFile;
    private readonly string _themeFile;
    private List<PerformancePreset> _presets = new();
    private bool _applying;

    // ---- This machine (read once, no process spawn, no write) ---------------------------------
    public int Cores { get; } = Environment.ProcessorCount;
    public string RamText { get; } = $"{GC.GetGCMemoryInfo().TotalAvailableMemoryBytes / 1073741824.0:0.#} GB";
    public string OsText { get; } = $"{OsNames.Display(HostOsDetector.Current)} · {RuntimeInformation.OSArchitecture}";
    public string DiskNote => "Disk type is checked against the target when the scan starts — an HDD drops to 1 module and 2 workers automatically.";

    // ---- Performance ---------------------------------------------------------------------------
    public int AutoModules { get; } = ScanRunner.DefaultParallelModules;
    public int AutoWorkers { get; } = ScanRunner.ResolveWorkers(null, false, "").Cap;
    public string AutoReason => $"Recommended for this machine: {Cores} logical cores, so {AutoWorkers} worker threads and {AutoModules} modules at once.";
    public string HelpText => "More than 4 modules rarely helps — one long module sets the pace. Worker threads speed up hashing, YARA and document extraction on many-core machines.";

    /// <summary>Auto first, then saved presets, then Custom while the operator's own numbers are in play.</summary>
    public ObservableCollection<string> PresetNames { get; } = new();
    public string PresetHint => _presets.Count == 0
        ? "No saved presets yet. Set the numbers below and click Save as preset… to keep them on this USB."
        : $"{_presets.Count} saved preset{(_presets.Count == 1 ? "" : "s")} on this USB — open the list and pick one to load it.";

    [ObservableProperty] private string? _selectedPreset = AutoLabel;
    [ObservableProperty] private decimal? _modulesValue;
    [ObservableProperty] private decimal? _workersValue;
    [ObservableProperty] private bool _isSavingPreset;
    [ObservableProperty] private string _newPresetName = "";
    [ObservableProperty] private string? _presetsMessage;

    public bool IsAuto => SelectedPreset == AutoLabel;
    public bool IsSavedPresetSelected => SelectedPreset is { } n && _presets.Any(p => p.Name == n);
    public double ValuesOpacity => IsAuto ? 0.55 : 1.0;
    public string PresetsFilePath => _presetsFile;

    public int? EffectiveParallelModules => IsAuto ? null : Math.Clamp((int)(ModulesValue ?? AutoModules), 1, MaxModules);
    public int? EffectiveWorkers => IsAuto ? null : Math.Clamp((int)(WorkersValue ?? AutoWorkers), 1, MaxWorkers);

    /// <summary>Caption on the Modules screen.</summary>
    public string PerformanceSummary => IsAuto
        ? $"Performance: Auto ({AutoModules} modules · {AutoWorkers} workers) — change in Settings"
        : $"Performance: {SelectedPreset} ({EffectiveParallelModules} modules · {EffectiveWorkers} workers) — change in Settings";

    // ---- Reference data (sidecar) --------------------------------------------------------------
    /// <summary>The operator's explicit folder; null = the default resolution.</summary>
    [ObservableProperty] private string? _sidecarPath;
    [ObservableProperty] private string? _sidecarNotice;

    public string ResolvedSidecar => SidecarBase.Resolve(SidecarPath);
    public string SidecarSummary => SidecarStatus.Describe(ResolvedSidecar);
    public bool HasCustomSidecar => SidecarPath is not null;

    /// <summary>Raised when anything a scan or another screen reads from here has changed.</summary>
    public event Action? EffectiveChanged;

    // ---- Appearance (colour theme, kept on the tool medium like the presets) --------------------
    public IReadOnlyList<ThemeOption> Themes { get; } = AppTheme.CreateAll();
    [ObservableProperty] private string? _themeMessage;

    [RelayCommand]
    private void SelectTheme(ThemeOption option)
    {
        foreach (var t in Themes) t.IsSelected = t == option;
        AppTheme.Apply(option);
        ThemeMessage = ThemeStore.Save(_themeFile, option.Key);
    }

    public SettingsViewModel(string? root = null)
    {
        _presetsFile = PresetStore.PathFor(root ?? ScanSession.LicenseHome);
        _themeFile = ThemeStore.PathFor(root ?? ScanSession.LicenseHome);
        var saved = ThemeStore.Load(_themeFile);
        var current = Themes.FirstOrDefault(t => t.Key == saved) ?? Themes.First(t => t.Key == AppTheme.DefaultKey);
        current.IsSelected = true;
        AppTheme.Apply(current);
        var (presets, error) = PresetStore.Load(_presetsFile);
        _presets = presets;
        PresetsMessage = error;
        ApplyAuto();
    }

    // ---- Selection / editing -------------------------------------------------------------------
    partial void OnSelectedPresetChanged(string? value)
    {
        if (_applying || value is null)
            return;
        if (value == AutoLabel)
            ApplyAuto();
        else if (_presets.FirstOrDefault(p => p.Name == value) is { } preset)
            ApplyPreset(preset);
        else
            return;
        AfterModeChange();
    }

    partial void OnModulesValueChanged(decimal? value) => OnEdited();
    partial void OnWorkersValueChanged(decimal? value)
    {
        OnPropertyChanged(nameof(WorkersSlider));
        OnEdited();
    }

    /// <summary>The same worker count as <see cref="WorkersValue"/>, as a double for the slider (editing it leaves Auto, like the number box did).</summary>
    public double WorkersSlider
    {
        get => (double)(WorkersValue ?? AutoWorkers);
        set => WorkersValue = (decimal)Math.Round(value);
    }

    // Editing either number in Auto or a preset leaves that mode: the list gains "Custom" and selects it.
    private void OnEdited()
    {
        if (_applying || SelectedPreset == CustomLabel)
        {
            if (!_applying) EffectiveChanged?.Invoke();
            return;
        }
        RebuildNames(CustomLabel);
        AfterModeChange();
    }

    partial void OnSidecarPathChanged(string? value)
    {
        OnPropertyChanged(nameof(ResolvedSidecar));
        OnPropertyChanged(nameof(SidecarSummary));
        OnPropertyChanged(nameof(HasCustomSidecar));
        EffectiveChanged?.Invoke();
    }

    private void ApplyAuto()
    {
        _applying = true;
        ModulesValue = AutoModules;
        WorkersValue = AutoWorkers;
        _applying = false;
        RebuildNames(AutoLabel);
    }

    private void ApplyPreset(PerformancePreset p)
    {
        _applying = true;
        ModulesValue = p.ParallelModules;
        WorkersValue = p.Workers;
        _applying = false;
        PresetsMessage = null;
        if (p.SidecarPath is not null)
        {
            if (Directory.Exists(p.SidecarPath) && SidecarBase.HasAnyDataset(p.SidecarPath))
                SidecarPath = p.SidecarPath;
            else
            {
                SidecarPath = null;
                PresetsMessage = $"Preset '{p.Name}' names the reference-data folder {p.SidecarPath}, which was not found or holds no " +
                                 "reference data on this machine. The default reference data is used instead.";
            }
        }
    }

    // Rebuilds the dropdown and re-selects without re-entering the selection handler.
    private void RebuildNames(string select)
    {
        _applying = true;
        PresetNames.Clear();
        PresetNames.Add(AutoLabel);
        foreach (var p in _presets)
            PresetNames.Add(p.Name);
        if (select == CustomLabel)
            PresetNames.Add(CustomLabel);
        SelectedPreset = select;
        _applying = false;
        OnPropertyChanged(nameof(PresetHint));
    }

    private void AfterModeChange()
    {
        OnPropertyChanged(nameof(IsAuto));
        OnPropertyChanged(nameof(IsSavedPresetSelected));
        OnPropertyChanged(nameof(ValuesOpacity));
        OnPropertyChanged(nameof(PerformanceSummary));
        DeletePresetCommand.NotifyCanExecuteChanged();
        EffectiveChanged?.Invoke();
    }

    [RelayCommand]
    private void ResetToAuto()
    {
        PresetsMessage = null;
        ApplyAuto();
        AfterModeChange();
    }

    // ---- Presets (the only writes this page ever makes) ----------------------------------------
    [RelayCommand]
    private void BeginSavePreset()
    {
        NewPresetName = IsSavedPresetSelected ? SelectedPreset! : "";
        IsSavingPreset = true;
    }

    [RelayCommand]
    private void CancelSavePreset() => IsSavingPreset = false;

    [RelayCommand]
    private void ConfirmSavePreset()
    {
        var name = NewPresetName.Trim();
        if (name.Length == 0 || name.Equals(AutoLabel, StringComparison.OrdinalIgnoreCase) || name.Equals(CustomLabel, StringComparison.OrdinalIgnoreCase))
        {
            PresetsMessage = "Give the preset a name of its own — 'Auto' and 'Custom' are reserved.";
            return;
        }

        var preset = new PerformancePreset(name,
            Math.Clamp((int)(ModulesValue ?? AutoModules), 1, MaxModules),
            Math.Clamp((int)(WorkersValue ?? AutoWorkers), 1, MaxWorkers), SidecarPath);
        var next = _presets.Where(p => !p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Append(preset).ToList();
        if (PresetStore.Save(_presetsFile, next) is { } error)
        {
            PresetsMessage = error;
            return;
        }

        _presets = next;
        PresetsMessage = null;
        IsSavingPreset = false;
        RebuildNames(name);
        AfterModeChange();
    }

    private bool CanDeletePreset() => IsSavedPresetSelected;

    [RelayCommand(CanExecute = nameof(CanDeletePreset))]
    private void DeletePreset()
    {
        var name = SelectedPreset;
        var next = _presets.Where(p => p.Name != name).ToList();
        if (PresetStore.Save(_presetsFile, next) is { } error)
        {
            PresetsMessage = error;
            return;
        }

        _presets = next;
        PresetsMessage = null;
        ApplyAuto();
        AfterModeChange();
    }

    // ---- Sidecar -------------------------------------------------------------------------------
    /// <summary>Accepts a folder only when it holds reference data; otherwise keeps the old value and says why.</summary>
    public bool TrySetSidecar(string path)
    {
        if (!Directory.Exists(path) || !SidecarBase.HasAnyDataset(path))
        {
            SidecarNotice = "No keywords/, hashsets/, yara/ … folders found here. The previous reference-data folder is still in use.";
            return false;
        }

        SidecarNotice = null;
        SidecarPath = path;
        return true;
    }

    [RelayCommand]
    private void UseDefaultSidecar()
    {
        SidecarNotice = null;
        SidecarPath = null;
    }
}
