using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;
using ForenSight.Gui.Models;
using ForenSight.Modules;

namespace ForenSight.Gui.ViewModels;

/// <summary>
/// The GUI shell's composition root. Builds the SAME registry the CLI builds
/// (<c>ModuleRegistry.CreateDefault().RegisterDefaults()</c>, from ForenSight.Modules) and
/// drives the six UI.md §9 screens as a linear wizard plus a separate Licensing section.
/// Nothing here reimplements scan logic — LiveScanViewModel calls ForenSight.Core.ScanRunner
/// directly, the identical method the CLI's `triage scan` command calls.
/// </summary>
public sealed partial class MainWindowViewModel : ViewModelBase
{
    private readonly ModuleRegistry _registry = ModuleRegistry.CreateDefault().RegisterDefaults();
    private readonly ScanSession _session = new();

    public TemplateSelectorViewModel TemplateStep { get; } = new();
    public ScopeSelectionViewModel ScopeStep { get; } = new();
    public ModuleSelectionViewModel ModuleStep { get; }
    public LiveScanViewModel LiveScanStep { get; }
    public ResultHandoffViewModel ResultStep { get; }
    public LicensingViewModel Licensing { get; } = new();

    /// <summary>Gateway #10 (docs/gateways/content-search-index.md §6 Q11) — the "open a saved index
    /// and search it" application mode. Not a wizard step: it runs with NO scan in progress, so it's a
    /// standalone sidebar section beside Scan/Licensing, exactly like Licensing.</summary>
    public ContentSearchViewModel Search { get; } = new();

    [ObservableProperty]
    private AppSection _currentSection = AppSection.Scan;

    [ObservableProperty]
    private WizardStep _currentStep = WizardStep.Template;

    [ObservableProperty]
    private ViewModelBase _currentStepViewModel;

    /// <summary>UI.md v2.1 §4 — sidebar collapses to a slim icon-only rail; the collapse
    /// control itself is icon-only too (never a text "Collapse" button, §10).</summary>
    [ObservableProperty]
    private bool _isSidebarCollapsed;

    /// <summary>Chevron glyph for the icon-only collapse button — « when expanded (collapses
    /// left), » when collapsed (expands right).</summary>
    public string SidebarToggleGlyph => IsSidebarCollapsed ? "»" : "«";

    partial void OnIsSidebarCollapsedChanged(bool value) => OnPropertyChanged(nameof(SidebarToggleGlyph));

    [RelayCommand]
    private void ToggleSidebar() => IsSidebarCollapsed = !IsSidebarCollapsed;

    public MainWindowViewModel()
    {
        ModuleStep = new ModuleSelectionViewModel(_registry);
        LiveScanStep = new LiveScanViewModel(_session);
        ResultStep = new ResultHandoffViewModel(_session);

        LiveScanStep.Completed += () =>
        {
            ResultStep.Refresh();
            CurrentStep = WizardStep.Result;
        };
        ResultStep.StartNewScanRequested += () =>
        {
            _session.Reset();
            TemplateStep.SetMode(false); // back to the Live default; also re-filters the card list
            // "custom" specifically, never FilteredTemplates.First() — that would resolve to
            // quick-triage (first in the catalog) and silently re-enable its 6 modules on the next
            // scan, the exact bug the constructor's own custom-default already guards against once.
            TemplateStep.Select(TemplateStep.Templates.First(t => t.Template.Id == "custom"));
            ModuleStep.ResetForNewScan();
            foreach (var d in ScopeStep.Drives)
                d.IsSelected = false;
            CurrentStep = WizardStep.Template;
        };

        // CanGoNext/CanGoBack derive from step-VM state that isn't itself a plain
        // ObservableProperty (IsValid is computed) — re-check the Next/Back commands
        // whenever any of those step VMs raise a change, rather than binding XAML
        // directly to a property nothing tells it to re-read.
        TemplateStep.PropertyChanged += (_, _) => RefreshNavigationState();
        ScopeStep.PropertyChanged += (_, _) => RefreshNavigationState();
        ModuleStep.PropertyChanged += (_, _) => RefreshNavigationState();

        _currentStepViewModel = TemplateStep;
    }

    private void RefreshNavigationState()
    {
        OnPropertyChanged(nameof(CanGoNext));
        OnPropertyChanged(nameof(CanGoBack));
        OnPropertyChanged(nameof(ShowWizardNav));
        NextCommand.NotifyCanExecuteChanged();
        BackCommand.NotifyCanExecuteChanged();
    }

    partial void OnCurrentStepChanged(WizardStep value)
    {
        CurrentStepViewModel = value switch
        {
            WizardStep.Template => TemplateStep,
            WizardStep.Scope => ScopeStep,
            WizardStep.Modules => ModuleStep,
            WizardStep.LiveScan => LiveScanStep,
            WizardStep.Result => ResultStep,
            _ => TemplateStep,
        };

        if (value == WizardStep.Modules)
        {
            // Mode-first flow: Live/Lab is decided upstream on the Template step now, never derived
            // from the selected template's own .Lab field — SetLabMode must run BEFORE ApplyTemplate
            // so ApplyTemplate's own Lab-only-flag clamp (see ModuleSelectionViewModel) sees the right
            // mode for this template application.
            ModuleStep.SetLabMode(TemplateStep.IsLabMode);
            ModuleStep.ApplyTemplate(TemplateStep.Selected.Template);
        }

        if (value == WizardStep.LiveScan)
        {
            _session.LabMode = TemplateStep.IsLabMode;
            _session.TargetPath = ScopeStep.PrimaryTargetPath ?? Environment.CurrentDirectory;
            _session.OutputDirectory = ScopeStep.OutputDirectory;
            _session.SelectedModules = ModuleStep.SelectedModules;
            _session.CaseNumber = TemplateStep.CaseNumber;
            _session.CaptureRam = ModuleStep.CaptureRam;
            _session.ContentExtraction = ModuleStep.ContentExtraction;
            _session.CarveUnallocated = ModuleStep.CarveUnallocated;
            _session.EncryptionFileTriage = ModuleStep.EncryptionFileTriage;
            _session.BitlockerRecoveryKey = ModuleStep.BitlockerRecoveryKey;
            _session.Analyzers = _registry.Analyzers;
            LiveScanStep.Start();
        }

        RefreshNavigationState();
        RefreshSidebarState();
    }

    public bool CanGoNext => CurrentStep switch
    {
        WizardStep.Template => TemplateStep.IsValid,
        WizardStep.Scope => ScopeStep.IsValid,
        WizardStep.Modules => ModuleStep.IsValid,
        WizardStep.LiveScan => false, // advances automatically on completion
        WizardStep.Result => false,
        _ => false,
    };

    public bool CanGoBack => CurrentStep is > WizardStep.Template and < WizardStep.LiveScan;

    /// <summary>Back/Next only make sense on Template/Scope/Modules — Live Scan advances
    /// itself on completion and Result has its own OpenReport/StartNewScan actions.</summary>
    public bool ShowWizardNav => CurrentStep < WizardStep.LiveScan;

    // Plain bool convenience properties for the sidebar's "active" state (UI.md §4) — kept as
    // simple C# rather than XAML enum-equality converters, one MainWindow.axaml can bind to
    // directly without a converter per nav row.
    public bool IsScanSectionActive => CurrentSection == AppSection.Scan;
    public bool IsLicensingSectionActive => CurrentSection == AppSection.Licensing;
    public bool IsSearchSectionActive => CurrentSection == AppSection.Search;
    public bool IsTemplateStepActive => IsScanSectionActive && CurrentStep == WizardStep.Template;
    public bool IsScopeStepActive => IsScanSectionActive && CurrentStep == WizardStep.Scope;
    public bool IsModulesStepActive => IsScanSectionActive && CurrentStep == WizardStep.Modules;
    public bool IsLiveScanStepActive => IsScanSectionActive && CurrentStep == WizardStep.LiveScan;
    public bool IsResultStepActive => IsScanSectionActive && CurrentStep == WizardStep.Result;

    private void RefreshSidebarState()
    {
        OnPropertyChanged(nameof(IsScanSectionActive));
        OnPropertyChanged(nameof(IsLicensingSectionActive));
        OnPropertyChanged(nameof(IsSearchSectionActive));
        OnPropertyChanged(nameof(IsTemplateStepActive));
        OnPropertyChanged(nameof(IsScopeStepActive));
        OnPropertyChanged(nameof(IsModulesStepActive));
        OnPropertyChanged(nameof(IsLiveScanStepActive));
        OnPropertyChanged(nameof(IsResultStepActive));
    }

    partial void OnCurrentSectionChanged(AppSection value) => RefreshSidebarState();

    [RelayCommand]
    private void GoToLicensing() => CurrentSection = AppSection.Licensing;

    [RelayCommand]
    private void GoToScan() => CurrentSection = AppSection.Scan;

    [RelayCommand]
    private void GoToSearch() => CurrentSection = AppSection.Search;

    /// <summary>Called once by the shell on window close so the search screen's decrypted scratch
    /// copy (Gateway #10 §7) is wiped even if the operator never clicked "Close index", and the
    /// live-scan facts store (Gateway #17) is disposed even if the operator closes mid-scan.</summary>
    public void Shutdown()
    {
        Search.Shutdown();
        LiveScanStep.Shutdown();
    }

    [RelayCommand(CanExecute = nameof(CanGoNext))]
    private void Next()
    {
        if (!CanGoNext)
            return;
        CurrentStep = (WizardStep)((int)CurrentStep + 1);
    }

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        if (!CanGoBack)
            return;
        CurrentStep = (WizardStep)((int)CurrentStep - 1);
    }
}
