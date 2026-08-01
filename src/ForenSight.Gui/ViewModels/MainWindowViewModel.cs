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

    /// <summary>The "open a saved index and search it" application mode. Not a wizard step: it runs
    /// with NO scan in progress, so it's a standalone sidebar section beside Scan/Licensing.</summary>
    public ContentSearchViewModel Search { get; } = new();

    /// <summary>Furthest wizard step the operator has actually reached this run. The sidebar only
    /// lets them jump BACK to a step they have already completed — never forward past one they
    /// haven't filled in, which would skip that step's own validation.</summary>
    private WizardStep _furthestStep = WizardStep.Template;

    /// <summary>Set when navigation is refused (only ever because a scan is mid-flight), cleared
    /// the moment a navigation actually succeeds or the scan stops. The shell renders it as an
    /// inline banner rather than a modal — the operator's next action is either "cancel the scan"
    /// or "wait", and both are one click away already.</summary>
    [ObservableProperty]
    private string? _navigationNotice;

    /// <summary>A scan in flight owns the target system; stepping backwards mid-run would let the
    /// operator edit the module list a running collector is iterating. Cancelling first is the
    /// supported route, and the notice below says so.</summary>
    public bool IsScanRunning => LiveScanStep.IsRunning;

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
            _furthestStep = WizardStep.Template;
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
        // A scan starting or stopping changes what navigation is allowed — and "stopping" includes
        // the operator cancelling, which is precisely the route out of a blocked back-navigation.
        LiveScanStep.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(LiveScanViewModel.IsRunning))
            {
                if (!LiveScanStep.IsRunning)
                    NavigationNotice = null;
                OnPropertyChanged(nameof(IsScanRunning));
                RefreshNavigationState();
            }
        };

        _currentStepViewModel = TemplateStep;
    }

    private void RefreshNavigationState()
    {
        OnPropertyChanged(nameof(CanGoNext));
        OnPropertyChanged(nameof(CanGoBack));
        OnPropertyChanged(nameof(ShowNextButton));
        OnPropertyChanged(nameof(ShowBackButton));
        OnPropertyChanged(nameof(ShowWizardNav));
        NextCommand.NotifyCanExecuteChanged();
        BackCommand.NotifyCanExecuteChanged();
        RefreshSidebarState();
    }

    partial void OnCurrentStepChanged(WizardStep value)
    {
        if (value > _furthestStep)
            _furthestStep = value;

        CurrentStepViewModel = value switch
        {
            WizardStep.Template => TemplateStep,
            WizardStep.Scope => ScopeStep,
            WizardStep.Modules => ModuleStep,
            WizardStep.LiveScan => LiveScanStep,
            WizardStep.Result => ResultStep,
            _ => TemplateStep,
        };

        RefreshNavigationState();
        RefreshSidebarState();
    }

    /// <summary>Side effects that belong to moving FORWARD specifically — applying the template to
    /// the module list, and committing the session + launching the scan. Deliberately NOT in
    /// <see cref="OnCurrentStepChanged"/>: now that the operator can navigate backwards and via the
    /// sidebar, re-entering Modules would silently re-apply the template over their hand-picked
    /// selections, and re-entering Live Scan would start a second scan over a finished one.</summary>
    private void ApplyForwardTransition(WizardStep target)
    {
        if (target == WizardStep.Modules)
        {
            // Mode-first flow: Live/Lab is decided upstream on the Template step, never derived
            // from the selected template's own .Lab field — SetLabMode must run BEFORE ApplyTemplate
            // so ApplyTemplate's own Lab-only-flag clamp sees the right mode for this application.
            ModuleStep.SetLabMode(TemplateStep.IsLabMode);
            ModuleStep.ApplyTemplate(TemplateStep.Selected.Template);
        }

        if (target == WizardStep.LiveScan)
        {
            _session.LabMode = TemplateStep.IsLabMode;
            _session.TargetPath = ScopeStep.PrimaryTargetPath ?? Environment.CurrentDirectory;
            _session.OutputDirectory = TemplateStep.OutputDirectory;
            _session.SelectedModules = ModuleStep.SelectedModules;
            _session.CaseNumber = TemplateStep.CaseNumber;
            _session.CaptureRam = ModuleStep.CaptureRam;
            _session.ContentExtraction = ModuleStep.ContentExtraction;
            _session.CarveUnallocated = ModuleStep.CarveUnallocated;
            _session.EncryptionFileTriage = ModuleStep.EncryptionFileTriage;
            _session.BitlockerRecoveryKey = ModuleStep.BitlockerRecoveryKey;
            _session.IndexPassphrase = ModuleStep.EffectiveIndexPassphrase;
            _session.IndexLicenceBound = ModuleStep.WantsLicenceBoundIndex;
            _session.Analyzers = _registry.Analyzers;
            LiveScanStep.Start();
        }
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

    /// <summary>Back is reachable from every step except the first — including Result, so a fast
    /// scan doesn't strand the operator on the summary with no way to re-read the log. The one
    /// hard block is a scan actually in flight.</summary>
    public bool CanGoBack => CurrentStep > WizardStep.Template && !IsScanRunning;

    public bool ShowBackButton => CurrentStep > WizardStep.Template;

    /// <summary>Next only makes sense up to Modules — Live Scan advances itself on completion and
    /// Result has its own OpenReport/StartNewScan actions.</summary>
    public bool ShowNextButton => CurrentStep < WizardStep.LiveScan;

    public bool ShowWizardNav => ShowBackButton || ShowNextButton;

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
        OnPropertyChanged(nameof(CanJumpToTemplate));
        OnPropertyChanged(nameof(CanJumpToScope));
        OnPropertyChanged(nameof(CanJumpToModules));
        OnPropertyChanged(nameof(CanJumpToLiveScan));
        OnPropertyChanged(nameof(CanJumpToResult));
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
        var target = (WizardStep)((int)CurrentStep + 1);
        NavigationNotice = null;
        ApplyForwardTransition(target);
        CurrentStep = target;
    }

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        if (CurrentStep <= WizardStep.Template)
            return;
        if (IsScanRunning)
        {
            NavigationNotice = ScanRunningNotice;
            return;
        }
        NavigationNotice = null;
        CurrentStep = (WizardStep)((int)CurrentStep - 1);
    }

    private const string ScanRunningNotice =
        "A scan is running. Cancel it before going back to an earlier step.";

    /// <summary>Sidebar step jump. Forward jumps are refused (each step gates the next on its own
    /// validation), and any jump is refused mid-scan — the operator is told to cancel first rather
    /// than left clicking a dead control with no explanation.</summary>
    [RelayCommand]
    private void GoToStep(WizardStep step)
    {
        CurrentSection = AppSection.Scan;

        if (step == CurrentStep)
            return;

        if (IsScanRunning)
        {
            NavigationNotice = ScanRunningNotice;
            return;
        }

        if (step > _furthestStep)
        {
            NavigationNotice = "Finish the current step first.";
            return;
        }

        NavigationNotice = null;
        CurrentStep = step;
    }

    /// <summary>Whether a given sidebar step row should render as an enabled jump target. Bound
    /// per-row in the shell; recomputed by <see cref="RefreshSidebarState"/>.</summary>
    public bool CanJumpToTemplate => !IsScanRunning && _furthestStep >= WizardStep.Template;
    public bool CanJumpToScope => !IsScanRunning && _furthestStep >= WizardStep.Scope;
    public bool CanJumpToModules => !IsScanRunning && _furthestStep >= WizardStep.Modules;
    public bool CanJumpToLiveScan => !IsScanRunning && _furthestStep >= WizardStep.LiveScan;
    public bool CanJumpToResult => !IsScanRunning && _furthestStep >= WizardStep.Result;
}
