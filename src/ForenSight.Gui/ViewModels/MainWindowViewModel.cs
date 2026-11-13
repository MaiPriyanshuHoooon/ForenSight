using Avalonia.Threading;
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
    public LicensingViewModel Licensing { get; }
    public SettingsViewModel Settings { get; } = new();
    public UpdatesViewModel Updates { get; } = new();

    /// <summary>The "open a saved index and search it" application mode. Not a wizard step: it runs
    /// with NO scan in progress, so it's a standalone sidebar section beside Scan/Licensing.</summary>

    /// <summary>Furthest wizard step the operator has actually reached this run. The sidebar only
    /// lets them jump BACK to a step they have already completed — never forward past one they
    /// haven't filled in, which would skip that step's own validation.</summary>
    private WizardStep _furthestStep = WizardStep.Template;

    /// <summary>Transient refusal message — why a navigation didn't happen. Behaves like a toast:
    /// it fades on its own after a few seconds, and it is torn down the moment the operator moves
    /// anywhere else, so a warning raised on the Modules step can never follow them to Licensing
    /// and sit there unexplained.</summary>
    [ObservableProperty]
    private string? _navigationNotice;

    private DispatcherTimer? _noticeTimer;

    private const int NoticeSeconds = 4;

    private void ShowNotice(string message)
    {
        NavigationNotice = message;
        StopNoticeTimer();
        try
        {
            // Auto-dismiss. Guarded because a DispatcherTimer needs a live Avalonia dispatcher,
            // which unit tests constructing this VM directly don't have — there the notice simply
            // stays until the next navigation clears it, which is still correct behaviour.
            _noticeTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(NoticeSeconds) };
            _noticeTimer.Tick += (_, _) => ClearNotice();
            _noticeTimer.Start();
        }
        catch (Exception)
        {
            _noticeTimer = null;
        }
    }

    private void StopNoticeTimer()
    {
        if (_noticeTimer is null)
            return;
        _noticeTimer.Stop();
        _noticeTimer = null;
    }

    private void ClearNotice()
    {
        StopNoticeTimer();
        NavigationNotice = null;
    }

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
        ScopeStep.Presets = TemplateStep;
        LiveScanStep = new LiveScanViewModel(_session);
        ResultStep = new ResultHandoffViewModel(_session);
        Licensing = new LicensingViewModel(_session);

        // One effective sidecar and performance setting feeds the template list, the Modules screen and the scan.
        _syncedSidecar = Settings.ResolvedSidecar;
        Settings.EffectiveChanged += SyncSettings;
        SyncSettings();

        LiveScanStep.Completed += () =>
        {
            ResultStep.Refresh();
            CurrentStep = WizardStep.Result;
        };
        ResultStep.StartNewScanRequested += () =>
        {
            _session.Reset();
            ScopeStep.IosBackupPassword = "";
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
                    ClearNotice();
                OnPropertyChanged(nameof(IsScanRunning));
                Updates.IsScanRunning = LiveScanStep.IsRunning;
                RefreshNavigationState();
            }
        };

        _currentStepViewModel = TemplateStep;
    }

    private string? _syncedSidecar;

    private void SyncSettings()
    {
        ModuleStep.PerformanceSummary = Settings.PerformanceSummary;
        var sidecar = Settings.ResolvedSidecar;
        if (sidecar == _syncedSidecar)
            return;
        _syncedSidecar = sidecar;
        ModuleStep.SidecarSummary = Settings.SidecarSummary;
        TemplateStep.ReloadTemplates(sidecar);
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
        // A refusal message belongs to the screen that raised it. Landing anywhere new retires it.
        ClearNotice();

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
        if (target == WizardStep.Scope)
        {
            ScopeStep.IsLabMode = TemplateStep.IsLabMode;
            ScopeStep.SidecarPath = _session.SidecarPath;
        }

        if (target == WizardStep.Modules)
        {
            // Mode-first flow: Live/Lab is decided upstream on the Template step, never derived
            // from the selected template's own .Lab field — SetLabMode must run BEFORE ApplyTemplate
            // so ApplyTemplate's own Lab-only-flag clamp sees the right mode for this application.
            ScopeStep.IsLabMode = TemplateStep.IsLabMode;
            ModuleStep.SetLabMode(TemplateStep.IsLabMode);
            ModuleStep.ApplyTemplate(TemplateStep.Selected.Template);
            ModuleStep.SetScanRoots(ScopeStep.SelectedRoots);
            // After the template: a phone run shows the phone modules instead (templates select computer modules).
            ModuleStep.SetTargetKind(ScopeStep.IsPhone && ScopeStep.SelectedPhone is { } phone ? phone.Device.Target.Kind : TargetKind.Computer);
        }

        if (target == WizardStep.LiveScan)
        {
            CaptureScanSettings();
            LiveScanStep.Start();
        }
    }

    /// <summary>Copies every wizard choice into the scan session (and wipes the iPhone password from the Scope step
    /// once copied). Separate from starting the scan so a test can check the hand-over alone.</summary>
    internal void CaptureScanSettings()
    {
        {
            _session.LabMode = TemplateStep.IsLabMode;
            var phoneTarget = ScopeStep.IsPhone ? ScopeStep.SelectedPhone?.Device : null;
            _session.Device = phoneTarget?.Target;
            _session.DiscoveryFootprint = phoneTarget is null ? Array.Empty<FootprintEntry>() : ScopeStep.DiscoveryFootprint;
            _session.EvidenceSource = phoneTarget is null ? null : EvidenceSource.ForDevice(phoneTarget.Target) with
            {
                Model = phoneTarget.Model, Manufacturer = phoneTarget.Manufacturer, OsVersion = phoneTarget.OsVersion,
            };
            _session.IosBackupPassword = phoneTarget?.Target.Kind == TargetKind.IosDevice && ScopeStep.IosBackupPassword.Length > 0
                ? ScopeStep.IosBackupPassword : null;
            _session.PhoneCategories = phoneTarget is null ? null : ModuleStep.PhoneCategories;
            // The owner's password lives in exactly one place for exactly one scan: the Scope field is wiped as soon
            // as it is handed over, so it is not kept for the rest of the process or applied to the next iPhone.
            ScopeStep.IosBackupPassword = "";
            _session.TargetPath = phoneTarget?.Target.ToString() ?? ScopeStep.PrimaryTargetPath ?? Environment.CurrentDirectory;
            _session.OutputDirectory = TemplateStep.OutputDirectory;
            _session.SelectedModules = ModuleStep.SelectedModules;
            _session.CaseNumber = TemplateStep.CaseNumber;
            _session.DisplayTimeZone = TemplateStep.TimeZoneId;
            _session.SaveCaseDatabase = TemplateStep.SaveCaseDatabase;
            _session.TemplateId = TemplateStep.Selected.Template.Id;
            _session.CaptureRam = ModuleStep.CaptureRam;
            _session.RecoverFileVaultSnapshots = ModuleStep.RecoverFileVaultSnapshots;
            _session.ContentExtraction = ModuleStep.ContentExtraction;
            _session.Ocr = ModuleStep.Ocr;
            _session.CarveUnallocated = ModuleStep.CarveUnallocated;
            _session.EncryptionFileTriage = ModuleStep.EncryptionFileTriage;
            _session.BitlockerRecoveryKey = ModuleStep.BitlockerRecoveryKey;
            _session.HashAll = ModuleStep.HashAll;
            _session.WifiPasswords = ModuleStep.WifiPasswords;
            _session.AllEventIds = ModuleStep.AllEventIds;
            _session.AllLogRecords = ModuleStep.AllLogRecords;
            _session.AllContainerLogs = ModuleStep.AllContainerLogs;
            _session.KeepServicingArtifacts = ModuleStep.KeepServicingArtifacts;
            _session.IncludeSystemDeletions = ModuleStep.IncludeSystemDeletions;
            _session.AllFilesystemRecords = ModuleStep.AllFilesystemRecords;
            _session.CarveWholeDisk = ModuleStep.CarveWholeDisk;
            _session.StaleAfterDays = ModuleStep.EffectiveStaleAfterDays;
            _session.ReportFactCap = ModuleStep.EffectiveReportFactCap;
            _session.Screenshot = ModuleStep.Screenshot;
            _session.ActiveNetworkSweep = ModuleStep.ActiveNetworkSweep;
            _session.ReverseDns = ModuleStep.ReverseDns;
            _session.ExternalIp = ModuleStep.ExternalIp;
            _session.HashScopeRoots = ModuleStep.SelectedHashRoots;
            _session.ContentScopeRoots = ModuleStep.SelectedContentRoots;
            _session.DeletedScopeRoots = ModuleStep.SelectedDeletedRoots;
            _session.HideUnknownLocationDeleted = ModuleStep.HideUnknownLocationDeleted;
            _session.IndexPassphrase = ModuleStep.EffectiveIndexPassphrase;
            _session.IndexLicenceBound = ModuleStep.WantsLicenceBoundIndex;
            _session.MaxParallelModules = Settings.EffectiveParallelModules;
            _session.WorkerThreads = Settings.EffectiveWorkers;
            _session.SidecarPath = Settings.SidecarPath;
            _session.Analyzers = _registry.Analyzers;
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

    public bool ShowWizardNav => IsScanSectionActive && (ShowBackButton || ShowNextButton);

    // Plain bool convenience properties for the sidebar's "active" state (UI.md §4) — kept as
    // simple C# rather than XAML enum-equality converters, one MainWindow.axaml can bind to
    // directly without a converter per nav row.
    public bool IsScanSectionActive => CurrentSection == AppSection.Scan;
    public bool IsLicensingSectionActive => CurrentSection == AppSection.Licensing;
    public bool IsUpdatesSectionActive => CurrentSection == AppSection.Updates;
    public bool IsSettingsSectionActive => CurrentSection == AppSection.Settings;
    public bool IsTemplateStepActive => IsScanSectionActive && CurrentStep == WizardStep.Template;
    public bool IsScopeStepActive => IsScanSectionActive && CurrentStep == WizardStep.Scope;
    public bool IsModulesStepActive => IsScanSectionActive && CurrentStep == WizardStep.Modules;
    public bool IsLiveScanStepActive => IsScanSectionActive && CurrentStep == WizardStep.LiveScan;
    public bool IsResultStepActive => IsScanSectionActive && CurrentStep == WizardStep.Result;

    private void RefreshSidebarState()
    {
        OnPropertyChanged(nameof(IsScanSectionActive));
        OnPropertyChanged(nameof(IsLicensingSectionActive));
        OnPropertyChanged(nameof(IsUpdatesSectionActive));
        OnPropertyChanged(nameof(IsSettingsSectionActive));
        OnPropertyChanged(nameof(ShowWizardNav));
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
        OnPropertyChanged(nameof(IsTemplateStepDone));
        OnPropertyChanged(nameof(IsScopeStepDone));
        OnPropertyChanged(nameof(IsModulesStepDone));
        OnPropertyChanged(nameof(IsLiveScanStepDone));
        OnPropertyChanged(nameof(NextLabel));
        OnPropertyChanged(nameof(FooterHint));
    }

    // Presentation state for the stepper and the one primary action; no rules live here.
    // Real host facts for the case card and context bar.
    public string MachineName => Environment.MachineName;
    public string HostLine => $"{ScopeStep.DetectedOsName}, this computer";
    public string OsDescription { get; } = ShortOs(System.Runtime.InteropServices.RuntimeInformation.OSDescription);

    // macOS reports "Darwin 27.0.0 Darwin Kernel Version …"; keep the readable head.
    private static string ShortOs(string d) =>
        OsNames.MacProductVersion() ?? (d.IndexOf(" Darwin Kernel", StringComparison.Ordinal) is var i and > 0 ? d[..i] : d);
    public FullDiskAccessViewModel FullDiskAccess => FullDiskAccessViewModel.Instance;

    public bool IsTemplateStepDone => CurrentStep > WizardStep.Template;
    public bool IsScopeStepDone => CurrentStep > WizardStep.Scope;
    public bool IsModulesStepDone => CurrentStep > WizardStep.Modules;
    public bool IsLiveScanStepDone => CurrentStep > WizardStep.LiveScan;

    public string NextLabel => CurrentStep switch
    {
        WizardStep.Template => "Continue to scope",
        WizardStep.Scope => "Review modules",
        WizardStep.Modules => "Start scan",
        _ => "Next",
    };

    public string FooterHint => CurrentStep switch
    {
        WizardStep.Template => "Nothing is written to this computer except the report folder.",
        WizardStep.Modules => "Analysis runs after collection, whatever you choose here.",
        WizardStep.Result => "The report opens offline in your default browser.",
        _ => "",
    };

    partial void OnCurrentSectionChanged(AppSection value)
    {
        // Same rule as OnCurrentStepChanged: switching to Licensing must not carry a
        // scan-wizard warning across with it.
        ClearNotice();
        RefreshSidebarState();
    }

    [RelayCommand]
    private void GoToLicensing() => CurrentSection = AppSection.Licensing;

    [RelayCommand]
    private void GoToScan() => CurrentSection = AppSection.Scan;

    [RelayCommand]
    private void GoToUpdates()
    {
        CurrentSection = AppSection.Updates;
        Updates.Reload(); // status is read when the page is opened, never at startup
    }

    [RelayCommand]
    private void GoToSettings() => CurrentSection = AppSection.Settings;

    /// <summary>Called once by the shell on window close so the search screen's decrypted scratch
    /// copy (Gateway #10 §7) is wiped even if the operator never clicked "Close index", and the
    /// live-scan facts store (Gateway #17) is disposed even if the operator closes mid-scan.</summary>
    public void Shutdown()
    {
        LiveScanStep.Shutdown();
    }

    /// <summary>Next is deliberately ALWAYS executable, even when the current step is incomplete.
    /// A disabled button explains nothing — the operator is left guessing which field is wrong.
    /// Clicking it while incomplete instead surfaces that step's own inline validation and a
    /// toast. The button still *looks* inactive until the step is valid (the "pending" style in
    /// the shell), so it reads as "not ready yet" rather than "broken".</summary>
    [RelayCommand]
    private void Next()
    {
        if (!CanGoNext)
        {
            RevealCurrentStepValidation();
            ShowNotice(IncompleteStepNotice);
            return;
        }

        var target = (WizardStep)((int)CurrentStep + 1);
        ClearNotice();
        ApplyForwardTransition(target);
        CurrentStep = target;
    }

    /// <summary>Case, then straight through Scope and Modules on their defaults (live-triage modules when none are ticked) into the scan; stops with the usual inline message at the first step that is not valid.</summary>
    [RelayCommand]
    private void ScanNowWithDefaults()
    {
        if (CurrentStep != WizardStep.Template) return;
        while (CurrentStep < WizardStep.Modules)
        {
            if (!CanGoNext) { Next(); return; }
            Next();
        }
        if (!ModuleStep.Modules.Any(m => m.IsEnabled))
            foreach (var m in ModuleStep.Modules.Where(m => !m.LabOnly)) m.IsEnabled = true;
        Next();
    }

    /// <summary>Ask the current step to show whatever it has been quietly holding back.</summary>
    private void RevealCurrentStepValidation()
    {
        if (CurrentStep == WizardStep.Template)
            TemplateStep.RevealValidation();
    }

    [RelayCommand(CanExecute = nameof(CanGoBack))]
    private void Back()
    {
        if (CurrentStep <= WizardStep.Template)
            return;
        if (IsScanRunning)
        {
            ShowNotice(ScanRunningNotice);
            return;
        }
        ClearNotice();
        CurrentStep = (WizardStep)((int)CurrentStep - 1);
    }

    private const string ScanRunningNotice =
        "A scan is running. Cancel it before going back to an earlier step.";

    private const string IncompleteStepNotice =
        "Finish this step before moving on.";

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
            ShowNotice(ScanRunningNotice);
            return;
        }

        if (step > _furthestStep)
        {
            RevealCurrentStepValidation();
            ShowNotice(IncompleteStepNotice);
            return;
        }

        ClearNotice();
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
