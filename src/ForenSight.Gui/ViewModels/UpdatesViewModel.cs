using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Modules.Licensing;

namespace ForenSight.Gui.ViewModels;

/// <summary>One printed line of an apply/rollback; the refusal (last line of a failed outcome) is highlighted.</summary>
public sealed record UpdateLineViewModel(string Text, bool IsRefusal);

/// <summary>One installed version in the status list; the version the `current` pointer names is marked.</summary>
public sealed record InstalledVersionRow(string Version, bool IsCurrent)
{
    public string Label => IsCurrent ? $"{Version}   ← current" : Version;
}

/// <summary>
/// The GUI face of `triage update status | apply | rollback`: a thin shell over <see cref="ToolUpdater"/>, the same code the CLI
/// calls. Offline only — nothing here opens a socket, and nothing runs on startup or a timer: every action is an operator click.
/// The page is unavailable while a scan runs (<see cref="IsScanRunning"/>).
/// </summary>
public sealed partial class UpdatesViewModel : ViewModelBase
{
    private readonly string _medium;

    public const string ForceWarning =
        "Rolling past the security floor reinstates a known flaw. Use this only if a validation or court requirement needs that exact build. " +
        "It is permitted, and it is recorded as a disclosure on the tool medium and in the footprint log of every scan you run afterwards.";

    // ---- Status ---------------------------------------------------------------------------------
    [ObservableProperty] private string _runningBuild = "";
    [ObservableProperty] private string _current = "";
    [ObservableProperty] private string _floorText = "";
    [ObservableProperty] private string _disclosuresText = "";
    [ObservableProperty] private bool _hasDisclosures;
    public ObservableCollection<InstalledVersionRow> Installed { get; } = new();
    public string MediumPath => _medium;

    // ---- Scan gate -------------------------------------------------------------------------------
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAvailable))]
    [NotifyCanExecuteChangedFor(nameof(BeginInstallCommand), nameof(InstallCommand), nameof(RollbackCommand), nameof(RefreshStatusCommand))]
    private bool _isScanRunning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAvailable))]
    [NotifyCanExecuteChangedFor(nameof(BeginInstallCommand), nameof(InstallCommand), nameof(RollbackCommand), nameof(RefreshStatusCommand))]
    private bool _isBusy;

    public bool IsAvailable => !IsScanRunning && !IsBusy;
    public string DisabledReason => "A scan is running. Updates are unavailable until it finishes or is cancelled.";

    // ---- Install ---------------------------------------------------------------------------------
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBundle), nameof(BundleCheckText), nameof(CanInstall))]
    [NotifyCanExecuteChangedFor(nameof(InstallCommand))]
    private string? _bundlePath;

    [ObservableProperty] private bool _isConfirmingInstall;

    public bool HasBundle => BundlePath is not null;
    private string? Stem => BundlePath is null ? null : Path.Combine(Path.GetDirectoryName(Path.GetFullPath(BundlePath))!, Path.GetFileNameWithoutExtension(BundlePath));
    public bool ManifestFound => Stem is { } s && File.Exists(s + ".manifest");
    public bool SignatureFound => Stem is { } s && File.Exists(s + ".manifest.sig");
    public bool CanInstall => HasBundle && ManifestFound && SignatureFound;
    public string BundleCheckText => !HasBundle ? "" : CanInstall
        ? "The .manifest and .manifest.sig beside the zip were found. They are verified before anything is written."
        : $"A bundle is three files. Missing beside the zip: {string.Join(" and ", new[] { ManifestFound ? null : Path.GetFileName(Stem + ".manifest"), SignatureFound ? null : Path.GetFileName(Stem + ".manifest.sig") }.Where(x => x is not null))}.";

    public string ConfirmWillWrite =>
        $"Will write: versions/<version in the signed manifest>/ under {_medium}, then the one-line 'current' pointer file. " +
        "The signature and every file hash are checked first; a failed check writes nothing.";
    public string ConfirmNeverTouched => "Never touched: sidecar/, cases/, the licence, and the previously installed version folder.";

    // ---- Rollback --------------------------------------------------------------------------------
    public ObservableCollection<string> RollbackChoices { get; } = new();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RollbackBelowFloor), nameof(CanRollback))]
    [NotifyCanExecuteChangedFor(nameof(RollbackCommand))]
    private string? _rollbackTarget;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRollback))]
    [NotifyCanExecuteChangedFor(nameof(RollbackCommand))]
    private bool _forceRollback;

    private string? _floor;
    public bool RollbackBelowFloor => RollbackTarget is not null && _floor is not null && ToolUpdater.Compare(RollbackTarget, _floor) < 0;
    public bool CanRollback => RollbackTarget is not null && (!RollbackBelowFloor || ForceRollback);

    // ---- Result ----------------------------------------------------------------------------------
    public ObservableCollection<UpdateLineViewModel> ResultLines { get; } = new();
    [ObservableProperty] private string? _restartBanner;
    [ObservableProperty] private bool _hasResult;

    public UpdatesViewModel(string? medium = null)
    {
        _medium = medium ?? ToolUpdater.DefaultMedium();
    }

    // The status read is a handful of small file reads on the medium; no process, no network.
    public void Reload()
    {
        UpdateStatus s;
        try
        {
            s = ToolUpdater.GetStatus(_medium);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unreadable or removed medium must not take the UI thread down; say so in the status instead.
            Current = $"(the tool medium {_medium} could not be read: {ex.Message})";
            return;
        }
        RunningBuild = s.RunningBuild;
        Current = s.Current ?? "(none — no 'current' pointer on this medium)";
        FloorText = s.Floor is null ? "—" : $"{s.Floor}  ({s.FloorSource})";
        _floor = s.Floor;
        Installed.Clear();
        foreach (var v in s.Installed)
            Installed.Add(new InstalledVersionRow(v, string.Equals(v, s.Current, StringComparison.Ordinal)));
        DisclosuresText = string.Join(Environment.NewLine, s.Disclosures);
        HasDisclosures = s.Disclosures.Count > 0;

        RollbackChoices.Clear();
        foreach (var v in s.Installed.Where(v => !string.Equals(v, s.Current, StringComparison.Ordinal)))
            RollbackChoices.Add(v);
        RollbackTarget = s.RollbackTarget ?? RollbackChoices.FirstOrDefault();
        ForceRollback = false;
        OnPropertyChanged(nameof(RollbackBelowFloor));
        OnPropertyChanged(nameof(CanRollback));
        OnPropertyChanged(nameof(HasNoInstalled));
        OnPropertyChanged(nameof(HasNoRollbackChoices));
        RollbackCommand.NotifyCanExecuteChanged();
    }

    private bool CanAct() => IsAvailable;
    private bool CanRollbackNow() => IsAvailable && CanRollback;
    public bool HasNoInstalled => Installed.Count == 0;
    public bool HasNoRollbackChoices => RollbackChoices.Count == 0;

    [RelayCommand(CanExecute = nameof(CanAct))]
    private void RefreshStatus() => Reload();

    // Choosing a file only fills the form; nothing is written until the operator confirms.
    public void SetBundle(string path)
    {
        BundlePath = path;
        IsConfirmingInstall = false;
        OnPropertyChanged(nameof(ManifestFound));
        OnPropertyChanged(nameof(SignatureFound));
        OnPropertyChanged(nameof(CanInstall));
        OnPropertyChanged(nameof(BundleCheckText));
    }

    [RelayCommand(CanExecute = nameof(CanAct))]
    private void BeginInstall()
    {
        if (CanInstall)
            IsConfirmingInstall = true;
    }

    [RelayCommand]
    private void CancelInstall() => IsConfirmingInstall = false;

    [RelayCommand(CanExecute = nameof(CanAct))]
    private async Task InstallAsync()
    {
        if (!CanInstall || BundlePath is not { } bundle)
            return;
        IsConfirmingInstall = false;
        await RunAsync(() => ToolUpdater.Apply(bundle, _medium));
    }

    [RelayCommand(CanExecute = nameof(CanRollbackNow))]
    private async Task RollbackAsync()
    {
        if (!CanRollback || RollbackTarget is not { } to)
            return;
        var force = ForceRollback;
        await RunAsync(() => ToolUpdater.Rollback(_medium, to, force));
    }

    // Off the UI thread; a corrupt zip throws InvalidDataException out of Apply, which is shown as a refusal.
    private async Task RunAsync(Func<UpdateOutcome> action)
    {
        IsBusy = true;
        RestartBanner = null;
        ResultLines.Clear();
        HasResult = false;
        try
        {
            var outcome = await Task.Run(action);
            for (var i = 0; i < outcome.Lines.Count; i++)
                ResultLines.Add(new UpdateLineViewModel(outcome.Lines[i], !outcome.Ok && i == outcome.Lines.Count - 1));
            HasResult = true;
            Reload();
            if (outcome.Ok && Installed.FirstOrDefault(r => r.IsCurrent) is { } cur)
                RestartBanner = $"Restart ForenSight to run version {cur.Version}.";
        }
        catch (Exception ex)
        {
            ResultLines.Add(new UpdateLineViewModel($"REFUSED: {ex.GetType().Name} — {ex.Message}. The status on this page shows what is on the medium now.", true)); // a failure after the folder move or before the pointer flip has written something
            HasResult = true;
            Reload();
        }
        finally
        {
            IsBusy = false;
        }
    }
}
