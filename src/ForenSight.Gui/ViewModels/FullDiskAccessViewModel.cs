using System.Diagnostics;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using ForenSight.Core;

namespace ForenSight.Gui.ViewModels;

/// <summary>Shared macOS Full Disk Access banner state; one instance feeds every screen that shows it.</summary>
public sealed partial class FullDiskAccessViewModel : ObservableObject
{
    private static FullDiskAccessViewModel? _instance;
    private static volatile bool _scanRunning;

    // Lazy, so nothing is probed until a screen actually shows the banner.
    public static FullDiskAccessViewModel Instance => _instance ??= new();

    /// <summary>Called by the live scan; the settings launch is disabled while a scan runs.</summary>
    public static void SetScanRunning(bool running)
    {
        _scanRunning = running;
        if (_instance is not { } vm) return;
        // A bound Button reads its Command in the handler, which throws off the UI thread.
        if (Dispatcher.UIThread.CheckAccess())
            vm.OpenSettingsCommand.NotifyCanExecuteChanged();
        else
            Dispatcher.UIThread.Post(vm.OpenSettingsCommand.NotifyCanExecuteChanged);
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDenied))]
    [NotifyPropertyChangedFor(nameof(IsGranted))]
    [NotifyPropertyChangedFor(nameof(IsKnown))]
    private FullDiskAccessStatus _status = FullDiskAccess.Check();

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOpenError))]
    private string _openError = "";

    public bool IsDenied => Status == FullDiskAccessStatus.Denied;

    public bool IsGranted => Status == FullDiskAccessStatus.Granted;

    // Unknown (non-macOS, or the probe could not decide) shows nothing.
    public bool IsKnown => Status != FullDiskAccessStatus.Unknown;

    public bool HasOpenError => OpenError.Length > 0;

    public string Message => FullDiskAccess.Warning;

    [RelayCommand]
    private void Recheck() => Status = FullDiskAccess.Check();

    // Opens as the operator, not root, when elevated: sudo -u <user> /usr/bin/open <url>.
    [RelayCommand(CanExecute = nameof(CanOpenSettings))]
    private void OpenSettings()
    {
        var user = Environment.GetEnvironmentVariable("SUDO_USER");
        var asOperator = Environment.IsPrivilegedProcess && !string.IsNullOrWhiteSpace(user) && user != "root";
        var info = new ProcessStartInfo(asOperator ? "/usr/bin/sudo" : "/usr/bin/open") { UseShellExecute = false };
        if (asOperator) foreach (var a in new[] { "-u", user!, "/usr/bin/open" }) info.ArgumentList.Add(a);
        info.ArgumentList.Add(FullDiskAccess.SettingsUrl);
        var argv = $"{info.FileName} {string.Join(' ', info.ArgumentList)}";
        var outcome = "started";
        try { Process.Start(info)?.Dispose(); OpenError = ""; }
        catch (Exception ex)
        {
            outcome = $"FAILED ({ex.Message})";
            OpenError = $"Could not open System Settings: {ex.Message}";
        }
        FullDiskAccess.Disclose($"Operator clicked 'Open Full Disk Access settings' at {DateTimeOffset.UtcNow:u}: launched `{argv}` -> {outcome}. "
                                + "System Settings may write its own preferences, LaunchServices state and unified-log entries on this host.");
    }

    private static bool CanOpenSettings() => !_scanRunning;
}
