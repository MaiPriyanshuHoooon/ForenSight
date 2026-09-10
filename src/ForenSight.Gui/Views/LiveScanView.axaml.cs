using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class LiveScanView : UserControl
{
    public LiveScanView() => InitializeComponent();

    /// <summary>Copies the whole log to the clipboard. Done in the view rather than the view model
    /// because the clipboard hangs off the top-level window, not off the data.</summary>
    private async void OnCopyLogClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
            return;

        var clipboard = TopLevel.GetTopLevel(this)?.Clipboard;
        if (clipboard is null)
        {
            vm.CopyLogLabel = "Clipboard unavailable";
            return;
        }

        try
        {
            await clipboard.SetTextAsync(vm.LogText);
            vm.CopyLogLabel = $"Copied {vm.LogLines.Count} line(s)";
        }
        catch (Exception ex)
        {
            // Never take the window down for a clipboard failure — say so on the button instead.
            vm.CopyLogLabel = $"Copy failed ({ex.GetType().Name})";
        }

        await Task.Delay(TimeSpan.FromSeconds(3));
        vm.CopyLogLabel = "Copy log";
    }

    private async void OnChooseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
            return;

        if (await LicenseFilePicker.PickLicenceAsync(this) is { } path)
            vm.RetryWithLicensePath(path);
    }
}
