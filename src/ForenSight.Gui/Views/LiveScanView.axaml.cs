using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class LiveScanView : UserControl
{
    public LiveScanView() => InitializeComponent();

    private async void OnChooseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
            return;

        if (await LicenseFilePicker.PickLicenceAsync(this) is { } path)
            vm.RetryWithLicensePath(path);
    }
}
