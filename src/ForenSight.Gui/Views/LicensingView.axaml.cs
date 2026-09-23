using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class LicensingView : UserControl
{
    public LicensingView() => InitializeComponent();

    private async void OnBrowseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LicensingViewModel vm)
            return;

        if (await LicenseFilePicker.PickLicenceAsync(this) is { } path)
            vm.SetLicensePath(path);
    }

    private async void OnImportLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LicensingViewModel vm)
            return;

        if (await LicenseFilePicker.PickLicenceAsync(this) is { } path)
            await vm.ImportLicenseAsync(path);
    }
}
