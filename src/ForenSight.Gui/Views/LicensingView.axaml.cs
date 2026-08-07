using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class LicensingView : UserControl
{
    public LicensingView() => InitializeComponent();

    private async void OnBrowseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LicensingViewModel vm)
            return;

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
            return;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose a licence file",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("ForenSight licence (*.forensight)") { Patterns = new[] { "*.forensight" } },
                FilePickerFileTypes.All,
            },
        });

        if (files.Count > 0 && files[0].TryGetLocalPath() is { } path)
            vm.SetLicensePath(path);
    }
}
