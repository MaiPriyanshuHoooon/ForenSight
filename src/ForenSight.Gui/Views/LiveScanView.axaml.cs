using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class LiveScanView : UserControl
{
    public LiveScanView() => InitializeComponent();

    private async void OnChooseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not LiveScanViewModel vm)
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
            vm.RetryWithLicensePath(path);
    }
}
