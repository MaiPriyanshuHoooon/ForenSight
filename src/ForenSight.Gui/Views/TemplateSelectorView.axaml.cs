using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Platform.Storage;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class TemplateSelectorView : UserControl
{
    public TemplateSelectorView() => InitializeComponent();

    private void OnTemplateTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: ScanTemplateCardViewModel option } && DataContext is TemplateSelectorViewModel vm)
            vm.Select(option);
    }

    private void OnLiveModeTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is TemplateSelectorViewModel vm)
            vm.SetMode(false);
    }

    private void OnLabModeTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is TemplateSelectorViewModel vm)
            vm.SetMode(true);
    }

    private async void OnBrowseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not TemplateSelectorViewModel vm)
            return;

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
            return;

        var folders = await topLevel.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose the report output folder",
            AllowMultiple = false,
        });

        if (folders.Count > 0 && folders[0].TryGetLocalPath() is { } path)
            vm.OutputDirectory = path;
    }
}
