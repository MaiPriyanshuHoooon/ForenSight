using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class ScopeSelectionView : UserControl
{
    public ScopeSelectionView() => InitializeComponent();

    private async void OnBrowseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not ScopeSelectionViewModel vm)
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
