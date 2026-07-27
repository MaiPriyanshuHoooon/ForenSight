using Avalonia.Controls;
using Avalonia.Platform.Storage;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class ContentSearchView : UserControl
{
    public ContentSearchView() => InitializeComponent();

    private async void OnBrowseIndexClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not ContentSearchViewModel vm)
            return;

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
            return;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose a content-search index (.fts.db)",
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("Content-search index (*.fts.db)") { Patterns = new[] { "*.fts.db" } },
                FilePickerFileTypes.All,
            },
        });

        if (files.Count > 0 && files[0].TryGetLocalPath() is { } path)
            vm.IndexPath = path;
    }

    private async void OnBrowseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not ContentSearchViewModel vm)
            return;

        var topLevel = TopLevel.GetTopLevel(this);
        if (topLevel is null)
            return;

        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Choose the licence file that created this index",
            AllowMultiple = false,
        });

        if (files.Count > 0 && files[0].TryGetLocalPath() is { } path)
            vm.LicensePath = path;
    }
}
