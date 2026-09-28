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

        if (await OperatorPicker.PickFileAsync(this, "Choose a content-search index (.fts.db)",
                new FilePickerFileType("Content-search index (*.fts.db)") { Patterns = new[] { "*.fts.db" } }) is { } path)
            vm.IndexPath = path;
    }

    private async void OnBrowseLicenseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not ContentSearchViewModel vm)
            return;

        if (await OperatorPicker.PickLicenceAsync(this) is { } path)
            vm.LicensePath = path;
    }

    /// <summary>Q8 verify flow: pick the now-mounted evidence root (a folder), then re-run the current
    /// query with a live read-only re-hash wired in so each hit's staleness pill turns real.</summary>
    private async void OnVerifyClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not ContentSearchViewModel vm)
            return;

        if (await OperatorPicker.PickFolderAsync(this, "Choose the mounted evidence root to verify hits against") is { } path)
            await vm.VerifyAgainstEvidenceAsync(path);
    }
}
