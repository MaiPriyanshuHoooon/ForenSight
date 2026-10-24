using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class UpdatesView : UserControl
{
    public UpdatesView() => InitializeComponent();

    private async void OnChooseBundleClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is UpdatesViewModel vm
            && await OperatorPicker.PickFileAsync(this, "Choose the update bundle (.zip)",
                   new Avalonia.Platform.Storage.FilePickerFileType("ForenSight update bundle (*.zip)") { Patterns = new[] { "*.zip" } }) is { } path)
            vm.SetBundle(path);
    }
}
