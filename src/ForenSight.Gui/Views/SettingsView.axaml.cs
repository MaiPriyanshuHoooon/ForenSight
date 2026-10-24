using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class SettingsView : UserControl
{
    public SettingsView() => InitializeComponent();

    private async void OnChooseSidecarClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is SettingsViewModel vm && await OperatorPicker.PickFolderAsync(this, "Choose the reference-data (sidecar) folder") is { } path)
            vm.TrySetSidecar(path);
    }
}
