using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class SettingsView : UserControl
{
    public SettingsView() => InitializeComponent();

    private void OnThemeTapped(object? sender, Avalonia.Input.TappedEventArgs e)
    {
        if (DataContext is SettingsViewModel vm && sender is Border { DataContext: Models.ThemeOption option })
            vm.SelectThemeCommand.Execute(option);
    }

    private async void OnChooseSidecarClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is SettingsViewModel vm && await OperatorPicker.PickFolderAsync(this, "Choose the reference-data (sidecar) folder") is { } path)
            vm.TrySetSidecar(path);
    }
}
