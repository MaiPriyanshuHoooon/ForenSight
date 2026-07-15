using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    private void OnScanSectionTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.GoToScanCommand.Execute(null);
    }

    private void OnLicensingTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.GoToLicensingCommand.Execute(null);
    }
}
