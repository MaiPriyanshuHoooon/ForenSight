using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Closing += OnWindowClosing;
    }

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

    private void OnSearchTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.GoToSearchCommand.Execute(null);
    }

    // Gateway #10 §7: the search screen decrypts its index to off-target ephemeral scratch on open —
    // wipe it on window close even if the operator never clicked "Close index".
    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.Shutdown();
    }
}
