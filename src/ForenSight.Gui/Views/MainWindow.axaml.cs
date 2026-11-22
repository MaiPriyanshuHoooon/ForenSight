using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.Models;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Closing += OnWindowClosing;
    }

    private void OnReportFactCapLostFocus(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.ModuleStep.GroupReportFactCap();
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

    private void OnUpdatesTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.GoToUpdatesCommand.Execute(null);
    }

    private void OnSettingsTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.GoToSettingsCommand.Execute(null);
    }

    // Sidebar step jump. The Tag carries the WizardStep name; the VM owns every rule about whether
    // the jump is actually allowed (forward jumps refused, everything refused mid-scan) so the
    // guard lives in one place rather than being re-stated in the view.
    private void OnStepTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { Tag: string tag }
            && DataContext is MainWindowViewModel vm
            && Enum.TryParse<WizardStep>(tag, out var step))
        {
            vm.GoToStepCommand.Execute(step);
        }
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.Shutdown();
    }
}
