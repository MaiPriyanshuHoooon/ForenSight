using Avalonia;
using Avalonia.Controls;
using Avalonia.Styling;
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
        ActualThemeVariantChanged += (_, _) => SyncThemeToggle();
        Opened += (_, _) => SyncThemeToggle();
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

    // UI.md §1a: session-only theme choice, applied to the live Application and written nowhere.
    private void OnThemeTapped(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string tag } || Application.Current is null) return;
        Application.Current.RequestedThemeVariant = tag == "Light" ? ThemeVariant.Light : ThemeVariant.Dark;
        SyncThemeToggle();
    }

    // Highlights the variant actually in effect, so it stays right while following the OS.
    private void SyncThemeToggle()
    {
        foreach (var b in ThemeToggle.Children)
            b.Classes.Set("active", b is Button { Tag: string t } && t == ActualThemeVariant.Key.ToString());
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

    // The search screen decrypts its index to off-target ephemeral scratch on open — wipe it on
    // window close even if the operator never clicked "Close index".
    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (DataContext is MainWindowViewModel vm)
            vm.Shutdown();
    }
}
