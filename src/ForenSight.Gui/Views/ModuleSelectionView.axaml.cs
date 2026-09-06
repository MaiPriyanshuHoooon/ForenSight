using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class ModuleSelectionView : UserControl
{
    public ModuleSelectionView() => InitializeComponent();

    // Card stays tappable as a whole — same toggle the CheckBox itself performs, just also
    // reachable from anywhere on the card (mirrors TemplateSelectorView's tap pattern).
    private void OnModuleCardTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: ModuleToggleItem item })
            item.IsEnabled = !item.IsEnabled;
    }

    // Opens/closes a module's own option drawer. Deliberately does NOT enable the module: an
    // operator reading what an option costs before deciding is a different act from turning the
    // module on, and conflating them would arm modules by curiosity.
    private void OnOptionsToggleClick(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (sender is Button { DataContext: ModuleToggleItem item })
            item.IsExpanded = !item.IsExpanded;
        e.Handled = true;
    }

    // The two cards that aren't rows in the module list: malware detection (a capability that runs
    // on File Types, not a module of its own) and the saved search index (a key choice plus a
    // passphrase field, not a plain checkbox).
    private void OnOptionCardTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is not ModuleSelectionViewModel vm)
            return;

        switch ((sender as Border)?.Tag as string)
        {
            case "index": vm.SaveSearchIndex = !vm.SaveSearchIndex; break;
            case "malware": vm.MalwareDetection = !vm.MalwareDetection; break;
        }
    }

    // A tap on the CheckBox itself already toggled IsEnabled via its own two-way IsChecked binding —
    // marking the event handled here stops it bubbling to the card Border's OnModuleCardTapped above,
    // which would otherwise flip IsEnabled a second time (net no-op, reads as "the checkbox doesn't
    // respond to clicks"). Deterministic regardless of what TappedEventArgs.Source resolves to inside
    // CheckBox's own control template.
    private void OnCheckBoxTapped(object? sender, TappedEventArgs e) => e.Handled = true;
}
