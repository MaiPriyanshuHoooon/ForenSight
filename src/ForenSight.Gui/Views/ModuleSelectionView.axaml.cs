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

    // The saved-search-index card is the one option that isn't a plain checkbox — it carries a key
    // choice and a passphrase field, so it stays a standalone card with its own tap target.
    private void OnOptionCardTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { Tag: "index" } && DataContext is ModuleSelectionViewModel vm)
            vm.SaveSearchIndex = !vm.SaveSearchIndex;
    }

    // A tap on the CheckBox itself already toggled IsEnabled via its own two-way IsChecked binding —
    // marking the event handled here stops it bubbling to the card Border's OnModuleCardTapped above,
    // which would otherwise flip IsEnabled a second time (net no-op, reads as "the checkbox doesn't
    // respond to clicks"). Deterministic regardless of what TappedEventArgs.Source resolves to inside
    // CheckBox's own control template.
    private void OnCheckBoxTapped(object? sender, TappedEventArgs e) => e.Handled = true;
}
