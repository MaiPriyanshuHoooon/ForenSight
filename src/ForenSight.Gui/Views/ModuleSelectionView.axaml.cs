using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class ModuleSelectionView : UserControl
{
    public ModuleSelectionView() => InitializeComponent();

    // Gateway #18 round 2: card stays tappable as a whole — same toggle the CheckBox itself performs,
    // just also reachable from anywhere on the card (mirrors TemplateSelectorView's OnTemplateTapped
    // pattern).
    private void OnModuleCardTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: ModuleToggleItem item })
            item.IsEnabled = !item.IsEnabled;
    }

    // A tap on the CheckBox itself already toggled IsEnabled via its own two-way IsChecked binding —
    // marking the event handled here stops it bubbling to the card Border's OnModuleCardTapped above,
    // which would otherwise flip IsEnabled a second time (net no-op, reads as "the checkbox doesn't
    // respond to clicks"). Deterministic regardless of what TappedEventArgs.Source resolves to inside
    // CheckBox's own control template.
    private void OnCheckBoxTapped(object? sender, TappedEventArgs e) => e.Handled = true;
}
