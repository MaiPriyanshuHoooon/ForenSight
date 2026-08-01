using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class ScopeSelectionView : UserControl
{
    public ScopeSelectionView() => InitializeComponent();

    // Tapping anywhere on a volume row toggles it — same whole-card affordance the module and
    // template cards already use, so no screen makes the operator hunt for the checkbox.
    private void OnDriveCardTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: DriveItem item })
            item.IsSelected = !item.IsSelected;
    }

    // The CheckBox's own two-way binding already flipped IsSelected; marking the tap handled stops
    // it bubbling to the row handler above, which would flip it straight back (reading as "the
    // checkbox doesn't respond"). Same guard ModuleSelectionView uses.
    private void OnCheckBoxTapped(object? sender, TappedEventArgs e) => e.Handled = true;
}
