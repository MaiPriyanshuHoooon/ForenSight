using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class ScopeSelectionView : UserControl
{
    public ScopeSelectionView() => InitializeComponent();

    // The phone list re-checks itself only while this step is on screen; leaving it (Next, sidebar) stops the poll before a scan can start.
    protected override void OnAttachedToVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        (DataContext as ScopeSelectionViewModel)?.StartPolling();
    }

    protected override void OnDetachedFromVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        (DataContext as ScopeSelectionViewModel)?.StopPolling();
        base.OnDetachedFromVisualTree(e);
    }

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

    // Depth and preset live on the Case step's VM; Scope mirrors the mode for its own subtitle.
    private void OnLiveTapped(object? sender, TappedEventArgs e) => SetMode(false);
    private void OnLabTapped(object? sender, TappedEventArgs e) => SetMode(true);
    private void SetMode(bool lab)
    {
        if (DataContext is ScopeSelectionViewModel { Presets: { } p } vm) { p.SetMode(lab); vm.IsLabMode = lab; }
    }

    private void OnPresetTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: ScanTemplateCardViewModel t } && DataContext is ScopeSelectionViewModel { Presets: { } p })
            p.Select(t);
    }

    private void OnComputerTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is ScopeSelectionViewModel vm)
            vm.ChooseComputerCommand.Execute(null);
    }

    private void OnPhoneTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is ScopeSelectionViewModel vm)
            vm.ChoosePhoneCommand.Execute(null);
    }

    // One phone at a time: selecting a card selects it (the VM clears the others).
    private void OnPhoneCardTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: PhoneItem item })
            item.IsSelected = true;
    }
}
