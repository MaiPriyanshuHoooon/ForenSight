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

    // The optional-extras cards bind flags on the VM itself rather than a per-row item, so the
    // card's Tag names which one to flip — one handler instead of five near-identical ones.
    private void OnOptionCardTapped(object? sender, TappedEventArgs e)
    {
        if (sender is not Border border || DataContext is not ModuleSelectionViewModel vm)
            return;

        switch (border.Tag as string)
        {
            case "ram": vm.CaptureRam = !vm.CaptureRam; break;
            case "filevault": vm.RecoverFileVaultSnapshots = !vm.RecoverFileVaultSnapshots; break;
            case "content": vm.ContentExtraction = !vm.ContentExtraction; break;
            case "carve": vm.CarveUnallocated = !vm.CarveUnallocated; break;
            case "encryption": vm.EncryptionFileTriage = !vm.EncryptionFileTriage; break;
            case "bitlocker": vm.BitlockerRecoveryKey = !vm.BitlockerRecoveryKey; break;
            case "wifi": vm.WifiPasswords = !vm.WifiPasswords; break;
            case "hashall": vm.HashAll = !vm.HashAll; break;
            case "index": vm.SaveSearchIndex = !vm.SaveSearchIndex; break;
        }
    }

    // A tap on the CheckBox itself already toggled IsEnabled via its own two-way IsChecked binding —
    // marking the event handled here stops it bubbling to the card Border's OnModuleCardTapped above,
    // which would otherwise flip IsEnabled a second time (net no-op, reads as "the checkbox doesn't
    // respond to clicks"). Deterministic regardless of what TappedEventArgs.Source resolves to inside
    // CheckBox's own control template.
    private void OnCheckBoxTapped(object? sender, TappedEventArgs e) => e.Handled = true;
}
