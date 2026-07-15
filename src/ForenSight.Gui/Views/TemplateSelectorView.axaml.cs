using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class TemplateSelectorView : UserControl
{
    public TemplateSelectorView() => InitializeComponent();

    private void OnTemplateTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: ScanTemplateOption option } && DataContext is TemplateSelectorViewModel vm)
            vm.Select(option);
    }
}
