using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class TemplateSelectorView : UserControl
{
    public TemplateSelectorView() => InitializeComponent();

    private void OnTemplateTapped(object? sender, TappedEventArgs e)
    {
        if (sender is Border { DataContext: ScanTemplateCardViewModel option } && DataContext is TemplateSelectorViewModel vm)
            vm.Select(option);
    }

    private void OnLiveModeTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is TemplateSelectorViewModel vm)
            vm.SetMode(false);
    }

    private void OnLabModeTapped(object? sender, TappedEventArgs e)
    {
        if (DataContext is TemplateSelectorViewModel vm)
            vm.SetMode(true);
    }

    private async void OnBrowseClicked(object? sender, Avalonia.Interactivity.RoutedEventArgs e)
    {
        if (DataContext is not TemplateSelectorViewModel vm)
            return;

        if (await OperatorPicker.PickFolderAsync(this, "Choose the report output folder") is { } path)
            vm.OutputDirectory = path;
    }
}
