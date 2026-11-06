using Avalonia.Controls;
using Avalonia.Input;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class TemplateSelectorView : UserControl
{
    private bool _tzShowAll;

    // ponytail: Avalonia exposes no public "re-run the filter"; private tick handler, upgrade when a public refresh exists.
    private static readonly System.Reflection.MethodInfo? PopulateDropDown =
        typeof(AutoCompleteBox).GetMethod("PopulateDropDown", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);

    public TemplateSelectorView()
    {
        InitializeComponent();
        // One-line: while _tzShowAll the filter passes every option, so a pre-filled label cannot narrow the list.
        TimeZoneBox.ItemFilter = (search, item) => _tzShowAll || (item?.ToString() ?? "").Contains(search ?? "", StringComparison.OrdinalIgnoreCase);
        // Tab only: AutoCompleteBox refocuses itself while closing after a pick, and reopening then crashed the app.
        TimeZoneBox.GotFocus += (_, e) => { if (e.NavigationMethod == NavigationMethod.Tab && !TimeZoneBox.IsDropDownOpen) ShowAllZones(); };
        TimeZoneBox.AddHandler(PointerPressedEvent, (_, _) => { if (!TimeZoneBox.IsDropDownOpen) ShowAllZones(); }, Avalonia.Interactivity.RoutingStrategies.Tunnel);
        // Any edit hands filtering back to the typed text.
        TimeZoneBox.AddHandler(TextInputEvent, (_, _) => _tzShowAll = false, Avalonia.Interactivity.RoutingStrategies.Tunnel);
        TimeZoneBox.AddHandler(KeyDownEvent, (_, e) => { if (e.Key is Key.Back or Key.Delete) _tzShowAll = false; }, Avalonia.Interactivity.RoutingStrategies.Tunnel);
        TimeZoneBox.SelectionChanged += (_, _) => _tzShowAll = false;
    }

    private void ShowAllZones()
    {
        _tzShowAll = true;
        PopulateDropDown?.Invoke(TimeZoneBox, [null, EventArgs.Empty]);
        TimeZoneBox.IsDropDownOpen = true;
    }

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
