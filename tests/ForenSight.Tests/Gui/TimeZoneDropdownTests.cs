using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using ForenSight.Gui.ViewModels;
using ForenSight.Gui.Views;
using ForenSight.Tests.Functional;
using Xunit;

namespace ForenSight.Tests.Gui;

/// <summary>Case-setup time zone dropdown, result-screen reachability and the theme list.</summary>
[Collection("HeadlessAvalonia")]
public sealed class TimeZoneDropdownTests
{
    public TimeZoneDropdownTests() => HeadlessAvaloniaBoot.Ensure();

    private static void Run(Action body)
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() => { try { body(); } catch (Exception ex) { failure = ex; } done.Set(); });
        Assert.True(done.Wait(TimeSpan.FromSeconds(60)));
        Assert.True(failure is null, failure?.ToString());
    }

    private static void Pump() => Dispatcher.UIThread.RunJobs();

    [Fact]
    public void Dropdown_lists_every_zone_and_picking_one_sets_it()
    {
        Run(() =>
        {
            var vm = new TemplateSelectorViewModel();
            var view = new TemplateSelectorView { DataContext = vm };
            var window = new Window { Content = view, Width = 1100, Height = 900 };
            window.Show();
            Pump();
            var box = view.GetVisualDescendants().OfType<ComboBox>().Single(c => c.Name == "TimeZoneBox");
            Assert.Equal(vm.TimeZoneOptions.Count, box.ItemCount);
            Assert.Null(vm.TimeZoneOptions[0].Id); // first row is this computer's zone, the default

            box.IsDropDownOpen = true;
            Pump();
            box.SelectedItem = vm.TimeZoneOptions.First(o => o.Label == "UTC");
            box.IsDropDownOpen = false;
            Pump();
            Assert.Equal("UTC", vm.TimeZoneId);
        });
    }

    [Fact]
    public void Result_screen_scrolls_so_the_report_buttons_are_reachable_on_a_short_window()
    {
        Run(() =>
        {
            var view = new ResultHandoffView { DataContext = new ResultHandoffViewModel(new ForenSight.Gui.Models.ScanSession()) };
            var window = new Window { Content = view, Width = 900, Height = 200 };
            window.Show();
            Pump();
            var open = view.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == "Open output folder");
            // The buttons live in the Saved-to card inside the scroller; scrolling must bring them on screen.
            open.BringIntoView();
            Pump();
            var top = open.TranslatePoint(new Point(0, 0), view)!.Value.Y;
            Assert.InRange(top, 0, view.Bounds.Height - open.Bounds.Height + 0.5);
        });
    }

    [Fact]
    public void Typed_bare_id_resolves_and_invalid_text_blocks()
    {
        var vm = new TemplateSelectorViewModel { SelectedTimeZone = null, TimeZoneText = "Asia/Kolkata" };
        Assert.Equal("Asia/Kolkata", vm.TimeZoneId);
        vm.TimeZoneText = "Not/AZone";
        Assert.True(vm.HasTimeZoneError);
        Assert.False(vm.IsValid);
    }

    [Fact]
    public void Settings_offers_five_themes_and_picking_one_switches_the_variant()
    {
        Run(() =>
        {
            var vm = new SettingsViewModel();
            Assert.Equal(new[] { "Blue", "Horizon", "Spruce", "Ember", "CaseFile" }, vm.Themes.Select(t => t.Key));
            Assert.Single(vm.Themes, t => t.IsSelected);
            var caseFile = vm.Themes.Single(t => t.Key == "CaseFile");
            vm.SelectThemeCommand.Execute(caseFile);
            Pump();
            Assert.Equal(Avalonia.Styling.ThemeVariant.Light, Avalonia.Application.Current!.RequestedThemeVariant);
            Assert.True(caseFile.IsSelected);
            Avalonia.Application.Current!.RequestedThemeVariant = Avalonia.Styling.ThemeVariant.Dark;
        });
    }
}
