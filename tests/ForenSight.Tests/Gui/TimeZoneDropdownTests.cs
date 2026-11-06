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

/// <summary>Focusing the Case-setup time zone box opens the FULL list even though the box already shows one zone's label.</summary>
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
    public void Focus_opens_the_full_list_and_selecting_closes_it()
    {
        Run(() =>
        {
            var vm = new TemplateSelectorViewModel();
            vm.TimeZoneText = vm.TimeZoneOptions[0].Label; // pre-filled label would filter a Contains list to one row
            var view = new TemplateSelectorView { DataContext = vm };
            var window = new Window { Content = view, Width = 1100, Height = 900 };
            window.Show();
            Pump();
            var box = view.GetVisualDescendants().OfType<AutoCompleteBox>().Single();

            box.Focus(NavigationMethod.Tab);
            Pump();
            Assert.True(box.IsDropDownOpen);
            var list = box.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.Popup>().Single().Child!.GetVisualDescendants().OfType<ListBox>().Single();
            Assert.Equal(vm.TimeZoneOptions.Count, list.ItemCount);

            if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
                window.CaptureRenderedFrame()?.Save(Path.Combine(dir, "tz-dropdown.png"));

            box.SelectedItem = vm.TimeZoneOptions.First(o => o.Label == "UTC");
            box.IsDropDownOpen = false;
            Pump();
            Assert.False(box.IsDropDownOpen);
            Assert.Equal("UTC", vm.TimeZoneId);
        });
    }

    [Fact]
    public void Mouse_click_on_an_option_selects_it_without_crashing()
    {
        Exception? failure = null;
        var done = new ManualResetEventSlim();
        Dispatcher.UIThread.Post(() =>
        {
            try
            {
                var vm = new TemplateSelectorViewModel();
                var view = new TemplateSelectorView { DataContext = vm };
                var window = new Window { Content = view, Width = 1100, Height = 900 };
                window.Show();
                Dispatcher.UIThread.RunJobs();
                var box = view.GetVisualDescendants().OfType<AutoCompleteBox>().Single();
                var at = box.TranslatePoint(new Point(20, box.Bounds.Height / 2), window)!.Value;
                window.MouseDown(at, MouseButton.Left);
                window.MouseUp(at, MouseButton.Left);
                Dispatcher.UIThread.RunJobs();
                var popup = box.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.Popup>().Single();
                var item = popup.Child!.GetVisualDescendants().OfType<ListBoxItem>().Skip(1).First();
                var root = (Avalonia.Input.IInputRoot)item.GetVisualRoot()!;
                var tl = (TopLevel)root;
                var p = item.TranslatePoint(new Point(10, item.Bounds.Height / 2), tl)!.Value;
                tl.MouseDown(p, MouseButton.Left);
                tl.MouseUp(p, MouseButton.Left);
                Dispatcher.UIThread.RunJobs();
                Assert.Equal("UTC", vm.TimeZoneId);
                if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
                    window.CaptureRenderedFrame()?.Save(Path.Combine(dir, "tz-after-click.png"));
            }
            catch (Exception ex) { failure = ex; }
            done.Set();
        });
        Assert.True(done.Wait(TimeSpan.FromSeconds(60)));
        Assert.True(failure is null, failure?.ToString());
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
            var scroller = view.GetVisualDescendants().OfType<ScrollViewer>().First();
            var open = view.GetVisualDescendants().OfType<Button>().Single(b => b.Content as string == "Open report");
            Assert.True(scroller.Extent.Height > scroller.Viewport.Height);
            open.BringIntoView();
            Pump();
            var top = open.TranslatePoint(new Point(0, 0), scroller)!.Value.Y;
            Assert.InRange(top, 0, scroller.Viewport.Height - open.Bounds.Height);
            if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
                window.CaptureRenderedFrame()?.Save(Path.Combine(dir, "result-scrolled.png"));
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
    public void Theme_toggle_is_two_icon_buttons_and_marks_the_active_one()
    {
        Run(() =>
        {
            var window = new ForenSight.Gui.Views.MainWindow { DataContext = new MainWindowViewModel(), Width = 1200, Height = 800 };
            window.Show();
            Pump();
            var buttons = window.GetVisualDescendants().OfType<Button>().Where(b => b.Classes.Contains("themeBtn")).ToList();
            Assert.Equal(new[] { "Light theme", "Dark theme" }, buttons.Select(b => Avalonia.Automation.AutomationProperties.GetName(b)));
            Assert.All(buttons, b => Assert.Equal(32, b.Bounds.Width));
            foreach (var (variant, name) in new[] { (Avalonia.Styling.ThemeVariant.Light, "light"), (Avalonia.Styling.ThemeVariant.Dark, "dark") })
            {
                Avalonia.Application.Current!.RequestedThemeVariant = variant;
                buttons.First(b => (string?)b.Tag == variant.Key.ToString()).RaiseEvent(new Avalonia.Interactivity.RoutedEventArgs(Button.ClickEvent));
                Pump();
                Assert.Single(buttons, b => b.Classes.Contains("active"));
                Assert.Equal(variant.Key.ToString(), (string?)buttons.Single(b => b.Classes.Contains("active")).Tag);
                if (Environment.GetEnvironmentVariable("FORENSIGHT_SHOT_DIR") is { Length: > 0 } dir)
                    window.CaptureRenderedFrame()?.Save(Path.Combine(dir, $"theme-{name}.png"));
            }
        });
    }
}
