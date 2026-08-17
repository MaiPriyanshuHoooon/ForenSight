using Avalonia.Controls;
using Avalonia.Markup.Xaml;

namespace ForenSight.Gui.Views;

public partial class SplashWindow : Window
{
    public SplashWindow() => AvaloniaXamlLoader.Load(this);
}
