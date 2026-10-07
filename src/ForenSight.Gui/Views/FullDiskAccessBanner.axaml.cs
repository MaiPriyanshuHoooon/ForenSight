using Avalonia.Controls;
using ForenSight.Gui.ViewModels;

namespace ForenSight.Gui.Views;

public partial class FullDiskAccessBanner : UserControl
{
    public FullDiskAccessBanner()
    {
        InitializeComponent();
        DataContext = FullDiskAccessViewModel.Instance;
    }
}
