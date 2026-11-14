using Avalonia.Controls;
using PlugForge.Gui.ViewModels;

namespace PlugForge.Gui;

public sealed partial class DriverStoreWindow : Window
{
    public DriverStoreWindow()
    {
        InitializeComponent();
    }

    public DriverStoreWindow(DriverStoreViewModel vm) : this()
    {
        DataContext = vm;
        vm.Confirm = (title, message) => ConfirmDialog.ShowAsync(this, title, message);
        Opened += async (_, _) => await vm.RefreshAsync();
    }
}
