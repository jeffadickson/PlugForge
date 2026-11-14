using Avalonia.Controls;
using PlugForge.Gui.ViewModels;

namespace PlugForge.Gui;

public sealed partial class UsbTreeWindow : Window
{
    public UsbTreeWindow()
    {
        InitializeComponent();
    }

    public UsbTreeWindow(UsbTreeViewModel vm) : this()
    {
        DataContext = vm;
        Opened += async (_, _) => await vm.RefreshAsync();
    }
}
