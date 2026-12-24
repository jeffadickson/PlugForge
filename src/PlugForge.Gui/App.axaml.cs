using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Avalonia.Threading;
using PlugForge.Gui.ViewModels;

namespace PlugForge.Gui;

public sealed class App : Application
{
    /// <summary>Startup options parsed from the command line (set by Program before the app starts).</summary>
    public static StartupOptions Options { get; set; } = new();

    public override void Initialize()
    {
        AvaloniaXamlLoader.Load(this);
        RequestedThemeVariant = Options.Theme.ToLowerInvariant() switch
        {
            "dark" => ThemeVariant.Dark,
            "light" => ThemeVariant.Light,
            _ => ThemeVariant.Default,
        };
    }

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var vm = new MainViewModel(Options, static a => Dispatcher.UIThread.Post(a));
            var window = new MainWindow { DataContext = vm };
            vm.PickFolder = window.PickFolderAsync;
            vm.PickOpenFile = window.PickOpenFileAsync;
            vm.PickSaveFile = window.PickSaveFileAsync;
            vm.Confirm = window.ConfirmAsync;
            vm.ShowDriverStore = () => new DriverStoreWindow(new DriverStoreViewModel(vm.Logger)).Show(window);
            vm.ShowUsbTree = () => new UsbTreeWindow(new UsbTreeViewModel(vm.Logger)).Show(window);
            vm.Exit = () => desktop.Shutdown();
            desktop.MainWindow = window;


            // --show store|tree|confirm: render one of the secondary windows instead (for design review).
            if (Options.ScreenshotPath is { } shotPath && Options.Show is { } which)
            {
                Window? w = which switch
                {
                    "store" => new DriverStoreWindow(new DriverStoreViewModel(vm.Logger)),
                    "tree" => new UsbTreeWindow(new UsbTreeViewModel(vm.Logger)),
                    "confirm" => new ConfirmDialog(),
                    _ => null,
                };
                if (w is not null)
                {
                    desktop.MainWindow = w;
                    if (w is ConfirmDialog cd) cd.SetContent("Replace driver?", "Replace the driver of \"Generic Dev Board\" (1209:0001) with WinUSB?\n\nA self-signed certificate will be installed in the machine Root and Trusted Publisher stores.", "Replace driver");
                    w.Opened += async (_, _) => { await Task.Delay(2500); Capture(w, shotPath); desktop.Shutdown(); };
                    base.OnFrameworkInitializationCompleted();
                    return;
                }
            }
            if (Options.ScreenshotPath is not null)
            {
                window.Width = Options.Width;
                window.Height = Options.Height;
                window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
                window.IsHitTestVisible = false;                  // no stray hover state from the real mouse pointer
            }

            window.Opened += async (_, _) =>
            {
                if (Options.Demo) { vm.LoadDemo(); vm.ApplyDemoState(Options.State); } else await vm.RefreshCommand.ExecuteAsync(null);
                if (Options.InstallUpdate) await vm.InstallUpdateAsync();
                if (Options.ScreenshotPath is { } path)
                {
                    await Task.Delay(500);                        // list and card containers are realised lazily
                    FocusForDemo(window, Options.State);
                    await Task.Delay(900);                        // let layout, fonts and animations settle
                    Capture(window, path);
                    desktop.Shutdown();
                }
            };
        }
        base.OnFrameworkInitializationCompleted();
    }


    /// <summary>--state focus[-search|-card|-row|-toggle]: keyboard focus on one control, to check the focus ring.</summary>
    private static void FocusForDemo(MainWindow window, string? state)
    {
        Avalonia.Input.InputElement? target = state switch
        {
            "focus" => window.FindControl<Button>("PrimaryAction"),
            "focus-search" => window.FindControl<TextBox>("SearchBox"),
            "focus-toggle" => window.FindControl<ToggleSwitch>("AdvancedSwitch"),
            "focus-card" => window.FindControl<ListBox>("DriverCards")?.ContainerFromIndex(1) as Avalonia.Input.InputElement,
            "focus-row" => window.FindControl<ListBox>("DeviceList")?.ContainerFromIndex(1) as Avalonia.Input.InputElement,
            _ => null,
        };
        target?.Focus(Avalonia.Input.NavigationMethod.Tab);
    }
    /// <summary>Renders the window's content to a PNG at 2x, for design review (<c>--screenshot FILE</c>).</summary>
    private static void Capture(Window window, string path)
    {
        const double scale = 2;
        var size = new PixelSize((int)(window.ClientSize.Width * scale), (int)(window.ClientSize.Height * scale));
        using var bitmap = new RenderTargetBitmap(size, new Vector(96 * scale, 96 * scale));
        bitmap.Render(window);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        bitmap.Save(path);
    }
}
