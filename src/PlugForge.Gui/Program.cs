using Avalonia;
using PlugForge.Core;
using PlugForge.Gui.ViewModels;
using Velopack;

namespace PlugForge.Gui;

public sealed record StartupOptions
{
    public bool ListAll { get; init; }
    public bool Advanced { get; init; }
    public bool Smoke { get; init; }
    /// <summary>Install the newest version right away (an elevated window started by "Check for updates").</summary>
    public bool InstallUpdate { get; init; }
    public bool Demo { get; init; }
    public string? ScreenshotPath { get; init; }
    public int Width { get; init; } = 960;
    public int Height { get; init; } = 640;
    public string Theme { get; init; } = "default";
    public string? Show { get; init; }
    public string? State { get; init; }
    public bool DemoElevated { get; init; }

    private static string? ValueOf(string[] args, string name)
    {
        int i = Array.FindIndex(args, a => a.Equals(name, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
    }

    public static StartupOptions Parse(string[] args) => new()
    {
        ListAll = args.Contains("--list-all", StringComparer.OrdinalIgnoreCase),
        Advanced = args.Contains("--advanced", StringComparer.OrdinalIgnoreCase),
        Smoke = args.Contains("--smoke", StringComparer.OrdinalIgnoreCase),
        InstallUpdate = args.Contains("--install-update", StringComparer.OrdinalIgnoreCase),
        Demo = args.Contains("--demo", StringComparer.OrdinalIgnoreCase),
        ScreenshotPath = ValueOf(args, "--screenshot"),
        Width = int.TryParse(ValueOf(args, "--width"), out int w) ? w : 960,
        Height = int.TryParse(ValueOf(args, "--height"), out int h) ? h : 640,
        Theme = ValueOf(args, "--theme") ?? "default",
        Show = ValueOf(args, "--show"),
        State = ValueOf(args, "--state"),
        DemoElevated = args.Contains("--elevated", StringComparer.OrdinalIgnoreCase),
    };
}

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // First: the installer and Update.exe start the program with their own arguments and expect it to end at once.
        // A downloaded update is never applied just because the program starts; the user asks for it.
        VelopackApp.Build().SetArgs(args).SetAutoApplyOnStartup(false).Run();

        StartupOptions options = StartupOptions.Parse(args);
        if (options.Smoke) return Smoke(options);

        App.Options = options;
        return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
    }

    /// <summary>Headless check: builds the view model, enumerates devices once, prints the count.</summary>
    private static int Smoke(StartupOptions options)
    {
        try
        {
            var vm = new MainViewModel(options, static a => a());
            if (vm.RefreshNow().TryGetError(out WdiFailure? noScan))
            {
                Console.Error.WriteLine($"smoke failed: {noScan}");
                return 1;
            }
            Console.WriteLine($"devices={vm.Devices.Count} vendors={VendorDatabase.Count} elevated={vm.IsElevated}");

            // New read-only features, through the same operations the CLI/MCP/TUI use.
            OperationResult drivers = PlugForgeOperations.Drivers();
            OperationResult tree = PlugForgeOperations.Tree();
            OperationResult export = PlugForgeOperations.Export("json", null);
            int driverCount = (drivers.Data as System.Collections.ICollection)?.Count ?? -1;
            int treeRoots = UsbTree.Build().Match(r => r.Count, _ => -1);
            int exportChars = (export.Data?.GetType().GetProperty("text")?.GetValue(export.Data) as string)?.Length ?? -1;
            Console.WriteLine($"drivers={driverCount} tree_roots={treeRoots} tree_chars={tree.Message.Length} export_chars={exportChars}");
            return drivers.Success && tree.Success && export.Success ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("smoke failed: " + ex);
            return 1;
        }
    }

    public static AppBuilder BuildAvaloniaApp() =>
        AppBuilder.Configure<App>().UsePlatformDetect().LogToTrace();
}
