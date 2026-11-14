using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace PlugForge.Mcp;

/// <summary>Runs the PlugForge MCP server over stdio.</summary>
public static class McpHost
{
    public static async Task RunStdioAsync(string[] args, LogLevel minimumLevel = LogLevel.Warning, CancellationToken cancellationToken = default)
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(settings: null);

        // stdout carries the JSON-RPC stream, so every log line goes to stderr.
        builder.Logging.ClearProviders();
        builder.Logging.AddConsole(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
        builder.Logging.SetMinimumLevel(minimumLevel);

        builder.Services
            .AddMcpServer(o =>
            {
                o.ServerInfo = new() { Name = "plugforge", Version = typeof(McpHost).Assembly.GetName().Version?.ToString() ?? "1.0.0" };
                o.ServerInstructions =
                    "PlugForge manages USB drivers on Windows (a .NET port of Zadig/libwdi). Use list_usb_devices to find a device, " +
                    "prepare_driver to generate a package without installing, and install_driver (confirm=true only after the user's " +
                    "explicit approval) to replace a device driver. Installation requires an elevated server process.";
            })
            .WithStdioServerTransport()
            .WithTools<PlugForgeTools>();

        using IHost host = builder.Build();
        await host.RunAsync(cancellationToken).ConfigureAwait(false);
    }
}
