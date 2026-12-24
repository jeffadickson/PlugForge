using Lacquer;
using Lacquer.Interactive;
using Microsoft.Extensions.Logging;

namespace PlugForge.Tui;

/// <summary>Entry point used by <c>plugforge tui</c>.</summary>
public static class TuiApp
{
    public static async Task<int> RunAsync(ILogger logger, bool listAll = false, CancellationToken cancellationToken = default)
    {
        if (Console.IsInputRedirected || Console.IsOutputRedirected)
        {
            Console.Error.WriteLine("The TUI needs an interactive terminal (stdin/stdout are redirected). Use the other commands, `run` or `mcp` instead.");
            return 2;
        }

        Console.OutputEncoding = System.Text.Encoding.UTF8;
        var terminal = new WakeableTerminal();
        var session = new PlugForgeSession(new PlugForgeBackend(logger), () => (Console.WindowWidth, Console.WindowHeight));
        session.Changed += terminal.Wake;
        session.Log("Ready. Policy and audit log apply to every change.");
        if (listAll) session.Handle(KeyStroke.FromCharacter('a'));
        else session.Refresh();

        RenderOptions options = TerminalCapabilities.DetectForConsole().ToRenderOptions();
        try
        {
            await new InteractiveHost(terminal, options).RunAsync(session, cancellationToken);
        }
        catch (OperationCanceledException) { }      // Ctrl+C is a way to quit, not a failure
        return 0;
    }
}
