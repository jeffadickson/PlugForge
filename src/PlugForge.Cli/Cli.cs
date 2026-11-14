using System.CommandLine;
using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using PlugForge.Core;

namespace PlugForge.Cli;

internal static class Cli
{
    /// <summary>Set from <c>--log-file</c>; the <c>PLUGFORGE_LOG_FILE</c> environment variable is the fallback.</summary>
    public static string? LogFile { get; set; }

    /// <summary>Defaults from zadig.ini (see <c>--ini</c>).</summary>
    public static ZadigIni Ini { get; set; } = new();

    /// <summary>
    /// Console logger at <paramref name="level"/> on STDERR (stdout carries results only, so <c>--json | ConvertFrom-Json</c>
    /// always works), plus a Debug-level file logger when a log file is configured so a failing run can be diagnosed
    /// afterwards without re-running at a noisy console level.
    /// </summary>
    public static ILogger CreateLogger(LogLevel level)
    {
        var console = LoggerFactory.Create(b =>
        {
            b.SetMinimumLevel(level)
             .AddSimpleConsole(o => { o.SingleLine = true; o.TimestampFormat = null; })
             .AddFilter(null, level);
            b.Services.Configure<ConsoleLoggerOptions>(o => o.LogToStandardErrorThreshold = LogLevel.Trace);
        }).CreateLogger("plugforge");

        string? file = LogFile ?? Environment.GetEnvironmentVariable("PLUGFORGE_LOG_FILE");
        if (string.IsNullOrWhiteSpace(file)) return console;
        try
        {
            ILogger fileLogger = new FileLoggerProvider(file, LogLevel.Debug).CreateLogger("plugforge");
            return new CompositeLogger(console, fileLogger);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"warning: cannot open log file '{file}': {ex.Message}");
            return console;
        }
    }

    // ---- error handling -----------------------------------------------------------------------------------------------
    /// <summary>
    /// Maps any exception to a libwdi-style error and a one-line message. Only exceptions an operator can cause (bad files,
    /// bad JSON, bad arguments, permissions) get a specific code; anything else is reported as Other without a stack trace
    /// (use --log-level Debug to see it).
    /// </summary>
    public static (WdiError Error, string Message) Describe(Exception ex) => ex switch
    {
        WdiException w => (w.Error, w.Message),
        FileNotFoundException or DirectoryNotFoundException => (WdiError.NotFound, ex.Message),
        UnauthorizedAccessException => (WdiError.Access, ex.Message),
        IOException => (WdiError.Io, ex.Message),
        JsonException or FormatException or ArgumentException or InvalidOperationException => (WdiError.InvalidParam, ex.Message),
        OperationCanceledException => (WdiError.Interrupted, "Cancelled"),
        _ => (WdiError.Other, ex.GetType().Name + ": " + ex.Message),
    };

    /// <summary>True when the command line asked for JSON output (used where no parse result is available yet).</summary>
    public static bool WantsJson(IEnumerable<string> args) => args.Any(a => a == "--json");

    /// <summary>Prints an error as a JSON envelope (stdout) or a single line (stderr) and returns the exit code.</summary>
    public static int Fail(bool json, WdiError error, string message)
    {
        if (json)
            Console.WriteLine(JsonSerializer.Serialize(new { success = false, error = error.ToString(), errorCode = (int)error, message }, JsonCommands.JsonOptions));
        else
            Console.Error.WriteLine($"error ({error}): {message}");
        return Math.Abs((int)error);
    }

    public static int Fail(bool json, Exception ex)
    {
        (WdiError error, string message) = Describe(ex);
        return Fail(json, error, message);
    }

    /// <summary>Runs a command body that does its own printing, converting any exception into a clean error.</summary>
    public static int Guard(bool json, Func<int> body)
    {
        try { return body(); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Fail(json, ex); }
    }

    // ---- execution ----------------------------------------------------------------------------------------------------
    /// <summary>Runs an operation, renders it (JSON or text) and returns the process exit code.</summary>
    public static int Execute(ParseResult pr, Option<bool> jsonOption, Func<OperationResult> body)
    {
        bool json = pr.GetValue(jsonOption);
        OperationResult r;
        try { r = body(); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            (WdiError e, string m) = Describe(ex);
            r = OperationResult.Fail(e, m);
        }

        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                success = r.Success,
                error = r.Success ? null : r.Error.ToString(),
                errorCode = r.ErrorCode,
                message = r.Message,
                count = r.Count,
                data = r.JsonData,
            }, JsonCommands.JsonOptions));
        }
        else
        {
            RenderText(r);
        }
        return r.Success ? 0 : Math.Abs(r.ErrorCode);
    }

    // ---- text rendering -----------------------------------------------------------------------------------------------
    private static JsonElement? ToJson(object? data) =>
        data is null ? null : JsonSerializer.SerializeToElement(data, JsonCommands.JsonOptions);

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out JsonElement v) && v.ValueKind != JsonValueKind.Null ? v.ToString() : null;

    private static void RenderText(OperationResult r)
    {
        if (!r.Success)
        {
            Console.Error.WriteLine($"error ({r.Error}): {r.Message}");
            if (r.Data is not null && ToJson(r.Data) is { ValueKind: JsonValueKind.Object } failData && failData.TryGetProperty("drivers", out JsonElement failDrivers) && failData.TryGetProperty("files", out _))
                foreach (JsonElement x in failDrivers.EnumerateArray())
                    Console.Error.WriteLine($"  {Str(x, "driver"),-8} {Str(x, "architecture"),-6} {(x.TryGetProperty("usable", out JsonElement ok) && ok.GetBoolean() ? "usable" : "INCOMPLETE")}" + (x.TryGetProperty("missing", out JsonElement mm) && mm.GetArrayLength() > 0 ? "  missing: " + string.Join(", ", mm.EnumerateArray().Select(i => i.GetString())) : ""));
            if (r.Data is not null && GetSetupLog(r.Data) is { Count: > 0 } log)
            {
                Console.Error.WriteLine("--- setupapi.dev.log (tail) ---");
                foreach (string line in log.TakeLast(25)) Console.Error.WriteLine(line);
            }
            return;
        }

        switch (r.Data)
        {
            case IReadOnlyCollection<DeviceView> devices:
                if (devices.Count == 0) { Console.WriteLine("No matching USB devices found."); break; }
                // The id column is as wide as the longest value (capped) so Description stays aligned for long bus paths.
                string IdOf(DeviceView d) => d.Serial ?? d.LocationPath ?? d.Location ?? "";
                int idWidth = Math.Clamp(devices.Max(d => IdOf(d).Length), "Serial/Location".Length, 60);
                Console.WriteLine($"{"VID:PID",-12} {"Driver",-14} {"Version",-16} {"Serial/Location".PadRight(idWidth)} Description");
                foreach (DeviceView d in devices)
                    Console.WriteLine($"{d.VidPid,-12} {d.Driver ?? "(none)",-14} {d.DriverVersion,-16} {Trunc(IdOf(d), idWidth).PadRight(idWidth)} {d.Description}{(d.Wcid is null ? "" : $" [WCID {d.Wcid}]")}{(d.Disabled ? " [disabled]" : "")}");
                break;
            case IReadOnlyCollection<DriverPackage> packages:
                if (packages.Count == 0) { Console.WriteLine("No driver packages found."); break; }
                Console.WriteLine($"{"Package",-12} {"Provider",-22} {"Class",-16} {"Version",-18} Devices");
                foreach (DriverPackage package in packages)
                    Console.WriteLine($"{package.PublishedName,-12} {package.Provider ?? "",-22} {package.ClassName ?? "",-16} {package.Version ?? "",-18} {string.Join("; ", package.Devices)}");
                break;
            case PrepareResult p:
                Console.WriteLine(r.Message);
                Console.WriteLine($"  inf: {p.InfPath}");
                if (p.CatPath is not null) Console.WriteLine($"  cat: {p.CatPath} ({(p.CatalogSigned ? "self-signed" : "unsigned")})");
                if (p.CertThumbprint is not null) Console.WriteLine($"  certificate: {p.CertThumbprint} (trusted machine-wide; `plugforge cert-list`)");
                foreach (string w in p.Warnings) Console.Error.WriteLine("warning: " + w);
                break;
            default:
                RenderGeneric(r);
                break;
        }
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..(n - 1)] + "…";

    private static void RenderGeneric(OperationResult r)
    {
        JsonElement? data = ToJson(r.Data);
        JsonElement d = data ?? default;

        // tree: the rendered hierarchy is the output
        if (data is not null && d.ValueKind == JsonValueKind.Object && d.TryGetProperty("tree", out _) && Str(d, "text") is { } treeText)
        {
            Console.WriteLine(treeText);
            return;
        }
        // export (inline): the exported document
        if (data is not null && d.ValueKind == JsonValueKind.Object && Str(d, "format") is { } fmt)
        {
            if (fmt == "csv") Console.Write(Str(d, "text"));
            else if (d.TryGetProperty("devices", out JsonElement devs)) Console.WriteLine(JsonSerializer.Serialize(devs, JsonCommands.JsonOptions));
            else Console.WriteLine(r.Message);
            return;
        }
        // policy: show the whole policy, not just where it came from
        if (data is not null && d.ValueKind == JsonValueKind.Object && d.TryGetProperty("policy", out JsonElement pol))
        {
            Console.WriteLine("Source:    " + Str(d, "source"));
            Console.WriteLine("Audit log: " + Str(d, "auditLog"));
            Console.WriteLine(JsonSerializer.Serialize(pol, JsonCommands.JsonOptions));
            return;
        }
        // pack-verify
        if (data is not null && d.ValueKind == JsonValueKind.Object && d.TryGetProperty("drivers", out JsonElement drv) && d.TryGetProperty("files", out JsonElement files))
        {
            Console.WriteLine(r.Message);
            Console.WriteLine("Directory: " + Str(d, "directory"));
            foreach (JsonElement x in drv.EnumerateArray())
            {
                bool usable = x.TryGetProperty("usable", out JsonElement u) && u.GetBoolean();
                string missing = x.TryGetProperty("missing", out JsonElement m) && m.GetArrayLength() > 0
                    ? "  missing: " + string.Join(", ", m.EnumerateArray().Select(i => i.GetString())) : "";
                Console.WriteLine($"  {Str(x, "driver"),-8} {Str(x, "architecture"),-6} {(usable ? "usable" : "INCOMPLETE")}{missing}");
            }
            foreach (JsonElement f in files.EnumerateArray())
                Console.WriteLine($"  {Str(f, "sha256")}  {Str(f, "bytes"),10}  {Str(f, "file")}");
            return;
        }
        // cert-list
        if (data is not null && d.ValueKind == JsonValueKind.Array)
        {
            Console.WriteLine(r.Message);
            foreach (JsonElement c in d.EnumerateArray())
                Console.WriteLine($"  {Str(c, "store"),-16} {Str(c, "thumbprint")}  expires {Str(c, "notAfter")}  {Str(c, "subject")}");
            return;
        }
        // info: key/value
        if (data is not null && d.ValueKind == JsonValueKind.Object && d.TryGetProperty("os", out _))
        {
            foreach (JsonProperty p in d.EnumerateObject())
                Console.WriteLine($"{p.Name,-14}{(p.Value.ValueKind == JsonValueKind.Null ? "unknown" : p.Value.ToString())}");
            return;
        }
        // exit-codes table
        if (data is not null && d.ValueKind == JsonValueKind.Object && d.TryGetProperty("codes", out JsonElement codes))
        {
            foreach (JsonElement c in codes.EnumerateArray())
                Console.WriteLine($"{Str(c, "code"),4}  {Str(c, "name"),-20} {Str(c, "meaning")}");
            return;
        }

        Console.WriteLine(r.Message);
        if (data is not null && d.ValueKind == JsonValueKind.Object)
        {
            if (Str(d, "verified") is { } v)
                Console.WriteLine(v == "True" || v == "true" ? $"Verified: Windows bound {Str(d, "boundDriver")}" : $"NOT verified: Windows bound {Str(d, "boundDriver") ?? "no driver"}");
            if (Str(d, "certificateThumbprint") is { } thumb) Console.WriteLine("Certificate: " + thumb);
            if (Str(d, "warning") is { } warn) Console.Error.WriteLine("warning: " + warn);
            if (Str(d, "rebootRequired") is "True" or "true") Console.WriteLine("A reboot is required to complete the installation.");
            if (Str(d, "package") is { } pkg) Console.WriteLine("Package kept in " + pkg);
        }
    }

    private static IReadOnlyList<string>? GetSetupLog(object data) =>
        data.GetType().GetProperty("setupLog")?.GetValue(data) as IReadOnlyList<string>;

    // ---- exit codes ---------------------------------------------------------------------------------------------------
    /// <summary>The documented exit codes: 0, then |WdiError| (so the table can never drift from the library).</summary>
    public static IReadOnlyList<object> ExitCodeTable()
    {
        var rows = new List<object> { new { code = 0, name = "Success", meaning = "Success" } };
        foreach (WdiError e in Enum.GetValues<WdiError>().Where(e => e != WdiError.Success).OrderBy(e => Math.Abs((int)e)))
            rows.Add(new { code = Math.Abs((int)e), name = e.ToString(), meaning = e.Describe() });
        return rows;
    }

    /// <summary>Exit code for a JSON run result: 0 when everything succeeded, else the first failure's |code|.</summary>
    public static int ExitCodeOf(JsonElement root)
    {
        if (root.TryGetProperty("results", out JsonElement results))
        {
            foreach (JsonElement r in results.EnumerateArray())
                if (r.TryGetProperty("success", out JsonElement ok) && !ok.GetBoolean())
                    return Math.Abs(r.TryGetProperty("errorCode", out JsonElement code) ? code.GetInt32() : 99);
            return 0;
        }
        return root.TryGetProperty("success", out JsonElement s) && s.GetBoolean()
            ? 0
            : Math.Abs(root.TryGetProperty("errorCode", out JsonElement c) ? c.GetInt32() : 99);
    }

    // ---- completion ---------------------------------------------------------------------------------------------------
    private static readonly string[] DriverNames = ["winusb", "libusb0", "libusbk", "cdc", "user"];

    /// <summary>
    /// Candidates for the word being completed. <paramref name="previous"/> are the tokens already typed after the program name.
    /// Walks the real command tree, so it can never drift from the actual options.
    /// </summary>
    public static IEnumerable<string> Complete(RootCommand root, IReadOnlyList<string> previous, string partial)
    {
        Command current = root;
        Option? pending = null;
        foreach (string token in previous)
        {
            if (pending is not null) { pending = null; continue; }           // this token was the pending option's value
            if (token.StartsWith('-'))
            {
                Option? o = FindOption(current, root, token);
                if (o is not null && o.ValueType != typeof(bool)) pending = o;
                continue;
            }
            Command? sub = current.Subcommands.FirstOrDefault(c => c.Name.Equals(token, StringComparison.OrdinalIgnoreCase)
                                                                 || c.Aliases.Contains(token, StringComparer.OrdinalIgnoreCase));
            if (sub is not null) current = sub;
        }

        IEnumerable<string> candidates;
        if (pending is not null)
        {
            candidates = ValuesFor(pending);
        }
        else
        {
            candidates = current.Subcommands.Where(c => !c.Hidden).SelectMany(c => new[] { c.Name }.Concat(c.Aliases))
                .Concat(OptionsOf(current, root).Where(o => !o.Hidden).SelectMany(o => new[] { o.Name }.Concat(o.Aliases)));
        }
        if (current.Name == "completion" && pending is null) candidates = candidates.Append("powershell");
        return candidates.Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(c => c.StartsWith(partial, StringComparison.OrdinalIgnoreCase) && !c.StartsWith('/'))   // hide the Windows-style help aliases
            .OrderBy(c => c.StartsWith('-') ? 1 : 0).ThenBy(c => c, StringComparer.OrdinalIgnoreCase);   // commands/values first, flags after
    }

    private static IEnumerable<Option> OptionsOf(Command current, RootCommand root) =>
        current.Options.Concat(root.Options.Where(o => o.Recursive));

    private static Option? FindOption(Command current, RootCommand root, string token) =>
        OptionsOf(current, root).FirstOrDefault(o => o.Name == token || o.Aliases.Contains(token));

    private static IEnumerable<string> ValuesFor(Option o)
    {
        if (o.Name is "--type" or "--driver") return DriverNames;
        if (o.Name == "--format") return ["csv", "json"];
        if (o.ValueType.IsEnum) return Enum.GetNames(o.ValueType);
        return [];
    }

    public const string PowerShellCompletion = """
        # plugforge PowerShell completion.
        # Load it for the current session:   plugforge completion powershell | Out-String | Invoke-Expression
        # Or add that line to your $PROFILE.
        $plugforgeCompleter = {
            param($wordToComplete, $commandAst, $cursorPosition)
            $tokens = @($commandAst.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.ToString().Trim([char]39, [char]34) })
            # when a word is being completed it is the last element: it is passed separately
            if ($wordToComplete -ne '' -and $tokens.Count -gt 0) {
                if ($tokens.Count -gt 1) { $tokens = @($tokens[0..($tokens.Count - 2)]) } else { $tokens = @() }
            }
            & plugforge __complete -- ("w:" + $wordToComplete) @tokens 2>$null | ForEach-Object {
                [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
            }
        }
        Register-ArgumentCompleter -Native -CommandName plugforge, plugforge.exe -ScriptBlock $plugforgeCompleter
        """;
}
