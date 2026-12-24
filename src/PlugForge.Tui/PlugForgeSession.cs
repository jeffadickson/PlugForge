using System.Globalization;
using Lacquer;
using Lacquer.Interactive;
using PlugForge.Core;
using LogLevel = Lacquer.LogLevel;

namespace PlugForge.Tui;

/// <summary>What the TUI needs from PlugForge; faked in tests.</summary>
public interface ITuiBackend
{
    bool Elevated { get; }
    bool RunnerInstalled { get; }
    OperationResult List(bool all);
    OperationResult Install(InstallMode mode, DriverRequest request);
    OperationResult Extract(DriverRequest request);
    OperationResult Restore(DriverRequest request);
    OperationResult Control(string action, DriverRequest request);
    OperationResult Tree();
    GuardrailPolicy.Decision Check(UsbDevice device, DriverType driver);
}

/// <summary>Real backend: the shared <see cref="PlugForgeOperations"/> (so policy, audit and the no-UAC runner all apply).</summary>
public sealed class PlugForgeBackend(Microsoft.Extensions.Logging.ILogger logger) : ITuiBackend
{
    public bool Elevated => SystemInfo.IsElevated();
    public bool RunnerInstalled => ElevatedRunner.IsInstalled;
    // Attempt.Operation: these run on a background thread, where an exception would leave the screen on "busy" for ever.
    public OperationResult List(bool all) => Attempt.Operation(() => PlugForgeOperations.List(all, hubs: all, logger));
    public OperationResult Install(InstallMode mode, DriverRequest request) => Attempt.Operation(() => PlugForgeOperations.Install(request, mode, logger));
    public OperationResult Extract(DriverRequest request) => Attempt.Operation(() => PlugForgeOperations.Prepare(request, logger));
    public OperationResult Restore(DriverRequest request) => Attempt.Operation(() => PlugForgeOperations.Restore(request, dryRun: false, logger));
    public OperationResult Control(string action, DriverRequest request) => Attempt.Operation(() => PlugForgeOperations.DeviceControl(action, request, dryRun: false, logger));
    public OperationResult Tree() => Attempt.Operation(() => PlugForgeOperations.Tree(logger));

    public GuardrailPolicy.Decision Check(UsbDevice device, DriverType driver) =>
        GuardrailPolicy.Current.EvaluateInstall(device, driver, connected: true, selfSign: true, usesDriverPack: false);
}

/// <summary>
/// The Zadig screen as a Lacquer interactive session: device table, command ribbon, details/policy line and a live log.
/// Keys: ↑/↓ select · I install · P replace · N reinstall · E extract · D next driver · A all/driverless · R refresh · Q/Esc quit.
/// </summary>
public sealed class PlugForgeSession : IInteractiveSession
{
    private enum Mode { Browse, Confirm, Busy }

    private static readonly (DriverType Type, string Label)[] Drivers =
    [
        (DriverType.WinUsb, "WinUSB"), (DriverType.LibUsb0, "libusb-win32"), (DriverType.LibUsbK, "libusbK"), (DriverType.Cdc, "USB Serial (CDC)"),
    ];

    private readonly ITuiBackend _backend;
    private readonly Action<Action> _background;
    private readonly Func<(int Width, int Height)> _size;
    private readonly List<LogEntry> _log = [];
    private readonly object _gate = new();
    private IReadOnlyList<DeviceView> _devices = [];
    private int _selected;
    private bool _all;
    private int _driver;
    private Mode _mode = Mode.Browse;
    private InstallMode _pending;
    private bool _pendingExtract;
    private string? _pendingControl;
    private bool _showTree;
    private string _treeText = "";
    private string _status = "Loading devices...";
    private bool _status_ok = true;

    /// <summary>Raised (from any thread) when background work changed what should be on screen.</summary>
    public event Action? Changed;

    public PlugForgeSession(ITuiBackend backend, Func<(int Width, int Height)>? size = null, Action<Action>? background = null)
    {
        _backend = backend;
        _size = size ?? (() => (100, 34));
        _background = background ?? (a => Task.Run(a));
    }

    public bool IsCompleted { get; private set; }

    public IReadOnlyList<LogEntry> LogEntries { get { lock (_gate) return _log.ToArray(); } }

    public string Status => _status;

    public void Log(string message, LogLevel level = LogLevel.Information)
    {
        lock (_gate)
        {
            _log.Add(new LogEntry(DateTimeOffset.Now, message, level, "zadig"));
            if (_log.Count > 500) _log.RemoveRange(0, _log.Count - 500);
        }
        Changed?.Invoke();
    }

    /// <summary>Loads the device list (on the background runner).</summary>
    public void Refresh()
    {
        Set(Mode.Busy, "Refreshing devices...", true);
        _background(() =>
        {
            OperationResult r = _backend.List(_all);
            lock (_gate)
            {
                _devices = r.Data as IReadOnlyList<DeviceView> ?? [];
                _selected = Math.Clamp(_selected, 0, Math.Max(0, _devices.Count - 1));
            }
            if (r.Success) Log($"{(_all ? "All" : "Driverless")} devices: {_devices.Count}", LogLevel.Debug);
            else Log(r.Message, LogLevel.Error);
            Set(Mode.Browse, r.Success ? (_devices.Count == 0 ? "No matching devices (press A to list all)." : $"{_devices.Count} device(s).") : r.Message, r.Success);
        });
    }

    private DeviceView? Current { get { lock (_gate) return _selected < _devices.Count ? _devices[_selected] : null; } }

    public void Handle(KeyStroke input)
    {
        if (IsCompleted) return;
        if (_mode == Mode.Busy) return;                     // ignore keys while an operation runs

        if (_mode == Mode.Confirm)
        {
            if (input.Key == InteractiveKey.Character && char.ToUpperInvariant(input.Character) == 'Y') Execute();
            else if (input.Key is InteractiveKey.Escape or InteractiveKey.Character) Set(Mode.Browse, "Cancelled.", true);
            return;
        }

        switch (input.Key)
        {
            case InteractiveKey.Up: Move(-1); break;
            case InteractiveKey.Down: Move(1); break;
            case InteractiveKey.Left: _driver = (_driver + Drivers.Length - 1) % Drivers.Length; Changed?.Invoke(); break;
            case InteractiveKey.Right: _driver = (_driver + 1) % Drivers.Length; Changed?.Invoke(); break;
            case InteractiveKey.Escape: IsCompleted = true; break;
            case InteractiveKey.Enter: Ask(Current?.Driverless == false ? InstallMode.Replace : InstallMode.Install, extract: false); break;
            case InteractiveKey.Character:
                switch (char.ToUpperInvariant(input.Character))
                {
                    case 'Q': IsCompleted = true; break;
                    case 'R': Refresh(); break;
                    case 'A': _all = !_all; Refresh(); break;
                    case 'D': _driver = (_driver + 1) % Drivers.Length; Changed?.Invoke(); break;
                    case 'I': Ask(InstallMode.Install, false); break;
                    case 'P': Ask(InstallMode.Replace, false); break;
                    case 'N': Ask(InstallMode.Reinstall, false); break;
                    case 'E': Ask(InstallMode.Install, true); break;
                    case 'U': AskControl("restore"); break;
                    case 'B': AskControl(Current?.Disabled == true ? "enable" : "disable"); break;
                    case 'T': ToggleTree(); break;
                }
                break;
        }
    }

    private void Move(int delta)
    {
        lock (_gate)
            if (_devices.Count > 0) _selected = Math.Clamp(_selected + delta, 0, _devices.Count - 1);
    }

    private void Ask(InstallMode mode, bool extract)
    {
        DeviceView? d = Current;
        if (d is null) { Set(Mode.Browse, "Select a device first.", false); return; }
        if (!extract && mode == InstallMode.Replace && d.Driverless) { Set(Mode.Browse, "This device has no driver: use Install.", false); return; }
        if (!extract && mode != InstallMode.Install && d.Driverless) { Set(Mode.Browse, "This device has no driver to reinstall.", false); return; }
        _pending = mode;
        _pendingExtract = extract;
        _pendingControl = null;
        Set(Mode.Confirm, string.Empty, true);
    }

    private DriverRequest BuildRequest(DeviceView d) => new()
    {
        DeviceId = d.DeviceId,
        Driver = _pending == InstallMode.Reinstall ? null : Drivers[_driver].Label switch
        {
            "WinUSB" => "winusb", "libusb-win32" => "libusb0", "libusbK" => "libusbk", _ => "cdc",
        },
    };

    private void AskControl(string action)
    {
        DeviceView? d = Current;
        if (d is null) { Set(Mode.Browse, "Select a device first.", false); return; }
        if (action == "restore" && d.Driverless) { Set(Mode.Browse, "This device has no driver to restore.", false); return; }
        _pendingControl = action;
        _pendingExtract = false;
        Set(Mode.Confirm, string.Empty, true);
    }

    private void ToggleTree()
    {
        _showTree = !_showTree;
        if (!_showTree) { Changed?.Invoke(); return; }
        Set(Mode.Busy, "Reading USB tree...", true);
        _background(() =>
        {
            OperationResult r = _backend.Tree();
            _treeText = r.Success ? r.Message : r.Message;
            Set(Mode.Browse, "USB tree (press T to return to the device list).", r.Success);
        });
    }

    private void Execute()
    {
        DeviceView? d = Current;
        if (d is null) { Set(Mode.Browse, "Select a device first.", false); return; }
        InstallMode mode = _pending;
        bool extract = _pendingExtract;
        DriverRequest request = BuildRequest(d);
        string? control = _pendingControl;
        if (control is not null)
        {
            Set(Mode.Busy, $"{control} in progress...", true);
            Log($"{control} {d.VidPid} {d.Description}");
            _background(() =>
            {
                DriverRequest cr = new() { DeviceId = d.DeviceId };
                OperationResult cres = control == "restore" ? _backend.Restore(cr) : _backend.Control(control, cr);
                Log(cres.Message, cres.Success ? LogLevel.Information : LogLevel.Error);
                Set(Mode.Browse, (cres.Success ? "OK: " : $"FAILED ({cres.Error}): ") + cres.Message, cres.Success);
                if (cres.Success) Refresh();
            });
            return;
        }
        Set(Mode.Busy, extract ? "Extracting driver files..." : $"{mode} in progress - this can take a minute...", true);
        Log($"{(extract ? "extract" : mode.ToString().ToLowerInvariant())} {d.VidPid} {d.Description}");

        _background(() =>
        {
            OperationResult r;
            if (extract)
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PlugForge", "extract",
                    string.Create(CultureInfo.InvariantCulture, $"{d.Vid}_{d.Pid}"));
                r = _backend.Extract(request with { Out = dir, NoSign = true });
            }
            else
            {
                r = _backend.Install(mode, request);
            }
            Log(r.Message, r.Success ? LogLevel.Information : LogLevel.Error);
            if (r.Data is not null && r.Data.GetType().GetProperty("setupLog")?.GetValue(r.Data) is IEnumerable<string> lines && !r.Success)
                foreach (string line in lines.TakeLast(6)) Log(line, LogLevel.Debug);

            Set(Mode.Browse, (r.Success ? "OK: " : $"FAILED ({r.Error}): ") + r.Message, r.Success);
            if (r.Success && !extract) Refresh();
        });
    }

    private void Set(Mode mode, string status, bool ok)
    {
        _mode = mode;
        if (status.Length > 0) _status = status;
        _status_ok = ok;
        Changed?.Invoke();
    }

    // ---- rendering ----------------------------------------------------------------------------------------------------
    public string Render(RenderOptions options)
    {
        (int width, int height) = _size();
        width = Math.Clamp(width, 60, 160);
        height = Math.Clamp(height, 22, 60);
        Theme theme = Theme.Default;

        var title = StyledText.From(" PlugForge ", Style.Default.Bold().Foreground(theme.Accent))
            .Append(" USB driver installer ", Style.Default.Foreground(theme.Muted))
            .Append(_backend.Elevated ? " ● elevated" : _backend.RunnerInstalled ? " ● no-UAC runner" : " ○ not elevated (read-only)",
                Style.Default.Foreground(_backend.Elevated || _backend.RunnerInstalled ? theme.Success : theme.Warning));

        DeviceView? current = Current;
        bool hasDriver = current is { Driverless: false };
        var menu = new CommandMenu
        {
            Width = width,
            Items =
            [
                new("Install", 'I', current is { Driverless: true }),
                new("rePlace", 'P', hasDriver),
                new("reiNstall", 'N', hasDriver),
                new("Extract", 'E', current is not null),
                new("Undo", 'U', hasDriver),
                new(current?.Disabled == true ? "Enable" : "Disable", 'B', current is not null),
                new("Tree", 'T'),
                new("All", 'A'),
                new("Driver", 'D'),
                new("Refresh", 'R'),
                new("Quit", 'Q'),
            ],
            CommandPath = $"-> {Drivers[_driver].Label}",
        };

        // Fixed layout budget: title 1 + menu 1 + table (rows+3) + detail 3 + log 9 + status 1.
        int tableRows = Math.Max(3, height - 1 - 1 - 3 - 3 - 9 - 1);
        DeviceView[] devices;
        int selected;
        lock (_gate) { devices = _devices.ToArray(); selected = _selected; }
        int start = Math.Clamp(selected - tableRows / 2, 0, Math.Max(0, devices.Length - tableRows));
        DeviceView[] page = devices.Skip(start).Take(tableRows).ToArray();

        int descWidth = Math.Max(10, width - 3 - 13 - 14 - 16 - 14);
        var table = new Table
        {
            Headers = ["", "VID:PID", "Driver", "Version", "Description"],
            Rows = page.Length == 0
                ? [["", "", "", "", "(no devices)"]]
                : page.Select((d, i) => (IReadOnlyList<string>)
                [
                    start + i == selected ? ">" : " ", d.VidPid, d.Driver ?? "(none)", d.DriverVersion ?? "", d.Description,
                ]).ToArray(),
            ColumnWidths = [1, 12, 13, 15, descWidth],
            CellWrapMode = WrapMode.Grapheme,
            CellStyle = (row, _) => row >= 0 && start + row == selected
                ? Style.Default.Bold().Foreground(theme.Accent)
                : row < 0 ? Style.Default.Bold() : Style.Default,
        };

        string detail = DetailLine(current, theme, options, width);
        string prompt = _mode == Mode.Confirm && current is not null ? ConfirmLine(current, theme, options) : StatusLine(theme, options);

        var logView = new LogView
        {
            Entries = LogEntries,
            Width = width,
            Height = 9,
            Title = "LOG",
            MinimumLevel = LogLevel.Debug,
            Wrap = false,
        };

        return string.Join("\n", [
            title.Render(options),
            menu.Render(options),
            _showTree ? RenderTree(tableRows, width, options) : table.Render(options),
            detail,
            logView.Render(options),
            prompt,
        ]);
    }

    private string DetailLine(DeviceView? d, Theme theme, RenderOptions options, int width)
    {
        if (d is null) return Style.Default.Foreground(theme.Muted).Render("No device selected.\n\n", options);
        UsbDevice device = new()
        {
            Vid = ushort.Parse(d.Vid, NumberStyles.HexNumber, CultureInfo.InvariantCulture),
            Pid = ushort.Parse(d.Pid, NumberStyles.HexNumber, CultureInfo.InvariantCulture),
            Description = d.Description, Driver = d.Driver,
        };
        GuardrailPolicy.Decision verdict = _backend.Check(device, Drivers[_driver].Type);
        string line1 = $"{d.Vendor ?? "(Undefined Vendor)"}  ·  {d.DeviceId}{(d.Location is null ? "" : "  ·  " + d.Location)}";
        string line2 = $"{d.Driver ?? "no driver"} -> {Drivers[_driver].Label}";
        var verdictText = verdict.Allowed
            ? Style.Default.Foreground(theme.Success).Render("policy: allowed", options)
            : Style.Default.Foreground(theme.Danger).Render("policy: DENIED - " + verdict.Reason, options);
        return string.Join("\n", Truncate(line1, width, options), Truncate(line2, width, options), Truncate(verdictText, width, options));
    }

    private static string Truncate(string text, int width, RenderOptions options) =>
        TerminalText.Width(text, options) <= width ? text : TerminalText.Truncate(text, width, options: options);

    private string ConfirmLine(DeviceView d, Theme theme, RenderOptions options)
    {
        string what = _pendingControl is not null
            ? $"{char.ToUpperInvariant(_pendingControl[0])}{_pendingControl[1..]} \"{d.Description}\" ({d.VidPid}){(_pendingControl == "restore" ? " - removes its driver package and rescans" : "")}?"
            : _pendingExtract
            ? $"Extract {Drivers[_driver].Label} driver files for \"{d.Description}\"?"
            : $"{_pending} {(_pending == InstallMode.Reinstall ? d.Driver : Drivers[_driver].Label)} for \"{d.Description}\" ({d.VidPid})?";
        return Style.Default.Bold().Foreground(theme.Warning).Render(what + "  [Y]es / any other key cancels", options);
    }

    private string StatusLine(Theme theme, RenderOptions options) =>
        Style.Default.Foreground(_mode == Mode.Busy ? theme.Warning : _status_ok ? theme.Success : theme.Danger).Render(_status, options);


    /// <summary>The tree view takes the table's place; it is padded/clipped to the same height so the layout never jumps.</summary>
    private string RenderTree(int tableRows, int width, RenderOptions options)
    {
        string[] lines = _treeText.Split('\n').Select(l => l.TrimEnd('\r')).ToArray();
        int rows = tableRows + 3;
        IEnumerable<string> shown = lines.Take(rows).Select(l => TerminalText.Width(l, options) > width ? TerminalText.Truncate(l, width, options: options) : l);
        return string.Join("\n", shown.Concat(Enumerable.Repeat("", Math.Max(0, rows - lines.Length))));
    }
}
