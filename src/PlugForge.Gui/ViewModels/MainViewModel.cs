using System.Collections.ObjectModel;
using System.Diagnostics;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using PlugForge.Core;

namespace PlugForge.Gui.ViewModels;

public sealed record DriverChoice(string Name, DriverType Type, string Description = "", bool RequiresPack = false)
{
    public override string ToString() => Name;
}

public enum ResultKind { None, Success, Error }

public sealed partial class MainViewModel : ObservableObject
{
    private const string InfName = "usb_device.inf";
    private readonly UiLogger _logger;

    public MainViewModel(StartupOptions options, Action<Action> post)
    {
        _logger = new UiLogger(AppendLog, post);
        _listAll = options.ListAll;
        _advancedMode = options.Advanced;
        IsElevated = options.DemoElevated || (OperatingSystem.IsWindows() && SystemInfo.IsElevated());
        _selectedDriver = DriverChoices[0];
        _statusText = "Ready.";
        Devices.CollectionChanged += (_, _) => { OnPropertyChanged(nameof(DevicesEmpty)); RebuildVisible(); };
    }

    /// <summary>Supplied by the window: shows a folder picker and returns the chosen path (or null).</summary>
    public Func<string, Task<string?>>? PickFolder { get; set; }

    /// <summary>Supplied by the app: closes the application.</summary>
    public Action? Exit { get; set; }

    public bool IsElevated { get; }
    public bool NeedsElevation => !IsElevated;

    public ObservableCollection<UsbDevice> Devices { get; } = [];
    /// <summary>The devices matching the search box (all of them when it is empty): what the list shows.</summary>
    public ObservableCollection<UsbDevice> VisibleDevices { get; } = [];
    [ObservableProperty] private string _filterText = "";
    public string SearchPlaceholder => Devices.Count == 0 ? "Filter devices" : $"Filter {Devices.Count} device{(Devices.Count == 1 ? "" : "s")}";
    public bool NoMatches => Devices.Count > 0 && VisibleDevices.Count == 0;
    public bool ShowList => VisibleDevices.Count > 0;
    public bool ShowEmpty => Devices.Count == 0;

    partial void OnFilterTextChanged(string value) => RebuildVisible();

    private void RebuildVisible()
    {
        string q = FilterText.Trim();
        IEnumerable<UsbDevice> match = q.Length == 0 ? Devices : Devices.Where(d =>
            d.Description.Contains(q, StringComparison.OrdinalIgnoreCase)
            || d.VidPid.Contains(q, StringComparison.OrdinalIgnoreCase)
            || (d.Driver?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false)
            || (VendorDatabase.GetVendorName(d.Vid)?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false));
        UsbDevice[] list = match.ToArray();
        _rebuilding = true;
        VisibleDevices.Clear();
        foreach (UsbDevice d in list) VisibleDevices.Add(d);
        _rebuilding = false;
        OnPropertyChanged(nameof(ShowSelectPrompt)); OnPropertyChanged(nameof(ShowConnectPrompt));
        OnPropertyChanged(nameof(SearchPlaceholder));
        OnPropertyChanged(nameof(NoMatches)); OnPropertyChanged(nameof(ShowList)); OnPropertyChanged(nameof(ShowEmpty)); OnPropertyChanged(nameof(DeviceCountText));
    }
    public ObservableCollection<LogEntry> LogLines { get; } = [];

    public IReadOnlyList<DriverChoice> DriverChoices { get; } =
    [
        new("WinUSB", DriverType.WinUsb, "Microsoft's generic driver for libusb 1.x, WinUSB and WebUSB."),
        new("libusb-win32", DriverType.LibUsb0, "Legacy libusb 0.1 API for older tools.", true),
        new("libusbK", DriverType.LibUsbK, "Fast, WinUSB-compatible API with extra features.", true),
        new("USB Serial (CDC)", DriverType.Cdc, "Virtual COM port through Microsoft usbser.sys, for CDC-ACM devices."),
    ];

    [ObservableProperty] private bool _listAll;
    [ObservableProperty] private bool _ignoreHubs = true;
    [ObservableProperty] private bool _advancedMode;
    [ObservableProperty] private bool _useWcid;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private string _statusText;
    [ObservableProperty] private string _driverPackDirectory = "";
    [ObservableProperty] private string _deviceName = "";
    [ObservableProperty] private string _vid = "";
    [ObservableProperty] private string _pid = "";
    [ObservableProperty] private string _mi = "";
    [ObservableProperty] private string _vendorName = "";
    [ObservableProperty] private string _currentDriver = "(none)";
    [ObservableProperty] private DriverChoice _selectedDriver;
    private UsbDevice? _selectedDevice;
    private bool _rebuilding;
    public UsbDevice? SelectedDevice
    {
        get => _selectedDevice;
        set
        {
            if (_rebuilding && value is null) return;          // the list lost the row because of the filter; the device stays selected
            if (SetProperty(ref _selectedDevice, value)) OnSelectedDeviceChanged(value);
        }
    }

    // ---- presentation state for the redesigned window ----------------------------------------------------------------
    [ObservableProperty] private bool _isLogOpen;
    [ObservableProperty] private double _logHeight = 150;
    [ObservableProperty] private bool _isNarrow;
    [ObservableProperty] private bool _unseenProblems;
    [ObservableProperty] private string _lastLogLine = "";
    [ObservableProperty] private ResultKind _resultKind;
    [ObservableProperty] private string _resultMessage = "";
    [ObservableProperty] private string _resultTitle = "";
    [ObservableProperty] private string _resultHint = "";
    public bool HasResultHint => ResultHint.Length > 0;
    partial void OnResultHintChanged(string value) => OnPropertyChanged(nameof(HasResultHint));

    public bool HasSelection => SelectedDevice is not null;
    public bool ShowSelectPrompt => !HasSelection && Devices.Count > 0;
    public bool ShowConnectPrompt => !HasSelection && Devices.Count == 0 && _scanFailure is null;
    public Avalonia.Controls.GridLength LeftPaneWidth => new(IsNarrow ? 264 : 340);
    [ObservableProperty] private bool _bannerDismissed;
    public bool ShowAdminBanner => NeedsElevation && !BannerDismissed && !IsNarrow;
    public string SelectedDriverNote => SelectedDriver.Description + (SelectedDriver.RequiresPack ? " Needs a driver pack." : "");
    partial void OnBannerDismissedChanged(bool value) => OnPropertyChanged(nameof(ShowAdminBanner));

    [RelayCommand]
    private void DismissBanner() => BannerDismissed = true;
    public bool NotNarrow => !IsNarrow;
    public bool FooterNoteVisible => PolicyAllowed && !IsNarrow;
    public bool CurrentIsNone => CurrentDriver == "(none)";
    partial void OnIsNarrowChanged(bool value) { OnPropertyChanged(nameof(LeftPaneWidth)); OnPropertyChanged(nameof(ShowAdminBanner)); OnPropertyChanged(nameof(NotNarrow)); OnPropertyChanged(nameof(FooterNoteVisible)); }
    public bool DevicesEmpty => Devices.Count == 0;
    public string DeviceCountText => VisibleDevices.Count == Devices.Count ? Devices.Count.ToString(System.Globalization.CultureInfo.InvariantCulture) : $"{VisibleDevices.Count} of {Devices.Count}";
    public bool ResultVisible => ResultKind != ResultKind.None;
    public bool ResultSuccess => ResultKind == ResultKind.Success;
    public bool ResultError => ResultKind == ResultKind.Error;
    public bool ElevationOk => IsElevated;
    public string ElevationText => IsElevated ? "Administrator" : "Standard user";
    public string BusyLabel => $"Installing {SelectedDriver.Name}...";
    public bool PackMissing => NeedsPack && DriverPackDirectory.Length == 0;
    public string IdText => Vid.Length == 0 ? "" : $"{Vid}:{Pid}";
    public string MiText => Mi.Length == 0 ? "" : $"MI {Mi}";
    public string TargetChipText => InstallButtonText == "Reinstall driver" ? $"Reinstall {SelectedDriver.Name}" : SelectedDriver.Name;
    public string ElevationHint => "Needs administrator rights to install";
    public bool LastLogIsWarn => LogLines.Count > 0 && LogLines[^1].IsWarn;
    public bool LastLogIsError => LogLines.Count > 0 && LogLines[^1].IsError;
    public bool LastLogIsInfo => !LastLogIsWarn && !LastLogIsError;
    public bool StatusIsError => ResultKind == ResultKind.Error;
    public bool StatusIsSuccess => ResultKind == ResultKind.Success;
    public bool StatusIsNeutral => ResultKind == ResultKind.None;
    public bool StatusIsIdle => ResultKind == ResultKind.None && !IsBusy;

    [RelayCommand]
    private void ToggleLog() => IsLogOpen = !IsLogOpen;

    /// <summary>One line telling the user what to try, for the errors people actually hit.</summary>
    internal static string HintFor(WdiError error, string message)
    {
        if (message.Contains("0x80070005", StringComparison.OrdinalIgnoreCase) || error is WdiError.Access)
            return "Run PlugForge as administrator, and check that no security software is blocking the driver store.";
        if (error == WdiError.NeedsAdmin) return "Relaunch PlugForge as administrator.";
        if (error == WdiError.Unsigned || message.Contains("0x800B0109", StringComparison.OrdinalIgnoreCase) || message.Contains("0x800B0100", StringComparison.OrdinalIgnoreCase))
            return "Windows refused the signature. Secure Boot, HVCI or S mode can block self-signed driver packages.";
        if (error == WdiError.PolicyDenied) return "The guardrail policy forbids this change; ask whoever manages the policy.";
        if (error is WdiError.NoDevice or WdiError.NotFound) return "The device may have been unplugged. Rescan and try again.";
        if (error == WdiError.Busy || error == WdiError.PendingInstallation) return "Another installation is in progress. Wait for it to finish and try again.";
        if (error == WdiError.Timeout) return "The device did not respond in time. Replug it, rescan and try again.";
        return "";
    }

    [RelayCommand]
    private void ShowLog() => IsLogOpen = true;

    [RelayCommand]
    private void DismissResult() { ResultKind = ResultKind.None; ResultMessage = ""; ResultTitle = ""; ResultHint = ""; }

    /// <summary>A success notice goes away by itself after a few seconds; a failure stays until dismissed.</summary>
    private async void AutoDismissSuccess()
    {
        await Task.Delay(6000);
        if (ResultKind == ResultKind.Success) DismissResult();
    }

    /// <summary>The whole log as text, for the Copy button.</summary>
    public string LogAsText() => string.Join(Environment.NewLine, LogLines.Select(l => $"{l.Time}  {l.Message}"));

    [RelayCommand]
    private void ClearFilter() => FilterText = "";

    /// <summary>Raised by Ctrl+L; the window moves the focus to the search box.</summary>
    public event Action? FocusSearchRequested;

    [RelayCommand]
    private void FocusSearch() => FocusSearchRequested?.Invoke();

    partial void OnIsLogOpenChanged(bool value) { if (value) UnseenProblems = false; }

    partial void OnResultKindChanged(ResultKind value)
    {
        OnPropertyChanged(nameof(ResultVisible)); OnPropertyChanged(nameof(StatusIsIdle));
        OnPropertyChanged(nameof(ResultSuccess));
        OnPropertyChanged(nameof(ResultError));
        OnPropertyChanged(nameof(StatusIsError)); OnPropertyChanged(nameof(StatusIsSuccess)); OnPropertyChanged(nameof(StatusIsNeutral));
    }

    private bool _keepResult;
    private void ClearResult() { if (!_keepResult) { ResultKind = ResultKind.None; ResultMessage = ""; ResultHint = ""; } }

    public bool CanOperate => !IsBusy && SelectedDevice is not null;
    public bool NeedsPack => SelectedDriver.Type is DriverType.LibUsb0 or DriverType.LibUsbK;
    public string TargetDriverText => SelectedDriver.Name;

    /// <summary>Install / Replace / Reinstall, like Zadig's button label.</summary>
    public string InstallButtonText
    {
        get
        {
            if (SelectedDevice is null || SelectedDevice.IsDriverless) return "Install driver";
            return string.Equals(SelectedDevice.Driver, TargetServiceName(SelectedDriver.Type), StringComparison.OrdinalIgnoreCase)
                ? "Reinstall driver"
                : "Replace driver";
        }
    }

    /// <summary>Caption above the target driver in the "driver change" strip.</summary>
    public string TargetCaption => InstallButtonText switch
    {
        "Reinstall driver" => "Will reinstall",
        "Replace driver" => "Will replace with",
        _ => "Will install",
    };

    private static string TargetServiceName(DriverType t) => t switch
    {
        DriverType.WinUsb => "WinUSB",
        DriverType.LibUsb0 => "libusb0",
        DriverType.LibUsbK => "libusbK",
        DriverType.Cdc => "usbser",
        _ => "",
    };

    private void OnSelectedDeviceChanged(UsbDevice? value)
    {
        if (value is null)
        {
            DeviceName = Vid = Pid = Mi = VendorName = "";
            CurrentDriver = "(none)";
        }
        else
        {
            DeviceName = value.Description;
            Vid = $"{value.Vid:X4}";
            Pid = $"{value.Pid:X4}";
            Mi = value.IsComposite ? $"{value.Mi:X2}" : "";
            VendorName = VendorDatabase.GetVendorName(value.Vid) ?? "(Undefined Vendor)";
            CurrentDriver = value.Driver is null
                ? "(none)"
                : string.IsNullOrEmpty(value.DriverVersionString) ? value.Driver : $"{value.Driver} {value.DriverVersionString}";
        }
        ClearResult();
        OnPropertyChanged(nameof(HasSelection)); OnPropertyChanged(nameof(ShowSelectPrompt)); OnPropertyChanged(nameof(ShowConnectPrompt));
        NotifyState();
    }

    partial void OnSelectedDriverChanged(DriverChoice value) { ClearResult(); NotifyState(); OnPropertyChanged(nameof(BusyLabel)); OnPropertyChanged(nameof(PackMissing)); }
    partial void OnIsBusyChanged(bool value) { OnPropertyChanged(nameof(StatusIsIdle)); NotifyState(); }
    partial void OnListAllChanged(bool value) => AutoRefresh();
    partial void OnIgnoreHubsChanged(bool value) => AutoRefresh();

    private void AutoRefresh()
    {
        if (!IsBusy) RefreshCommand.Execute(null);
    }

    private void NotifyState()
    {
        OnPropertyChanged(nameof(CanOperate));
        OnPropertyChanged(nameof(NeedsPack));
        OnPropertyChanged(nameof(InstallButtonText));
        OnPropertyChanged(nameof(TargetCaption));
        OnPropertyChanged(nameof(IdText));
        OnPropertyChanged(nameof(CurrentIsNone));
        OnPropertyChanged(nameof(MiText));
        OnPropertyChanged(nameof(TargetChipText));
        OnPropertyChanged(nameof(ElevationHint)); OnPropertyChanged(nameof(SelectedDriverNote));
        OnPropertyChanged(nameof(TargetDriverText));
        InstallCommand.NotifyCanExecuteChanged();
        ExtractCommand.NotifyCanExecuteChanged();
        RefreshCommand.NotifyCanExecuteChanged();
        UpdateDeviceInfo();
        NotifyToolCommands();
    }

    private void AppendLog(Microsoft.Extensions.Logging.LogLevel level, string message)
    {
        if (level <= Microsoft.Extensions.Logging.LogLevel.Debug) return;          // the drawer shows what a person needs, not the debug stream
        var entry = new LogEntry(DateTime.Now.ToString("HH:mm:ss"), level, message);
        LogLines.Add(entry);
        while (LogLines.Count > 5000) LogLines.RemoveAt(0);
        LastLogLine = message;
        OnPropertyChanged(nameof(LastLogIsWarn)); OnPropertyChanged(nameof(LastLogIsError)); OnPropertyChanged(nameof(LastLogIsInfo));
        if (entry.IsProblem && !IsLogOpen) UnseenProblems = true;
        // errors raise the unseen-problem dot; the result banner has a "Show log" button, so the drawer never steals height on its own
    }

    // ---- Device list -----------------------------------------------------------------------------------------------
    /// <summary>Puts the demo window into one of the states a designer needs to see: denied, error, success, busy, empty, filter, log.</summary>
    public void ApplyDemoState(string? state)
    {
        switch (state)
        {
            case "denied":
                SelectedDevice = Devices[1];                       // a protected composite interface
                PolicyAllowed = false;
                PolicyText = "device 0403:6010 uses the protected driver 'FTDIBUS' (replacing it could lock you out or lose data)";
                break;
            case "error":
                ResultKind = ResultKind.Error;
                ResultTitle = "Installation failed";
                ResultMessage = "Access denied. The driver store refused the package (0x80070005).";
                ResultHint = HintFor(WdiError.Access, ResultMessage);
                StatusText = "Installation failed: Access denied.";
                LogLines.Add(new LogEntry("08:42:11", Microsoft.Extensions.Logging.LogLevel.Error, "pnputil /add-driver failed (0x80070005): access is denied"));
                LastLogLine = LogLines[^1].Message;
                IsLogOpen = true;
                break;
            case "success":
                ResultKind = ResultKind.Success;
                ResultTitle = "WinUSB installed";
                ResultMessage = "Generic Dev Board now uses WinUSB.";
                StatusText = "Driver installed successfully.";
                break;
            case "busy":
                IsBusy = true;
                StatusText = "Installing WinUSB driver...";
                break;
            case "empty":
                Devices.Clear();
                SelectedDevice = null;
                StatusText = "No USB devices found.";
                break;
            case "scan-failed":
                ApplyScan(new WdiFailure(WdiError.Access, "Access is denied."));
                break;
            case "filter":
                FilterText = "stm32 xyz";
                break;
            case "log":
                IsLogOpen = true;
                break;
        }
    }

    /// <summary>Synchronous enumeration (used by --smoke).</summary>
    public Result<WdiFailure> RefreshNow()
    {
        Result<IReadOnlyList<UsbDevice>, WdiFailure> scan = Enumerate();
        ApplyScan(scan);
        return scan.Bind(_ => Result.Ok<WdiFailure>());
    }

    /// <summary>Synthetic devices and log lines for screenshots (<c>--demo</c>): reproducible, and nothing from the real machine.</summary>
    public void LoadDemo()
    {
        UsbDevice[] demo =
        [
            new() { Vid = 0x0403, Pid = 0x6010, IsComposite = true, Mi = 0, Description = "FT2232H Dual USB-UART/FIFO (Interface 0)", Driver = "WinUSB", DriverVersion = 0x0006000119E70000, DeviceId = @"USB\VID_0403&PID_6010&MI_00\demo0", CompatibleId = @"USB\MS_COMP_WINUSB" },
            new() { Vid = 0x0403, Pid = 0x6010, IsComposite = true, Mi = 1, Description = "FT2232H Dual USB-UART/FIFO (Interface 1)", Driver = "FTDIBUS", DeviceId = @"USB\VID_0403&PID_6010&MI_01\demo1" },
            new() { Vid = 0x1209, Pid = 0x0001, Description = "Generic Dev Board", Driver = null, DeviceId = @"USB\VID_1209&PID_0001\demo2" },
            new() { Vid = 0x2E8A, Pid = 0x0003, Description = "RP2 Boot", Driver = "WinUSB", DriverVersion = 0x0006000119E70000, DeviceId = @"USB\VID_2E8A&PID_0003\demo3", CompatibleId = @"USB\MS_COMP_WINUSB" },
            new() { Vid = 0x0483, Pid = 0xDF11, Description = "STM32 BOOTLOADER", Driver = "libusbK", DeviceId = @"USB\VID_0483&PID_DF11\demo4" },
            new() { Vid = 0x18D1, Pid = 0x4EE7, Description = "Pixel 8 (ADB Interface)", Driver = "WinUSB", DeviceId = @"USB\VID_18D1&PID_4EE7\demo5" },
        ];
        Devices.Clear();
        foreach (UsbDevice d in demo) Devices.Add(d);
        SelectedDevice = Devices[2];
        SelectedDriver = DriverChoices[0];
        StatusText = $"{demo.Length} devices found.";
        LogLines.Add(new LogEntry("08:41:02", Microsoft.Extensions.Logging.LogLevel.Information, "Scanning USB devices..."));
        LogLines.Add(new LogEntry("08:41:02", Microsoft.Extensions.Logging.LogLevel.Information, "6 devices found (2 with a driver PlugForge can replace)."));
        LogLines.Add(new LogEntry("08:41:09", Microsoft.Extensions.Logging.LogLevel.Information, "Selected Generic Dev Board (1209:0001), no driver bound."));
        LogLines.Add(new LogEntry("08:41:09", Microsoft.Extensions.Logging.LogLevel.Warning, "Self-signing installs a certificate in the machine Root and Trusted Publisher stores."));
        LastLogLine = LogLines[^1].Message;
    }

    private Result<IReadOnlyList<UsbDevice>, WdiFailure> Enumerate()
    {
        var options = new ListOptions { ListAll = ListAll, ListHubs = !IgnoreHubs, TrimWhitespace = _trimWhitespace };
        return DeviceEnumerator.List(options, _logger);
    }

    /// <summary>Why the last scan failed; null when it worked. An empty list after a failed scan must not read as "no devices".</summary>
    private WdiFailure? _scanFailure;

    public string EmptyTitle => _scanFailure is null ? "No USB devices found" : "USB devices could not be listed";
    public string EmptyHint => _scanFailure?.Message ?? "Connect a device, or show all devices to include ones PlugForge cannot replace.";

    private void ApplyScan(Result<IReadOnlyList<UsbDevice>, WdiFailure> scan)
    {
        IReadOnlyList<UsbDevice> list = scan.TryGetValue(out IReadOnlyList<UsbDevice>? found, out _scanFailure) ? found : [];
        if (_scanFailure is not null) _logger.Error("USB devices could not be listed: " + _scanFailure.Message);
        OnPropertyChanged(nameof(EmptyTitle)); OnPropertyChanged(nameof(EmptyHint)); OnPropertyChanged(nameof(ShowConnectPrompt));
        string? previous = SelectedDevice?.DeviceId;
        _keepResult = true;
        Devices.Clear();
        if (_presetDevice is not null) Devices.Add(_presetDevice);   // a loaded preset survives rescans
        foreach (UsbDevice d in list) Devices.Add(d);
        SelectedDevice = Devices.FirstOrDefault(d => d.DeviceId == previous) ?? Devices.FirstOrDefault();
        _keepResult = false;
        StatusText = _scanFailure is not null ? "USB devices could not be listed."
            : list.Count == 0 ? "No USB devices found."
            : $"{list.Count} device{(list.Count == 1 ? "" : "s")} found.";
    }

    private bool CanRefresh() => !IsBusy;

    [RelayCommand(CanExecute = nameof(CanRefresh))]
    private async Task RefreshAsync()
    {
        IsBusy = true;
        StatusText = "Scanning USB devices...";
        try
        {
            ApplyScan(await Task.Run(Enumerate));
        }
        finally { IsBusy = false; }
    }

    // ---- Install / extract -----------------------------------------------------------------------------------------
    private bool CanInstall() => CanOperate;

    private UsbDevice EffectiveDevice() =>
        SelectedDevice! with { Description = DeviceName.Trim().Length > 0 ? DeviceName.Trim() : SelectedDevice!.Description };

    [RelayCommand(CanExecute = nameof(CanInstall))]
    private async Task InstallAsync()
    {
        if (SelectedDevice is null) return;
        UsbDevice device = EffectiveDevice();
        PrepareOptions options = BuildPrepareOptions();
        string? pack = options.DriverPackDirectory;

        // Same guardrails as the CLI / MCP / TUI (protected drivers, blocked devices, signing rules).
        GuardrailPolicy.Decision verdict = GuardrailPolicy.Current.EvaluateInstall(
            device, options.DriverType, connected: true,
            selfSign: !options.DisableCat && !options.DisableSigning, usesDriverPack: pack is not null);
        if (!verdict.Allowed)
        {
            StatusText = "Denied by guardrail policy.";
            _logger.Error("Denied by guardrail policy: " + verdict.Reason);

            return;
        }

        IsBusy = true;
        StatusText = $"Installing {SelectedDriver.Name} driver...";
        try
        {
            // Same path as the CLI/MCP/TUI: policy, audit and the no-UAC runner (when not elevated) all apply.
            OperationResult result = await Task.Run(() =>
            {
                var request = new DriverRequest
                {
                    DeviceId = device.DeviceId,
                    Vid = device.Vid,
                    Pid = device.Pid,
                    Mi = device.IsComposite ? device.Mi : null,
                    Name = device.Description,
                    Manufacturer = options.VendorName,
                    Inf = InfName,
                    Driver = options.DriverType switch
                    {
                        DriverType.LibUsb0 => "libusb0",
                        DriverType.LibUsbK => "libusbk",
                        DriverType.Cdc => "cdc",
                        _ => "winusb",
                    },
                    Wcid = options.UseWcidDriver,
                    Guid = options.DeviceGuid,
                    NoCat = options.DisableCat,
                    NoSign = options.DisableSigning,
                    CertSubject = options.CertSubject,
                    DriverPack = pack,
                };
                return Attempt.Operation(() => PlugForgeOperations.Install(request, InstallMode.Install, _logger));
            });

            StatusText = result.Success ? "Driver installed successfully." : $"Installation failed: {result.Error.Describe()}";
            ResultKind = result.Success ? ResultKind.Success : ResultKind.Error;
            if (result.Success) AutoDismissSuccess();
            ResultTitle = result.Success ? $"{SelectedDriver.Name} installed" : "Installation failed";
            ResultHint = result.Success ? "" : HintFor(result.Error, result.Message);
            ResultMessage = result.Success ? $"{device.Description} now uses {SelectedDriver.Name}." : $"{result.Error.Describe()}. {result.Message}";
            if (result.Success) _logger.Info(result.Message); else _logger.Error(result.Message);
        }
        finally
        {
            IsBusy = false;
        }
        await RefreshAsync();
    }

    [RelayCommand(CanExecute = nameof(CanInstall))]
    private async Task ExtractAsync()
    {
        if (SelectedDevice is null || PickFolder is null) return;
        string? dir = await PickFolder("Extract driver files to...");
        if (string.IsNullOrEmpty(dir)) return;

        UsbDevice device = EffectiveDevice();
        // Extraction only: never create/sign a catalog from here.
        PrepareOptions options = BuildPrepareOptions() with { DisableCat = true, DisableSigning = true };

        IsBusy = true;
        StatusText = "Extracting driver files...";
        try
        {
            Result<PrepareResult, WdiFailure> extracted = await Task.Run(() => DriverPackager.Prepare(device, dir, InfName, options, _logger));
            if (extracted.TryGetValue(out PrepareResult? r, out WdiFailure? failed))
            {
                StatusText = $"Extracted {r.Files.Count} file(s) to {r.OutputDirectory}";
                _logger.Info(StatusText);
            }
            else
            {
                StatusText = $"Extraction failed: {failed.Message}";
                _logger.Error(StatusText);
            }
        }
        finally { IsBusy = false; }
    }

    private PrepareOptions BuildPrepareOptions() => new()
    {
        DriverType = SelectedDriver.Type,
        UseWcidDriver = UseWcid,
        DriverPackDirectory = DriverPackDirectory.Length > 0 ? DriverPackDirectory : null,
        DeviceGuid = ReferenceEquals(SelectedDevice, _presetDevice) ? _presetGuid : null,
    };

    [RelayCommand]
    private async Task BrowsePackAsync()
    {
        if (PickFolder is null) return;
        string? dir = await PickFolder("Select the libusb-win32 / libusbK driver pack directory");
        if (!string.IsNullOrEmpty(dir)) DriverPackDirectory = dir;
    }

    [RelayCommand]
    private void ClearLog() { LogLines.Clear(); LastLogLine = ""; UnseenProblems = false; }

    [RelayCommand]
    private void ShowAllDevices() => ListAll = true;

    [RelayCommand]
    private void RelaunchAsAdmin() => Relaunch();

    /// <summary>Starts an elevated window that takes over from this one.</summary>
    private void Relaunch(params string[] extraArguments)
    {
        const int cancelledByUser = 1223;      // ERROR_CANCELLED: "No" in the UAC prompt
        if (Environment.ProcessPath is not { } exe) { StatusText = "Could not restart: the program's own path is unknown."; return; }
        var psi = new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" };
        if (ListAll) psi.ArgumentList.Add("--list-all");
        if (AdvancedMode) psi.ArgumentList.Add("--advanced");
        foreach (string a in extraArguments) psi.ArgumentList.Add(a);
        if (Attempt.Do(() => Process.Start(psi)?.Dispose()).TryGetError(out WdiFailure? notStarted))
        {
            bool cancelled = notStarted.Cause is System.ComponentModel.Win32Exception { NativeErrorCode: cancelledByUser };
            StatusText = cancelled ? "Elevation was cancelled." : "Could not restart as administrator: " + notStarted.Message;
            if (!cancelled) _logger.Error(StatusText);
            return;
        }
        Exit?.Invoke();
    }
}
