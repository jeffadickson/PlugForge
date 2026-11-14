using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Extensions.Logging;
using PlugForge.Core;

namespace PlugForge.Gui.ViewModels;

/// <summary>Tools menu: restore default driver, device control, export, update check, preset / ini loading, secondary windows.</summary>
public sealed partial class MainViewModel
{
    // ---- services supplied by the window ---------------------------------------------------------------------------
    /// <summary>Yes/No dialog: (title, message) -> accepted.</summary>
    public Func<string, string, Task<bool>>? Confirm { get; set; }

    /// <summary>Open-file picker: (title, patterns) -> path.</summary>
    public Func<string, string[], Task<string?>>? PickOpenFile { get; set; }

    /// <summary>Save-file picker: (title, suggested file name) -> path.</summary>
    public Func<string, string, Task<string?>>? PickSaveFile { get; set; }

    public Action? ShowDriverStore { get; set; }
    public Action? ShowUsbTree { get; set; }

    /// <summary>Logger shared with secondary windows (writes into the main log pane).</summary>
    public ILogger Logger => _logger;

    // ---- device info shown on the main window ----------------------------------------------------------------------
    [ObservableProperty] private string _wcidText = "";
    [ObservableProperty] private bool _hasWcid;
    [ObservableProperty] private bool _isDisabledDevice;
    [ObservableProperty] private string _policyText = "";
    [ObservableProperty] private bool _policyAllowed = true;

    private UsbDevice? _presetDevice;
    private string? _presetGuid;
    private bool _trimWhitespace = true;

    /// <summary>Install/Replace is enabled only when elevated and the guardrail policy allows it.</summary>
    public bool InstallEnabled => IsElevated && PolicyAllowed;

    private bool CanControl() => !IsBusy && SelectedDevice?.DeviceId is not null;

    partial void OnDriverPackDirectoryChanged(string value) { UpdateDeviceInfo(); OnPropertyChanged(nameof(PackMissing)); }

    partial void OnPolicyAllowedChanged(bool value) { OnPropertyChanged(nameof(InstallEnabled)); OnPropertyChanged(nameof(FooterNoteVisible)); }

    /// <summary>Recomputes WCID state, disabled marker and the guardrail verdict for the selected device + target driver.</summary>
    private void UpdateDeviceInfo()
    {
        if (SelectedDevice is null)
        {
            WcidText = "";
            HasWcid = false;
            IsDisabledDevice = false;
            PolicyText = "";
            PolicyAllowed = true;
            return;
        }

        string? wcid = DeviceView.WcidOf(SelectedDevice.CompatibleId);
        HasWcid = wcid is not null;
        WcidText = wcid is null ? "" : $"WCID: {wcid}";
        IsDisabledDevice = SelectedDevice.IsDisabled;

        GuardrailPolicy.Decision verdict = GuardrailPolicy.Current.EvaluateInstall(
            SelectedDevice, SelectedDriver.Type, connected: SelectedDevice.DeviceId is not null,
            selfSign: true, usesDriverPack: DriverPackDirectory.Length > 0);
        PolicyAllowed = verdict.Allowed;
        PolicyText = verdict.Allowed ? "Allowed by the guardrail policy" : Sentence(verdict.Reason);
    }

    /// <summary>Capitalises the first letter (policy reasons are written as sentence fragments).</summary>
    private static string Sentence(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];

    private void NotifyToolCommands()
    {
        OnPropertyChanged(nameof(InstallEnabled));
        RestoreCommand.NotifyCanExecuteChanged();
        EnableDeviceCommand.NotifyCanExecuteChanged();
        DisableDeviceCommand.NotifyCanExecuteChanged();
        RestartDeviceCommand.NotifyCanExecuteChanged();
        ExportCommand.NotifyCanExecuteChanged();
        CheckUpdatesCommand.NotifyCanExecuteChanged();
        LoadPresetCommand.NotifyCanExecuteChanged();
        LoadIniCommand.NotifyCanExecuteChanged();
    }

    private bool NotBusy() => !IsBusy;

    // ---- management commands ---------------------------------------------------------------------------------------
    [RelayCommand(CanExecute = nameof(CanControl))]
    private Task RestoreAsync() => RunMutatingAsync("Restore default driver",
        dry => PlugForgeOperations.Restore(DeviceRequest(), dry, _logger));

    [RelayCommand(CanExecute = nameof(CanControl))]
    private Task EnableDeviceAsync() => RunMutatingAsync("Enable device",
        dry => PlugForgeOperations.DeviceControl("enable", DeviceRequest(), dry, _logger));

    [RelayCommand(CanExecute = nameof(CanControl))]
    private Task DisableDeviceAsync() => RunMutatingAsync("Disable device",
        dry => PlugForgeOperations.DeviceControl("disable", DeviceRequest(), dry, _logger));

    [RelayCommand(CanExecute = nameof(CanControl))]
    private Task RestartDeviceAsync() => RunMutatingAsync("Restart device",
        dry => PlugForgeOperations.DeviceControl("restart", DeviceRequest(), dry, _logger));

    private DriverRequest DeviceRequest() => new() { DeviceId = SelectedDevice?.DeviceId };

    /// <summary>
    /// Previews with a dry run (which also surfaces policy denials before anything is asked), asks for confirmation
    /// showing the preview text, then runs the real operation. Everything goes through <see cref="PlugForgeOperations"/>.
    /// </summary>
    private async Task RunMutatingAsync(string title, Func<bool, OperationResult> operation)
    {
        if (SelectedDevice?.DeviceId is null) return;
        IsBusy = true;
        StatusText = title + "...";
        try
        {
            OperationResult preview = await Task.Run(() => operation(true));
            if (!preview.Success)
            {
                Report(preview);
                return;
            }
            if (Confirm is not null && !await Confirm(title, preview.Message.Replace("[dry run] ", "") + "\n\nProceed?"))
            {
                StatusText = "Cancelled.";
                return;
            }
            OperationResult result = await Task.Run(() => operation(false));
            Report(result);
        }
        finally { IsBusy = false; }
        await RefreshAsync();
    }

    private void Report(OperationResult r)
    {
        if (r.Success)
        {
            StatusText = r.Message;
            _logger.Info(r.Message);
        }
        else
        {
            StatusText = $"{r.Error}: {r.Message}";
            _logger.Error($"{r.Error}: {r.Message}");
        }
    }

    // ---- export ------------------------------------------------------------------------------------------------------
    [RelayCommand(CanExecute = nameof(NotBusy))]
    private async Task ExportAsync()
    {
        if (PickSaveFile is null) return;
        string? path = await PickSaveFile("Export device list", "usb-devices.csv");
        if (string.IsNullOrEmpty(path)) return;
        string format = Path.GetExtension(path).Equals(".json", StringComparison.OrdinalIgnoreCase) ? "json" : "csv";

        IsBusy = true;
        StatusText = "Exporting device list...";
        try { Report(await Task.Run(() => PlugForgeOperations.Export(format, path, all: true, _logger))); }
        finally { IsBusy = false; }
    }

    // ---- updates -----------------------------------------------------------------------------------------------------
    [RelayCommand(CanExecute = nameof(NotBusy))]
    private async Task CheckUpdatesAsync()
    {
        IsBusy = true;
        StatusText = "Checking for updates...";
        try { Report(await Task.Run(() => PlugForgeOperations.CheckUpdates(_logger))); }
        finally { IsBusy = false; }
    }

    // ---- preset / ini ------------------------------------------------------------------------------------------------
    [RelayCommand(CanExecute = nameof(NotBusy))]
    private async Task LoadPresetAsync()
    {
        if (PickOpenFile is null) return;
        string? path = await PickOpenFile("Load preset device (zadig_preset.cfg)", ["*.cfg", "*.ini", "*.txt"]);
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            Preset p = IniFiles.LoadPreset(path);
            if (p.Vid is null || p.Pid is null)
            {
                StatusText = "Preset has no VID/PID.";
                _logger.Error($"Preset '{path}' has no usable VID/PID in its [device] section.");
                return;
            }
            // "Create device" style: a synthetic device that is not plugged in; the driver gets staged for the next connection.
            _presetDevice = new UsbDevice
            {
                Vid = p.Vid.Value,
                Pid = p.Pid.Value,
                IsComposite = p.Mi is not null,
                Mi = p.Mi ?? 0,
                Description = string.IsNullOrWhiteSpace(p.Description) ? $"USB Device {p.Vid:X4}:{p.Pid:X4}" : p.Description!,
            };
            _presetGuid = p.Guid;
            Devices.Insert(0, _presetDevice);
            SelectedDevice = _presetDevice;
            StatusText = $"Preset loaded: {_presetDevice.Description}";
            _logger.Info($"Preset loaded from {path}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusText = "Could not read preset.";
            _logger.Error(ex.Message);
        }
    }

    [RelayCommand(CanExecute = nameof(NotBusy))]
    private async Task LoadIniAsync()
    {
        if (PickOpenFile is null) return;
        string? path = await PickOpenFile("Load zadig.ini", ["*.ini"]);
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            ZadigIni ini = IniFiles.LoadIni(path);
            AdvancedMode = ini.AdvancedMode;
            IgnoreHubs = !ini.IncludeHubs;
            _trimWhitespace = ini.TrimWhitespaces;
            if (ini.DefaultDriver is { } idx && idx >= 0 && idx < DriverChoices.Count) SelectedDriver = DriverChoices[idx];
            ListAll = ini.ListAll;      // triggers a rescan with the new options
            StatusText = "Loaded " + Path.GetFileName(path);
            _logger.Info($"Loaded settings from {path}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or WdiException)
        {
            StatusText = "Could not read ini file.";
            _logger.Error(ex.Message);
        }
    }

    // ---- secondary windows -------------------------------------------------------------------------------------------
    [RelayCommand]
    private void OpenDriverStore() => ShowDriverStore?.Invoke();

    [RelayCommand]
    private void OpenUsbTree() => ShowUsbTree?.Invoke();
}
