using System.Globalization;

namespace PlugForge.Core;

/// <summary>Type of driver to install (mirrors libwdi's <c>wdi_driver_type</c>).</summary>
public enum DriverType
{
    WinUsb = 0,
    LibUsb0 = 1,
    LibUsbK = 2,
    /// <summary>Generic USB CDC serial (usbser.sys).</summary>
    Cdc = 3,
    /// <summary>User supplied driver files, copied verbatim.</summary>
    User = 4,
}

/// <summary>Error codes (mirrors libwdi's <c>wdi_error</c>, numeric values preserved).</summary>
public enum WdiError
{
    Success = 0,
    Io = -1,
    InvalidParam = -2,
    Access = -3,
    NoDevice = -4,
    NotFound = -5,
    Busy = -6,
    Timeout = -7,
    Overflow = -8,
    PendingInstallation = -9,
    Interrupted = -10,
    Resource = -11,
    NotSupported = -12,
    Exists = -13,
    UserCancel = -14,
    NeedsAdmin = -15,
    Wow64 = -16,
    InfSyntax = -17,
    CatMissing = -18,
    Unsigned = -19,
    /// <summary>Refused by the guardrail policy.</summary>
    PolicyDenied = -20,
    /// <summary>The machine does not meet the compliance requirements (status command).</summary>
    NotCompliant = -21,
    Other = -99,
}

public static class WdiErrorExtensions
{
    /// <summary>Human readable description (equivalent of <c>wdi_strerror</c>).</summary>
    public static string Describe(this WdiError error) => error switch
    {
        WdiError.Success => "Success",
        WdiError.Io => "Input/Output error",
        WdiError.InvalidParam => "Invalid parameter",
        WdiError.Access => "Access denied (insufficient permissions)",
        WdiError.NoDevice => "No such device (it may have been disconnected)",
        WdiError.NotFound => "Entity not found",
        WdiError.Busy => "Resource busy, or API call already running",
        WdiError.Timeout => "Operation timed out",
        WdiError.Overflow => "Overflow",
        WdiError.PendingInstallation => "Another installation is pending",
        WdiError.Interrupted => "System call interrupted (perhaps due to signal)",
        WdiError.Resource => "Could not acquire resource (Insufficient memory, etc)",
        WdiError.NotSupported => "Operation not supported or unimplemented on this platform",
        WdiError.Exists => "Entity already exists",
        WdiError.UserCancel => "Cancelled by user",
        WdiError.NeedsAdmin => "Couldn't run installer with required privileges",
        WdiError.Wow64 => "Attempted to run the 32 bit installer on 64 bit",
        WdiError.InfSyntax => "Bad inf syntax",
        WdiError.CatMissing => "Missing cat file",
        WdiError.Unsigned => "System policy prevents the installation of unsigned drivers",
        WdiError.PolicyDenied => "Refused by the PlugForge guardrail policy",
        WdiError.NotCompliant => "Machine is not compliant",
        _ => "Other error",
    };
}

/// <summary>Exception carrying a libwdi style error code.</summary>
public sealed class WdiException : Exception
{
    public WdiError Error { get; }

    public WdiException(WdiError error, string? message = null, Exception? inner = null)
        : base(message ?? error.Describe(), inner)
    {
        Error = error;
    }
}

/// <summary>A USB device as seen by the Windows PnP manager (libwdi's <c>wdi_device_info</c>).</summary>
public sealed record UsbDevice
{
    public ushort Vid { get; init; }
    public ushort Pid { get; init; }
    public bool IsComposite { get; init; }
    /// <summary>Composite interface number (only meaningful when <see cref="IsComposite"/>).</summary>
    public byte Mi { get; init; }
    public string Description { get; init; } = "";
    /// <summary>Windows service (driver) name, or null if the device is driverless.</summary>
    public string? Driver { get; init; }
    /// <summary>Device instance id, e.g. <c>USB\VID_045E&amp;PID_0289\5&amp;2ab6...</c>.</summary>
    public string? DeviceId { get; init; }
    /// <summary>First hardware id, e.g. <c>USB\VID_045E&amp;PID_0289</c>.</summary>
    public string? HardwareId { get; init; }
    public string? CompatibleId { get; init; }
    public string? UpperFilter { get; init; }
    /// <summary>Packed driver version (four 16-bit words); 0 when unknown.</summary>
    public ulong DriverVersion { get; init; }
    /// <summary>Device node handle (CfgMgr32); only valid in this boot session.</summary>
    public uint DevInst { get; init; }
    /// <summary>Published driver package the device is bound to, e.g. <c>oem42.inf</c> (null for in-box drivers).</summary>
    public string? DriverInfPath { get; init; }
    /// <summary>Instance id of the parent device node (hub / controller).</summary>
    public string? ParentId { get; init; }
    /// <summary>CfgMgr32 problem code (0 = none, 22 = disabled).</summary>
    public uint ProblemCode { get; init; }
    public bool IsDisabled => ProblemCode == 22;
    /// <summary>Bus location, e.g. <c>Port_#0001.Hub_#0004</c>.</summary>
    public string? Location { get; init; }
    /// <summary>Full bus path, e.g. PCIROOT(0)#PCI(0D00)#USBROOT(0)#USB(1)#USB(2)#USBMI(0) (DEVPKEY_Device_LocationPaths); unique per port, also for composite children.</summary>
    public string? LocationPath { get; init; }
    /// <summary>Last segment of the instance id: the serial number, or a port-derived id (containing '&') when the device has none.</summary>
    public string? InstanceSuffix => DeviceId is null ? null : DeviceId[(DeviceId.LastIndexOf('\\') + 1)..];
    /// <summary>The device's real serial number, or null when the instance suffix is only a port-derived id.</summary>
    public string? Serial => InstanceSuffix is { Length: > 0 } s && !s.Contains('&') ? s : null;

    public bool IsDriverless => Driver is null;

    /// <summary>"VVVV:PPPP" (plus "/MI" when composite).</summary>
    public string VidPid => IsComposite
        ? $"{Vid:X4}:{Pid:X4}/{Mi:X2}"
        : $"{Vid:X4}:{Pid:X4}";

    public string DriverVersionString => DriverVersion == 0
        ? ""
        : string.Create(CultureInfo.InvariantCulture,
            $"{(DriverVersion >> 48) & 0xFFFF}.{(DriverVersion >> 32) & 0xFFFF}.{(DriverVersion >> 16) & 0xFFFF}.{DriverVersion & 0xFFFF}");
}

/// <summary>Options for <see cref="DeviceEnumerator.List"/> (<c>wdi_options_create_list</c>).</summary>
public sealed record ListOptions
{
    /// <summary>List all devices, instead of just the driverless ones.</summary>
    public bool ListAll { get; init; }
    /// <summary>Also list generic hubs and composite parent devices.</summary>
    public bool ListHubs { get; init; }
    /// <summary>Also keep root hubs (which carry no VID); used by the tree view.</summary>
    public bool IncludeRootHubs { get; init; }
    /// <summary>Trim trailing whitespace from the description.</summary>
    public bool TrimWhitespace { get; init; } = true;
}

/// <summary>Options for <see cref="DriverPackager.Prepare"/> (<c>wdi_options_prepare_driver</c>).</summary>
public sealed record PrepareOptions
{
    public DriverType DriverType { get; init; } = DriverType.WinUsb;
    /// <summary>Manufacturer name for the inf; defaults to the vendor database entry.</summary>
    public string? VendorName { get; init; }
    /// <summary>Device interface GUID (with braces); defaults to a fresh GUID.</summary>
    public string? DeviceGuid { get; init; }
    /// <summary>Skip catalog generation.</summary>
    public bool DisableCat { get; init; }
    /// <summary>Skip self-signing (and certificate installation).</summary>
    public bool DisableSigning { get; init; }
    /// <summary>Subject for the self-signed certificate. Default "CN=USB\VID_####&amp;PID_#### (PlugForge autogenerated)".</summary>
    public string? CertSubject { get; init; }
    /// <summary>Install a generic WCID driver rather than a device-specific one.</summary>
    public bool UseWcidDriver { get; init; }
    /// <summary>Use an externally provided inf (tokenized) instead of the embedded template.</summary>
    public string? ExternalInf { get; init; }
    /// <summary>Overrides the hardware id written to the INF (INF wizard).</summary>
    public string? HardwareId { get; init; }
    /// <summary>
    /// Directory holding the libusb-win32 / libusbK binaries, laid out as <c>x86\</c>, <c>amd64\</c>, <c>arm64\</c>
    /// (the same layout libwdi extracts). Required for <see cref="DriverType.LibUsb0"/> and <see cref="DriverType.LibUsbK"/>.
    /// For <see cref="DriverType.User"/> every file in this directory is copied.
    /// </summary>
    public string? DriverPackDirectory { get; init; }
}

/// <summary>Options for <see cref="DriverInstaller.Install"/> (<c>wdi_options_install_driver</c>).</summary>
public sealed record InstallOptions
{
    /// <summary>Install the libusb-win32 filter driver instead of a regular driver (needs <c>install-filter.exe</c> in the pack).</summary>
    public bool InstallFilterDriver { get; init; }
    /// <summary>Milliseconds to wait for other pending installations.</summary>
    public int PendingInstallTimeoutMs { get; init; } = 120_000;
    /// <summary>Directory holding the driver pack (for the filter installer).</summary>
    public string? DriverPackDirectory { get; init; }
}

/// <summary>Result of <see cref="DriverPackager.Prepare"/>.</summary>
public sealed record PrepareResult(
    string OutputDirectory,
    string InfPath,
    string? CatPath,
    bool CatalogSigned,
    DriverType DriverType,
    string HardwareId,
    string InterfaceGuid,
    IReadOnlyList<string> Files,
    IReadOnlyList<string> Warnings)
{
    /// <summary>Thumbprint of the self-signed certificate installed machine-wide for this catalog (null when unsigned).</summary>
    public string? CertThumbprint { get; init; }
}

/// <summary>Result of <see cref="DriverInstaller.Install"/>.</summary>
public sealed record InstallResult(
    WdiError Error,
    string Message,
    bool RebootRequired,
    IReadOnlyList<string> SetupLog)
{
    public bool Success => Error == WdiError.Success;
}
