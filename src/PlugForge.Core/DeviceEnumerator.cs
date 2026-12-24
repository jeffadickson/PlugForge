using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using static PlugForge.Core.Native.NativeMethods;

namespace PlugForge.Core;

/// <summary>Port of libwdi's <c>wdi_create_list</c>: enumerates USB devices through SetupAPI.</summary>
[SupportedOSPlatform("windows")]
public static class DeviceEnumerator
{
    // NOTE: libwdi keeps this list in sync with Zadig's system_name[].
    private static readonly string[] UsbHubServices =
    [
        "usbhub", "usbhub3", "usb3hub", "nusb3hub", "rusb3hub", "flxhcih", "tihub3",
        "etronhub3", "viahub3", "asmthub3", "iusb3hub", "vusb3hub", "amdhub30", "vhhub",
    ];

    private const string UsbccgpService = "usbccgp";
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorNoMoreItems = 259;

    /// <summary>
    /// Lists connected USB devices. No matching device is an empty list; Windows refusing to enumerate is a failure, so "nothing connected" and
    /// "could not look" can never be confused.
    /// </summary>
    public static Result<IReadOnlyList<UsbDevice>, WdiFailure> List(ListOptions? options = null, ILogger? logger = null)
    {
        options ??= new ListOptions();
        logger ??= NullLogger.Instance;
        var result = new List<UsbDevice>();

        if (!OperatingSystem.IsWindowsVersionAtLeast(6, 1))
            return new WdiFailure(WdiError.NotSupported, "This version of Windows is no longer supported");

        IntPtr devInfo = SetupDiGetClassDevsW(IntPtr.Zero, "USB", IntPtr.Zero, DIGCF_PRESENT | DIGCF_ALLCLASSES);
        if (devInfo == InvalidHandleValue)
            return new WdiFailure(WdiError.Resource, "Windows could not enumerate USB devices (SetupDiGetClassDevs): " + ErrorString(Marshal.GetLastWin32Error()));

        int unknownCount = 1;
        try
        {
            for (uint i = 0; ; i++)
            {
                SP_DEVINFO_DATA data = SP_DEVINFO_DATA.Create();
                if (!SetupDiEnumDeviceInfo(devInfo, i, ref data))
                {
                    int end = Marshal.GetLastWin32Error();
                    if (end == ErrorNoMoreItems) break;
                    return new WdiFailure(WdiError.Resource, $"Windows stopped enumerating USB devices after {i} (SetupDiEnumDeviceInfo): " + ErrorString(end));
                }

                // SPDRP_DRIVER is a better driverless detector than SPDRP_INSTALL_STATE.
                ulong driverVersion = 0;
                if (TryGetString(devInfo, ref data, SPDRP_DRIVER, out _))
                {
                    if (!options.ListAll) continue;
                    driverVersion = ReadDriverVersion(devInfo, ref data);
                }

                // Eliminate hubs by their service name.
                TryGetString(devInfo, ref data, SPDRP_SERVICE, out string? service);
                bool isHub = service is not null && UsbHubServices.Contains(service, StringComparer.OrdinalIgnoreCase);
                if (isHub && !options.ListHubs) continue;

                // Eliminate composite parents (replacing their driver is a bad idea).
                bool isCompositeParent = false;
                if (string.Equals(service, UsbccgpService, StringComparison.OrdinalIgnoreCase))
                {
                    if (!options.ListHubs) continue;
                    isCompositeParent = true;
                }

                // First hardware id / first compatible id (REG_MULTI_SZ).
                TryGetString(devInfo, ref data, SPDRP_HARDWAREID, out string? hardwareId);
                if (hardwareId is null) logger.LogError("Could not get hardware ID");
                TryGetString(devInfo, ref data, SPDRP_COMPATIBLEIDS, out string? compatibleId);
                TryGetString(devInfo, ref data, SPDRP_UPPERFILTERS, out string? upperFilter);

                if (driverVersion == 0 && service is not null)
                    logger.LogWarning("Could not read driver version");

                // Device instance id is needed later to re-enumerate and force the installation.
                var idBuf = new char[512];
                uint cr = CM_Get_Device_IDW(data.DevInst, idBuf, (uint)idBuf.Length, 0);
                if (cr != CR_SUCCESS)
                {
                    logger.LogError("Could not retrieve simple path for device {Index}: CR error {Cr}", i, cr);
                    continue;
                }
                string deviceId = new string(idBuf).TrimEnd('\0');

                // Bus reported description first, SPDRP_DEVICEDESC as fallback.
                string desc = ReadBusReportedDescription(devInfo, ref data);
                if (desc.Length == 0)
                {
                    TryGetString(devInfo, ref data, SPDRP_DEVICEDESC, out string? fallback);
                    desc = fallback ?? "";
                    if (desc.Length == 0)
                        desc = string.Create(CultureInfo.InvariantCulture, $"Unknown Device #{unknownCount++}");
                }

                UsbIds.Parse(deviceId, out ushort vid, out ushort pid, out bool composite, out byte mi, out bool hasVid);
                if (composite)
                    desc = string.Create(CultureInfo.InvariantCulture, $"{desc} (Interface {mi})");

                // Root hubs carry no VID.
                if (isHub && !hasVid && !options.IncludeRootHubs) continue;

                if (isCompositeParent) desc += " (Composite Parent)";
                if (options.TrimWhitespace) desc = desc.TrimEnd();

                logger.LogDebug("{Driver} USB device ({Index}): {DeviceId}", service ?? "Driverless", i, deviceId);
                result.Add(new UsbDevice
                {
                    Vid = vid,
                    Pid = pid,
                    IsComposite = composite,
                    Mi = mi,
                    Description = desc,
                    Driver = service,
                    DeviceId = deviceId,
                    HardwareId = hardwareId,
                    CompatibleId = compatibleId,
                    UpperFilter = upperFilter,
                    DriverVersion = driverVersion,
                    DevInst = data.DevInst,
                    DriverInfPath = ReadStringProperty(devInfo, ref data, DEVPKEY_Device_DriverInfPath),
                    ParentId = ParentInstanceId(data.DevInst),
                    ProblemCode = ProblemCodeOf(data.DevInst),
                    Location = TryGetString(devInfo, ref data, 0x0D, out string? location) ? location : null,
                    LocationPath = ReadStringProperty(devInfo, ref data, DEVPKEY_Device_LocationPaths),
                });
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(devInfo);
        }

        return result;
    }

    /// <summary>Reads a string (or the first string of a REG_MULTI_SZ) device registry property.</summary>
    internal static bool TryGetString(IntPtr devInfo, ref SP_DEVINFO_DATA data, uint property, out string? value)
    {
        value = null;
        var buffer = new byte[1024];
        for (int attempt = 0; attempt < 2; attempt++)
        {
            if (SetupDiGetDeviceRegistryPropertyW(devInfo, ref data, property, out _, buffer, (uint)buffer.Length, out uint required))
            {
                value = FirstUtf16String(buffer, (int)Math.Min(required, (uint)buffer.Length));
                return true;
            }
            if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) return false;
            buffer = new byte[required];
        }
        return false;
    }

    internal static string FirstUtf16String(byte[] buffer, int byteCount)
    {
        string s = Encoding.Unicode.GetString(buffer, 0, byteCount & ~1);
        int nul = s.IndexOf('\0');
        return nul >= 0 ? s[..nul] : s;
    }

    private static string ReadBusReportedDescription(IntPtr devInfo, ref SP_DEVINFO_DATA data)
    {
        DEVPROPKEY key = DEVPKEY_Device_BusReportedDeviceDesc;
        var buffer = new byte[1024];
        if (!SetupDiGetDevicePropertyW(devInfo, ref data, ref key, out _, buffer, (uint)buffer.Length, out uint required, 0))
        {
            if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) return "";
            buffer = new byte[required];
            if (!SetupDiGetDevicePropertyW(devInfo, ref data, ref key, out _, buffer, (uint)buffer.Length, out required, 0))
                return "";
        }
        return FirstUtf16String(buffer, (int)Math.Min(required, (uint)buffer.Length));
    }

    /// <summary>Parses the "DriverVersion" value ("a.b.c.d") of the device's driver key into packed 16-bit words.</summary>
    private static ulong ReadDriverVersion(IntPtr devInfo, ref SP_DEVINFO_DATA data)
    {
        IntPtr hKey = SetupDiOpenDevRegKey(devInfo, ref data, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
        if (hKey == InvalidHandleValue || hKey == IntPtr.Zero) return 0;
        using var key = RegistryKey.FromHandle(new SafeRegistryHandle(hKey, ownsHandle: true));
        return ParseDriverVersion(key.GetValue("DriverVersion") as string);
    }

    /// <summary>Packs "a.b.c.d" into a 64-bit value; mirrors libwdi's strtok/atoi loop.</summary>
    public static ulong ParseDriverVersion(string? text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        ulong packed = 0;
        foreach (string part in text.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            packed <<= 16;
            packed += uint.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out uint n) ? n : 0;
        }
        return packed;
    }

    private static readonly DEVPROPKEY DEVPKEY_Device_LocationPaths = new()
    {
        fmtid = new Guid(0xa45c254e, 0xdf1c, 0x4efd, 0x80, 0x20, 0x67, 0xd1, 0x46, 0xa8, 0x50, 0xe0),
        pid = 37,
    };

    private static readonly DEVPROPKEY DEVPKEY_Device_DriverInfPath = new()
    {
        fmtid = new Guid(0xa8b865dd, 0x2e3d, 0x4094, 0xad, 0x97, 0xe5, 0x93, 0xa7, 0x0c, 0x75, 0xd6),
        pid = 5,   // DEVPKEY_Device_DriverInfPath
    };

    /// <summary>Reads a string device property (DEVPKEY); null when absent.</summary>
    internal static string? ReadStringProperty(IntPtr devInfo, ref SP_DEVINFO_DATA data, DEVPROPKEY key)
    {
        var buffer = new byte[1024];
        if (!SetupDiGetDevicePropertyW(devInfo, ref data, ref key, out _, buffer, (uint)buffer.Length, out uint required, 0))
        {
            if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer) return null;
            buffer = new byte[required];
            if (!SetupDiGetDevicePropertyW(devInfo, ref data, ref key, out _, buffer, (uint)buffer.Length, out required, 0))
                return null;
        }
        string s = FirstUtf16String(buffer, (int)Math.Min(required, (uint)buffer.Length));
        return s.Length == 0 ? null : s;
    }

    private static string? ParentInstanceId(uint devInst)
    {
        if (CM_Get_Parent(out uint parent, devInst, 0) != CR_SUCCESS) return null;
        var buf = new char[512];
        return CM_Get_Device_IDW(parent, buf, (uint)buf.Length, 0) == CR_SUCCESS ? new string(buf).TrimEnd('\0') : null;
    }

    private static uint ProblemCodeOf(uint devInst) =>
        CM_Get_DevNode_Status(out _, out uint problem, devInst, 0) == CR_SUCCESS ? problem : 0;
}
