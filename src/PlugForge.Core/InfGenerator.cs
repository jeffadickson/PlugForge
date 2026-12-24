using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace PlugForge.Core;

/// <summary>
/// Template expansion for the <c>.inf.in</c> / <c>.cat.in</c> files. Equivalent of libwdi's tokenizer with
/// <c>#</c> as both prefix and suffix: <c>#NAME#</c> is replaced when NAME is a known entity, otherwise it is left alone.
/// </summary>
public static partial class InfGenerator
{
    public static readonly IReadOnlyDictionary<DriverType, string> InfTemplates = new Dictionary<DriverType, string>
    {
        [DriverType.WinUsb] = "winusb.inf.in",
        [DriverType.LibUsb0] = "libusb0.inf.in",
        [DriverType.LibUsbK] = "libusbk.inf.in",
        [DriverType.Cdc] = "usbser.inf.in",
    };

    public static readonly IReadOnlyDictionary<DriverType, string> CatTemplates = new Dictionary<DriverType, string>
    {
        [DriverType.WinUsb] = "winusb.cat.in",
        [DriverType.LibUsb0] = "libusb0.cat.in",
        [DriverType.LibUsbK] = "libusbk.cat.in",
        [DriverType.Cdc] = "usbser.cat.in",
    };

    /// <summary>MS Compatible IDs used by WCID devices, per driver (libwdi's <c>ms_compat_id</c>).</summary>
    public static readonly IReadOnlyDictionary<DriverType, string> MsCompatibleIds = new Dictionary<DriverType, string>
    {
        [DriverType.WinUsb] = "MS_COMP_WINUSB",
        [DriverType.LibUsb0] = "MS_COMP_LIBUSB0",
        [DriverType.LibUsbK] = "MS_COMP_LIBUSBK",
        [DriverType.Cdc] = "MS_COMP_USBSER",
    };

    [GeneratedRegex(@"#([A-Z0-9_]+)#")]
    private static partial Regex TokenRegex();

    /// <summary>Replaces <c>#TOKEN#</c> occurrences using <paramref name="entities"/>; unknown tokens are preserved.</summary>
    public static string Expand(string template, IReadOnlyDictionary<string, string> entities) =>
        TokenRegex().Replace(template, m =>
            entities.TryGetValue(m.Groups[1].Value, out string? value) ? value : m.Value);

    public static Result<string, WdiFailure> LoadTemplate(string name) => VendorDatabase.ReadResourceText(name);

    /// <summary>Reads the non-comment, non-blank file names of a (token-expanded) <c>.cat.in</c> list.</summary>
    public static List<string> ParseCatList(string expanded)
    {
        var names = new List<string>();
        foreach (string raw in expanded.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            names.Add(line);
        }
        return names;
    }

    /// <summary>Builds the token set (libwdi's <c>inf_entities[]</c>).</summary>
    public static Dictionary<string, string> BuildEntities(
        string infName, string catName, string deviceDescription, string hardwareId, string interfaceGuid,
        string manufacturer, DateTime driverDate, Version driverVersion, bool useDeviceInterfaceGuid,
        bool addLibUsbKDlls)
    {
        var entities = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["INF_FILENAME"] = infName,
            ["CAT_FILENAME"] = catName,
            ["DEVICE_DESCRIPTION"] = deviceDescription,
            ["DEVICE_HARDWARE_ID"] = hardwareId,
            ["DEVICE_INTERFACE_GUID"] = interfaceGuid,
            ["DEVICE_MANUFACTURER"] = manufacturer,
            ["DRIVER_DATE"] = driverDate.ToString("MM/dd/yyyy", CultureInfo.InvariantCulture),
            ["DRIVER_VERSION"] = driverVersion.ToString(4),
            ["USE_DEVICE_INTERFACE_GUID"] = useDeviceInterfaceGuid ? "AddDeviceInterfaceGUID" : "NoDeviceInterfaceGUID",
            // KMDF 1.11: the version libwdi targets (WDF_VER 1011).
            ["WDF_VERSION"] = "01011",
            ["KMDF_VERSION"] = "1.11",
            ["LK_COMMA"] = addLibUsbKDlls ? "," : "",
            ["LK_DLL"] = addLibUsbKDlls ? "libusbk.dll" : "",
            ["LK_X86_DLL"] = addLibUsbKDlls ? "libusbk_x86.dll" : "",
            ["LK_EQ_X86"] = addLibUsbKDlls ? "= 1,x86" : "",
            ["LK_EQ_X64"] = addLibUsbKDlls ? "= 1,amd64" : "",
        };
        return entities;
    }

    /// <summary>
    /// Writes INF text the way libwdi does: UTF-16 LE with a BOM, which is the only way to get non-English device
    /// descriptions to display correctly in Device Manager.
    /// </summary>
    public static Result<WdiFailure> WriteInf(string path, string text) => Attempt.Do($"Could not write '{path}'", () =>
    {
        using var stream = File.Create(path);
        var enc = new UnicodeEncoding(bigEndian: false, byteOrderMark: true);
        stream.Write(enc.GetPreamble());
        stream.Write(enc.GetBytes(text));
    });
}
