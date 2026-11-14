using System.Text.RegularExpressions;
using Avalonia.Data.Converters;
using PlugForge.Core;

namespace PlugForge.Gui.ViewModels;

/// <summary>Display strings for the device list.</summary>
public static class DeviceFormat
{
    /// <summary><c>0403:6010 · MI 00</c> (the interface part only for composite devices).</summary>
    public static readonly IValueConverter IdLine = new FuncValueConverter<UsbDevice?, string>(d =>
        d is null ? "" : $"{d.Vid:X4}:{d.Pid:X4}" + (d.IsComposite ? $" · MI {d.Mi:X2}" : ""));

    /// <summary>True when the guardrail policy protects the driver the device uses (shown as a lock before anyone selects it).</summary>
    public static readonly IValueConverter IsProtected = new FuncValueConverter<UsbDevice?, bool>(d =>
        d?.Driver is { } service && GuardrailPolicy.Current.ProtectedServices.Contains(service, StringComparer.OrdinalIgnoreCase));

    /// <summary>The device name without a trailing "(Interface N)": the interface number is already shown next to the ID.</summary>
    public static readonly IValueConverter ListName = new FuncValueConverter<UsbDevice?, string>(d =>
    {
        if (d is null) return "";
        string name = d.Description;
        if (d.IsComposite && Regex.Match(name, @"\s*\(Interface \d+\)$") is { Success: true } m)
            name = name[..m.Index];
        return name;
    });
}
