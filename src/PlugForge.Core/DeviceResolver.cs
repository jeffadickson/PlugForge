using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;

namespace PlugForge.Core;

/// <summary>
/// Finds the device to operate on from loose identifiers (instance id or VID/PID[/MI]). When nothing is connected
/// it fabricates a <see cref="UsbDevice"/> (like libwdi's wdi-simple), so a driver can be staged for the next time the
/// device is plugged in.
/// </summary>
[SupportedOSPlatform("windows")]
public static class DeviceResolver
{
    public sealed record Resolution(UsbDevice Device, bool Connected);

    public static Resolution Resolve(
        string? deviceId, ushort? vid, ushort? pid, byte? mi, string? name, ILogger? logger = null, string? serial = null, string? location = null)
    {
        if (string.IsNullOrWhiteSpace(deviceId) && (vid is null || pid is null))
            throw new WdiException(WdiError.InvalidParam, "Specify a device instance id, or both a VID and a PID");

        IReadOnlyList<UsbDevice> devices;
        try
        {
            devices = DeviceEnumerator.List(new ListOptions { ListAll = true, ListHubs = true, TrimWhitespace = true }, logger);
        }
        catch (WdiException ex) when (ex.Error == WdiError.NoDevice)
        {
            devices = [];
        }

        UsbDevice? match = null;
        if (!string.IsNullOrWhiteSpace(deviceId))
        {
            match = devices.FirstOrDefault(d => string.Equals(d.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
            if (match is null)
                throw new WdiException(WdiError.NoDevice, $"No connected USB device with instance id '{deviceId}'");
        }
        else
        {
            // --location is an exact Port_#/LocationPaths match, or a '#'-bounded SUFFIX of the LocationPaths (e.g. "USB(3)" or "USBROOT(0)#USB(3)"),
            // so the long bus path does not have to be typed in full; a suffix that matches several devices is still refused below.
            static bool LocationMatches(UsbDevice d, string loc) =>
                string.Equals(d.Location, loc, StringComparison.OrdinalIgnoreCase) || string.Equals(d.LocationPath, loc, StringComparison.OrdinalIgnoreCase)
                || (d.LocationPath is { } lp && lp.EndsWith(loc, StringComparison.OrdinalIgnoreCase) && lp.Length > loc.Length && lp[lp.Length - loc.Length - 1] == '#');
            var candidates = devices.Where(d => d.Vid == vid && d.Pid == pid && (mi is null || (d.IsComposite && d.Mi == mi))
                && (serial is null || string.Equals(d.InstanceSuffix, serial, StringComparison.OrdinalIgnoreCase))
                && (location is null || LocationMatches(d, location))).ToList();
            if (candidates.Count > 1 && mi is null)
            {
                // Composite device without an interface number: the choice is ambiguous.
                var nonParents = candidates.Where(d => !d.Description.EndsWith("(Composite Parent)", StringComparison.Ordinal)).ToList();
                if (nonParents.Count > 1 && nonParents.Any(d => d.IsComposite))
                    throw new WdiException(WdiError.InvalidParam,
                        $"Several interfaces match {vid:X4}:{pid:X4}; specify the interface number (MI): " +
                        string.Join(", ", nonParents.Select(d => d.VidPid)));
                candidates = nonParents.Count > 0 ? nonParents : candidates;
            }
            if (candidates.Count > 1)
            {
                // Several identical boards: never guess which one the user means.
                throw new WdiException(WdiError.InvalidParam,
                    $"{candidates.Count} connected devices match {vid:X4}:{pid:X4}{(mi is null ? "" : $"/{mi:X2}")}; choose one with --serial or --device:" + Environment.NewLine +
                    string.Join(Environment.NewLine, candidates.Select(d => $"  serial/id {d.InstanceSuffix}  location {d.LocationPath ?? d.Location ?? "?"}  {d.Description}  [{d.DeviceId}]")));
            }
            match = candidates.FirstOrDefault();
        }

        if (match is not null)
        {
            return new Resolution(string.IsNullOrWhiteSpace(name) ? match : match with { Description = name! }, Connected: true);
        }

        logger?.LogInformation("No connected device matches {Vid:X4}:{Pid:X4}; the driver will be staged for the next time it is plugged in", vid, pid);
        var synthetic = new UsbDevice
        {
            Vid = vid!.Value,
            Pid = pid!.Value,
            IsComposite = mi is not null,
            Mi = mi ?? 0,
            Description = string.IsNullOrWhiteSpace(name) ? $"USB Device {vid:X4}:{pid:X4}" : name!,
            HardwareId = null,
            DeviceId = null,
        };
        return new Resolution(synthetic, Connected: false);
    }
}
