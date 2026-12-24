using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace PlugForge.Core;

/// <summary>One node of the USB hub/device tree.</summary>
public sealed class UsbTreeNode(DeviceView device, string? parentId)
{
    public DeviceView Device { get; } = device;
    public string? ParentId { get; } = parentId;
    public List<UsbTreeNode> Children { get; } = [];
}

/// <summary>USB Device Tree Viewer-style hierarchy and device-list export.</summary>
[SupportedOSPlatform("windows")]
public static class UsbTree
{
    /// <summary>Builds the tree from all present USB devices (hubs, composite parents and root hubs included).</summary>
    public static Result<IReadOnlyList<UsbTreeNode>, WdiFailure> Build(ILogger? logger = null) =>
        DeviceEnumerator.List(new ListOptions { ListAll = true, ListHubs = true, IncludeRootHubs = true, TrimWhitespace = true }, logger)
            .Map(devices => Build(devices.Select(d => (View: DeviceView.From(d), d.ParentId)).ToList()));

    /// <summary>Pure builder (testable): nodes whose parent is not in the set become roots.</summary>
    public static IReadOnlyList<UsbTreeNode> Build(IReadOnlyList<(DeviceView View, string? ParentId)> items)
    {
        var nodes = items.Select(i => new UsbTreeNode(i.View, i.ParentId)).ToList();
        var byId = nodes.Where(n => n.Device.DeviceId is not null)
            .GroupBy(n => n.Device.DeviceId!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
        var roots = new List<UsbTreeNode>();
        foreach (UsbTreeNode n in nodes)
        {
            if (n.ParentId is not null && byId.TryGetValue(n.ParentId, out UsbTreeNode? parent) && !ReferenceEquals(parent, n))
                parent.Children.Add(n);
            else
                roots.Add(n);
        }
        return roots;
    }

    /// <summary>Renders the tree with box-drawing characters.</summary>
    public static string Render(IReadOnlyList<UsbTreeNode> roots)
    {
        var sb = new StringBuilder();
        for (int i = 0; i < roots.Count; i++) RenderNode(sb, roots[i], "", i == roots.Count - 1, isRoot: true);
        return sb.ToString().TrimEnd();
    }

    private static void RenderNode(StringBuilder sb, UsbTreeNode node, string prefix, bool last, bool isRoot)
    {
        string connector = isRoot ? "" : last ? "└─ " : "├─ ";
        DeviceView d = node.Device;
        string id = d.Vid == "0000" && d.Pid == "0000" ? "" : d.VidPid + " ";
        string state = d.Disabled ? " [disabled]" : "";
        string wcid = d.Wcid is null ? "" : $" [WCID {d.Wcid}]";
        sb.Append(prefix).Append(connector).Append(id).Append(d.Description)
          .Append(" (").Append(d.Driver ?? "no driver").Append(')').Append(wcid).Append(state).AppendLine();
        string childPrefix = isRoot ? "" : prefix + (last ? "   " : "│  ");
        for (int i = 0; i < node.Children.Count; i++)
            RenderNode(sb, node.Children[i], childPrefix, i == node.Children.Count - 1, isRoot: false);
    }

    /// <summary>Serialises the tree as nested objects.</summary>
    public static object ToJsonModel(IReadOnlyList<UsbTreeNode> roots) => roots.Select(ToModel).ToList();

    private static object ToModel(UsbTreeNode n) => new { device = n.Device, children = n.Children.Select(ToModel).ToList() };

    // ---- export -------------------------------------------------------------------------------------------------------
    public static string ExportCsv(IReadOnlyList<DeviceView> devices)
    {
        // Same fields, same names and same value formats as the JSON export (camelCase properties, decimal MI, lowercase booleans).
        var sb = new StringBuilder("vidPid,vid,pid,isComposite,mi,description,driver,driverVersion,deviceId,hardwareId,vendor,driverless,disabled,wcid,driverInf,serial,location\r\n");
        foreach (DeviceView d in devices)
            sb.AppendJoin(',', Csv(d.VidPid), Csv(d.Vid), Csv(d.Pid), Csv(d.IsComposite ? "true" : "false"),
                Csv(d.Mi?.ToString(CultureInfo.InvariantCulture)), Csv(d.Description), Csv(d.Driver), Csv(d.DriverVersion), Csv(d.DeviceId),
                Csv(d.HardwareId), Csv(d.Vendor), Csv(d.Driverless ? "true" : "false"), Csv(d.Disabled ? "true" : "false"), Csv(d.Wcid),
                Csv(d.DriverInf), Csv(d.Serial), Csv(d.Location)).Append("\r\n");
        return sb.ToString();
    }


    /// <summary>RFC 4180 quoting, plus a leading apostrophe on formula-looking cells (CSV injection when opened in a spreadsheet).</summary>
    internal static string Csv(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        if (value[0] is '=' or '+' or '-' or '@' or '\t' or '\r') value = "'" + value;
        return value.AsSpan().IndexOfAny(",\"\r\n") >= 0 ? "\"" + value.Replace("\"", "\"\"") + "\"" : value;
    }

    public static string ExportJson(IReadOnlyList<DeviceView> devices) => JsonSerializer.Serialize(devices, JsonCommands.JsonOptions);
}
