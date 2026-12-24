using System.Globalization;
using System.Reflection;

namespace PlugForge.Core;

/// <summary>Parsing of VID/PID/MI out of USB device instance ids and hardware ids.</summary>
public static class UsbIds
{
    private static readonly char[] Separators = ['\\', '#', '&'];

    /// <summary>
    /// Mirrors libwdi's tokenizer over <c>\ # &amp;</c>: finds <c>VID_xxxx</c>, <c>PID_xxxx</c> and <c>MI_xx</c> tokens.
    /// <paramref name="hasVid"/> is true whenever a <c>VID_</c> token is present, even if it failed to parse
    /// (libwdi uses it to tell root hubs, which carry no VID, from real devices).
    /// </summary>
    public static void Parse(string? id, out ushort vid, out ushort pid, out bool isComposite, out byte mi, out bool hasVid)
    {
        vid = 0; pid = 0; isComposite = false; mi = 0; hasVid = false;
        if (string.IsNullOrEmpty(id)) return;

        foreach (string token in id.Split(Separators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (token.StartsWith("VID_", StringComparison.OrdinalIgnoreCase))
            {
                hasVid = true;
                if (TryHex(token.AsSpan(4), 4, out uint v)) vid = (ushort)v;
            }
            else if (token.StartsWith("PID_", StringComparison.OrdinalIgnoreCase))
            {
                if (TryHex(token.AsSpan(4), 4, out uint p)) pid = (ushort)p;
            }
            else if (token.StartsWith("MI_", StringComparison.OrdinalIgnoreCase))
            {
                if (TryHex(token.AsSpan(3), 2, out uint m))
                {
                    isComposite = true;
                    mi = (byte)m;
                }
            }
        }
    }

    /// <summary>A VID or PID typed by a person or an agent: 1-4 hex digits, optionally with 0x.</summary>
    public static Result<ushort, WdiFailure> ParseId(string text, string what)
    {
        string t = text.Trim();
        if (t.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) t = t[2..];
        return Result.FromTry(ushort.TryParse(t, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort v), v,
            new WdiFailure(WdiError.InvalidParam, $"'{text}' is not a valid hexadecimal {what}"));
    }

    /// <summary>A composite interface number (MI): one byte. A larger value is refused rather than cut down to some other interface.</summary>
    public static Result<byte, WdiFailure> ParseInterface(string text, string what = "MI") =>
        ParseId(text, what).Bind(v => Result.FromCondition(v <= byte.MaxValue, (byte)v,
            new WdiFailure(WdiError.InvalidParam, $"'{text}' is not a valid {what}: interface numbers go from 00 to FF")));

    /// <summary>The ids that name a device, as typed in any front end; what was not given stays null.</summary>
    public static Result<(ushort? Vid, ushort? Pid, byte? Mi), WdiFailure> ParseDevice(string? vid, string? pid, string? mi)
    {
        ushort? v = null, p = null;
        byte? m = null;
        if (vid is not null)
        {
            if (!ParseId(vid, "VID").TryGetValue(out ushort id, out WdiFailure? bad)) return bad;
            v = id;
        }
        if (pid is not null)
        {
            if (!ParseId(pid, "PID").TryGetValue(out ushort id, out WdiFailure? bad)) return bad;
            p = id;
        }
        if (mi is not null)
        {
            if (!ParseInterface(mi).TryGetValue(out byte id, out WdiFailure? bad)) return bad;
            m = id;
        }
        return (v, p, m);
    }

    // sscanf("%04X") semantics: up to maxDigits hex digits, ignores trailing garbage.
    private static bool TryHex(ReadOnlySpan<char> s, int maxDigits, out uint value)
    {
        int n = 0;
        while (n < s.Length && n < maxDigits && Uri.IsHexDigit(s[n])) n++;
        if (n == 0) { value = 0; return false; }
        return uint.TryParse(s[..n], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);
    }

    /// <summary>The 4-digit hex form libwdi puts in the inf's DeviceID: <c>VID_xxxx&amp;PID_xxxx[&amp;MI_xx]</c>.</summary>
    public static string FormatHardwareId(ushort vid, ushort pid, bool isComposite, byte mi) =>
        isComposite
            ? string.Create(CultureInfo.InvariantCulture, $"VID_{vid:X4}&PID_{pid:X4}&MI_{mi:X2}")
            : string.Create(CultureInfo.InvariantCulture, $"VID_{vid:X4}&PID_{pid:X4}");
}

/// <summary>Vendor name lookup (the usb.ids derived table from libwdi's <c>vid_data.c</c>).</summary>
public static class VendorDatabase
{
    private static readonly Lazy<Dictionary<ushort, string>> Table = new(LoadVendors);

    public static string? GetVendorName(ushort vid) => Table.Value.GetValueOrDefault(vid);

    public static int Count => Table.Value.Count;

    private static Dictionary<ushort, string> LoadVendors()
    {
        var map = new Dictionary<ushort, string>(4096);
        foreach (string line in ReadResourceLines("usb_vendors.tsv"))
        {
            int tab = line.IndexOf('\t');
            if (tab != 4) continue;
            if (ushort.TryParse(line.AsSpan(0, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort vid))
                map.TryAdd(vid, line[5..]);   // first entry wins, like libwdi's linear search
        }
        return map;
    }

    internal static IEnumerable<string> ReadResourceLines(string name)
    {
        Assembly asm = typeof(VendorDatabase).Assembly;
        string? full = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith("." + name, StringComparison.OrdinalIgnoreCase));
        if (full is null) yield break;
        using Stream stream = asm.GetManifestResourceStream(full)!;
        using var reader = new StreamReader(stream);
        string? line;
        while ((line = reader.ReadLine()) is not null)
            yield return line;
    }

    internal static Result<string, WdiFailure> ReadResourceText(string name)
    {
        Assembly asm = typeof(VendorDatabase).Assembly;
        string? full = asm.GetManifestResourceNames()
            .FirstOrDefault(n => n.EndsWith("." + name, StringComparison.OrdinalIgnoreCase));
        if (full is null) return new WdiFailure(WdiError.NotFound, $"Embedded resource '{name}' not found");
        using Stream stream = asm.GetManifestResourceStream(full)!;
        using var reader = new StreamReader(stream, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }
}

/// <summary>Android debug-bridge devices that need the Google-recognised device interface GUID.</summary>
public static class AndroidDevices
{
    public const string InterfaceGuid = "{f72fe0d4-cbcb-407d-8814-9ed673d0dd6b}";

    private static readonly Lazy<HashSet<(ushort, ushort)>> Table = new(() =>
    {
        var set = new HashSet<(ushort, ushort)>();
        foreach (string line in VendorDatabase.ReadResourceLines("android_devices.txt"))
        {
            string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2
                && ushort.TryParse(parts[0], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort v)
                && ushort.TryParse(parts[1], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort p))
                set.Add((v, p));
        }
        return set;
    });

    public static bool IsAndroidDevice(ushort vid, ushort pid) => Table.Value.Contains((vid, pid));
}
