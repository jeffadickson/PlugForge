using System.Diagnostics;
using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using System.Text.RegularExpressions;

namespace PlugForge.Core;

/// <summary>A published driver package (<c>%WINDIR%\INF\oemNN.inf</c>).</summary>
public sealed record DriverPackage(
    string PublishedName, string? Provider, string? ClassName, string? Date, string? Version, string? Catalog,
    IReadOnlyList<string> Devices)
{
    /// <summary>Hardware ids (e.g. VID_0403&PID_6010&MI_00) this package was generated for (PlugForge/libwdi INFs only).</summary>
    public IReadOnlyList<string> MatchIds { get; init; } = [];
    /// <summary>True for packages created by PlugForge / libwdi (recognised from the INF itself, not just the provider name).</summary>
    public bool GeneratedByUs { get; init; }
}

/// <summary>
/// Driver store inspection (what DriverStore Explorer / <c>pnputil /enum-drivers</c> show). The published INFs are read
/// directly, which is locale independent, unlike parsing <c>pnputil</c> text.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class DriverStore
{
    /// <summary>Providers whose packages PlugForge / libwdi / libusb installers create; the only ones removable by default.</summary>
    public static readonly string[] OwnProviders = ["PlugForge", "libwdi"];

    [GeneratedRegex(@"^oem\d+\.inf$", RegexOptions.IgnoreCase)]
    private static partial Regex PublishedNameRegex();

    public static string InfDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF");

    public static bool IsValidPublishedName(string name) => PublishedNameRegex().IsMatch(name);

    /// <summary>Lists published driver packages, optionally filtered by class name / provider substring.</summary>
    public static IReadOnlyList<DriverPackage> List(string? classFilter = null, string? providerFilter = null,
        IReadOnlyList<UsbDevice>? devices = null, string? infDirectory = null)
    {
        string dir = infDirectory ?? InfDirectory;
        var result = new List<DriverPackage>();
        if (!Directory.Exists(dir)) return result;

        foreach (string file in Directory.EnumerateFiles(dir, "oem*.inf"))
        {
            string name = Path.GetFileName(file);
            if (!IsValidPublishedName(name)) continue;
            InfInfo info;
            try { info = ParseInf(ReadInfText(file)); }
            catch (IOException) { continue; }
            catch (UnauthorizedAccessException) { continue; }

            if (classFilter is not null && !string.Equals(info.ClassName, classFilter, StringComparison.OrdinalIgnoreCase)) continue;
            if (providerFilter is not null && info.Provider?.Contains(providerFilter, StringComparison.OrdinalIgnoreCase) != true) continue;

            string[] users = devices is null ? [] : devices
                .Where(d => string.Equals(d.DriverInfPath, name, StringComparison.OrdinalIgnoreCase))
                .Select(d => $"{d.VidPid} {d.Description}").ToArray();
            result.Add(new DriverPackage(name, info.Provider, info.ClassName, info.Date, info.Version, info.Catalog, users) { MatchIds = info.MatchIds, GeneratedByUs = info.GeneratedByUs || (info.LooksLikeOurs && CatalogSignedByUs(name)) });
        }
        return result.OrderBy(p => p.PublishedName.Length).ThenBy(p => p.PublishedName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Parses one published package; null if it does not exist.</summary>
    public static DriverPackage? Get(string publishedName, IReadOnlyList<UsbDevice>? devices = null, string? infDirectory = null) =>
        IsValidPublishedName(publishedName)
            ? List(devices: devices, infDirectory: infDirectory).FirstOrDefault(p => string.Equals(p.PublishedName, publishedName, StringComparison.OrdinalIgnoreCase))
            : null;

    /// <summary>True for packages PlugForge / libwdi generated (recognised from the INF content), the only ones removable by default.</summary>
    public static bool IsOwnPackage(DriverPackage package) => package.GeneratedByUs;

    /// <summary>
    /// True when the package's catalog in the system catalog store is signed by one of OUR self-signed certificates (they carry the
    /// "Created by PlugForge / libwdi" marker). This turns the template heuristic into proof: an INF produced by another libwdi-style
    /// tool is not ours unless our certificate signed it.
    /// </summary>
    public static bool CatalogSignedByUs(string publishedName)
    {
        try
        {
            string cat = Path.Combine(Environment.SystemDirectory, "CatRoot", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}", Path.ChangeExtension(publishedName, ".cat"));
            if (!File.Exists(cat)) return false;
            // The catalog is a PKCS#7 signed message: verify its signature mathematically (not just read the embedded certificate), then
            // require the signer to be one of ours. This is proof against tampering and against other tools; it is not a defence against
            // an attacker who can mint a certificate with our public marker, who gains nothing here beyond removal eligibility.
            var cms = new System.Security.Cryptography.Pkcs.SignedCms();
            cms.Decode(File.ReadAllBytes(cat));
            cms.CheckSignature(verifySignatureOnly: true);
            return cms.SignerInfos.Count > 0 && cms.SignerInfos[0].Certificate is { } signer && Pki.SelfSigner.IsOurCertificate(signer);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>True when any of the package's hardware ids names this device (a <c>&amp;REV_xxxx</c> suffix is ignored on both sides).</summary>
    public static bool MatchesHardwareId(IEnumerable<string> packageIds, string hardwareId)
    {
        static string Strip(string id) => System.Text.RegularExpressions.Regex.Replace(id, "&REV_[0-9A-Fa-f]{4}", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        string target = Strip(hardwareId);
        return packageIds.Any(i => string.Equals(Strip(i), target, StringComparison.OrdinalIgnoreCase));
    }

    private static Encoding AnsiEncoding()
    {
        try
        {
            Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
            return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.ANSICodePage);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            return Encoding.Latin1;
        }
    }

    public static bool IsOwnProvider(string? provider) =>
        provider is not null && OwnProviders.Contains(provider, StringComparer.OrdinalIgnoreCase);

    // ---- INF parsing --------------------------------------------------------------------------------------------------
    internal sealed record InfInfo(string? Provider, string? ClassName, string? Date, string? Version, string? Catalog)
    {
        public IReadOnlyList<string> MatchIds { get; init; } = [];
        public bool GeneratedByUs { get; init; }
        public bool LooksLikeOurs { get; init; }
    }

    internal static string ReadInfText(string path)
    {
        byte[] bytes = File.ReadAllBytes(path);
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE) return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        return AnsiEncoding().GetString(bytes);
    }

    /// <summary>Reads [Version] (Provider, Class, DriverVer, CatalogFile) resolving %token% from [Strings].</summary>
    internal static InfInfo ParseInf(string text)
    {
        var strings = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var version = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string section = "";
        foreach (string raw in text.Split('\n'))
        {
            string line = StripComment(raw).Trim();
            if (line.Length == 0) continue;
            if (line[0] == '[' && line[^1] == ']') { section = line[1..^1].Trim(); continue; }
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string key = line[..eq].Trim();
            string value = Unquote(line[(eq + 1)..].Trim());
            if (section.Equals("Strings", StringComparison.OrdinalIgnoreCase) || section.StartsWith("Strings.", StringComparison.OrdinalIgnoreCase))
                strings.TryAdd(key, value);
            else if (section.Equals("Version", StringComparison.OrdinalIgnoreCase))
                version.TryAdd(key, value);
        }

        string? Get(string key) => version.TryGetValue(key, out string? v) ? Resolve(v, strings) : null;
        string? driverVer = Get("DriverVer");
        string? date = null, ver = null;
        if (driverVer is not null)
        {
            string[] parts = driverVer.Split(',', 2, StringSplitOptions.TrimEntries);
            date = parts[0];
            ver = parts.Length > 1 ? parts[1] : null;
        }
        string? provider = Get("Provider");
        string? className = Get("Class") ?? Get("ClassGuid");
        string? catalog = Get("CatalogFile") ?? version.Where(kv => kv.Key.StartsWith("CatalogFile", StringComparison.OrdinalIgnoreCase)).Select(kv => Resolve(kv.Value, strings)).FirstOrDefault();
        var ids = new List<string>();
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"^\s*DeviceID\s*=\s*""([^""]+)""", System.Text.RegularExpressions.RegexOptions.Multiline | System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            ids.Add(m.Groups[1].Value);
        // Hardware ids written directly in model sections (USBVID_xxxx&PID_xxxx[&REV_xxxx][&MI_xx]) count too.
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, @"USB\\(VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(?:&REV_[0-9A-Fa-f]{4})?(?:&MI_[0-9A-Fa-f]{2})?)", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            ids.Add(m.Groups[1].Value);
        bool ours = provider is not null && OwnProviders.Contains(provider, StringComparer.OrdinalIgnoreCase);
        bool looksLikeOurs = text.Contains("Install Disk", StringComparison.Ordinal) && text.Contains("DeviceGUID", StringComparison.Ordinal) && text.Contains("DeviceID", StringComparison.Ordinal);
        return new InfInfo(provider, className, date, ver, catalog) { MatchIds = ids, GeneratedByUs = ours, LooksLikeOurs = looksLikeOurs };
    }

    private static string StripComment(string line)
    {
        bool inQuote = false;
        for (int i = 0; i < line.Length; i++)
        {
            if (line[i] == '"') inQuote = !inQuote;
            else if (line[i] == ';' && !inQuote) return line[..i];
        }
        return line;
    }

    private static string Unquote(string v) => v.Length >= 2 && v[0] == '"' && v[^1] == '"' ? v[1..^1].Replace("\"\"", "\"") : v;

    private static string Resolve(string value, Dictionary<string, string> strings)
    {
        string v = Unquote(value);
        return Regex.Replace(v, "%([^%]+)%", m => strings.TryGetValue(m.Groups[1].Value, out string? s) ? s : m.Value);
    }
}

/// <summary>Thin wrapper over the in-box <c>pnputil.exe</c> for the operations that have no managed API.</summary>
[SupportedOSPlatform("windows")]
public static class Pnputil
{
    public static (int ExitCode, string Output) Run(params string[] args)
    {
        var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "pnputil.exe"))
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (string a in args) psi.ArgumentList.Add(a);     // argument list: no shell, no injection
        try
        {
            using Process p = Process.Start(psi)!;
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            p.WaitForExit();
            return (p.ExitCode, output.Trim());
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            return (-1, ex.Message);
        }
    }

    /// <summary>pnputil exit codes: 0 success, 3010 success + reboot required.</summary>
    public static bool Succeeded(int code) => code is 0 or 3010;

    internal static string ExitCodeText(int code) => string.Create(CultureInfo.InvariantCulture, $"pnputil exit code {code}");
}
