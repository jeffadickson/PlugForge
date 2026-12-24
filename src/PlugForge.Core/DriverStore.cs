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

/// <summary>The packages that could be read, plus one entry per package that could not (or not completely), so a partial list always says so.</summary>
public sealed record DriverStoreListing(IReadOnlyList<DriverPackage> Packages, IReadOnlyList<WdiFailure> Problems);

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
    public static Result<DriverStoreListing, WdiFailure> List(string? classFilter = null, string? providerFilter = null,
        IReadOnlyList<UsbDevice>? devices = null, string? infDirectory = null)
    {
        string dir = infDirectory ?? InfDirectory;
        if (!PublishedNames(dir).TryGetValue(out IReadOnlyList<string>? names, out WdiFailure? notListed)) return notListed;

        var result = new List<DriverPackage>();
        var problems = new List<WdiFailure>();
        foreach (string name in names)
        {
            if (!Read(dir, name, devices, problems).TryGetValue(out DriverPackage? p, out WdiFailure? unreadable)) { problems.Add(unreadable); continue; }
            if (classFilter is not null && !string.Equals(p.ClassName, classFilter, StringComparison.OrdinalIgnoreCase)) continue;
            if (providerFilter is not null && p.Provider?.Contains(providerFilter, StringComparison.OrdinalIgnoreCase) != true) continue;
            result.Add(p);
        }
        return new DriverStoreListing(
            result.OrderBy(p => p.PublishedName.Length).ThenBy(p => p.PublishedName, StringComparer.OrdinalIgnoreCase).ToList(), problems);
    }

    /// <summary>The names of every published package, whether or not its INF can be read.</summary>
    public static Result<IReadOnlyList<string>, WdiFailure> PublishedNames(string? infDirectory = null)
    {
        string dir = infDirectory ?? InfDirectory;
        return Attempt.Get<IReadOnlyList<string>>($"cannot list the driver packages in '{dir}'", () => Directory.Exists(dir)
            ? Directory.EnumerateFiles(dir, "oem*.inf").Select(f => Path.GetFileName(f)).Where(IsValidPublishedName).ToList()
            : []);
    }

    private static Result<DriverPackage, WdiFailure> Read(string dir, string name, IReadOnlyList<UsbDevice>? devices, List<WdiFailure> problems)
    {
        if (!Attempt.Get($"{name} cannot be read", () => ParseInf(ReadInfText(Path.Combine(dir, name)))).TryGetValue(out InfInfo? info, out WdiFailure? unreadable))
            return unreadable;
        string[] users = devices is null ? [] : devices
            .Where(d => string.Equals(d.DriverInfPath, name, StringComparison.OrdinalIgnoreCase))
            .Select(d => $"{d.VidPid} {d.Description}").ToArray();
        bool ours = info.GeneratedByUs;
        if (!ours && info.LooksLikeOurs && !CatalogSignedByUs(name).TryGetValue(out ours, out WdiFailure? unproven))
            problems.Add(unproven.While($"{name} is treated as another vendor's package because its catalog could not be checked"));
        return new DriverPackage(name, info.Provider, info.ClassName, info.Date, info.Version, info.Catalog, users) { MatchIds = info.MatchIds, GeneratedByUs = ours };
    }

    /// <summary>Parses one published package. A package that does not exist is a <see cref="WdiError.NotFound"/> failure.</summary>
    public static Result<DriverPackage, WdiFailure> Get(string publishedName, IReadOnlyList<UsbDevice>? devices = null, string? infDirectory = null)
    {
        string dir = infDirectory ?? InfDirectory;
        if (!IsValidPublishedName(publishedName) || !File.Exists(Path.Combine(dir, publishedName)))
            return new WdiFailure(WdiError.NotFound, $"{publishedName} is not in the driver store");
        var problems = new List<WdiFailure>();
        // A package that cannot be proven ours is refused by the policy as somebody else's; say why instead of leaving that a riddle.
        return Read(dir, publishedName, devices, problems).Bind(p => problems.Count == 0 ? Result.Ok<DriverPackage, WdiFailure>(p) : problems[0]);
    }

    /// <summary>True for packages PlugForge / libwdi generated (recognised from the INF content), the only ones removable by default.</summary>
    public static bool IsOwnPackage(DriverPackage package) => package.GeneratedByUs;

    /// <summary>
    /// True when the package's catalog in the system catalog store is signed by one of OUR self-signed certificates (they carry the
    /// "Created by PlugForge / libwdi" marker). This turns the template heuristic into proof: an INF produced by another libwdi-style
    /// tool is not ours unless our certificate signed it.
    /// </summary>
    public static Result<bool, WdiFailure> CatalogSignedByUs(string publishedName)
    {
        string cat = Path.Combine(Environment.SystemDirectory, "CatRoot", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}", Path.ChangeExtension(publishedName, ".cat"));
        if (!File.Exists(cat)) return false;
        if (!Attempt.Get(() => File.ReadAllBytes(cat)).TryGetValue(out byte[]? bytes, out WdiFailure? unreadable)) return unreadable;
        return Attempt.Get(() =>
        {
            // The catalog is a PKCS#7 signed message: verify its signature mathematically (not just read the embedded certificate), then
            // require the signer to be one of ours. This is proof against tampering and against other tools; it is not a defence against
            // an attacker who can mint a certificate with our public marker, who gains nothing here beyond removal eligibility.
            var cms = new System.Security.Cryptography.Pkcs.SignedCms();
            cms.Decode(bytes);
            cms.CheckSignature(verifySignatureOnly: true);
            return cms.SignerInfos.Count > 0 && cms.SignerInfos[0].Certificate is { } signer && Pki.SelfSigner.IsOurCertificate(signer);
        }).OrElse(f => f.Cause is System.Security.Cryptography.CryptographicException
            ? Result.Ok<bool, WdiFailure>(false)       // not a valid signature is an answer: not signed by us
            : f);
    }

    /// <summary>True when any of the package's hardware ids names this device (a <c>&amp;REV_xxxx</c> suffix is ignored on both sides).</summary>
    public static bool MatchesHardwareId(IEnumerable<string> packageIds, string hardwareId)
    {
        static string Strip(string id) => System.Text.RegularExpressions.Regex.Replace(id, "&REV_[0-9A-Fa-f]{4}", "", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        string target = Strip(hardwareId);
        return packageIds.Any(i => string.Equals(Strip(i), target, StringComparison.OrdinalIgnoreCase));
    }

    // A culture without an ANSI code page (Unicode-only locales) falls back to Latin-1: only the display strings of non-ASCII INFs depend on it.
    private static Encoding AnsiEncoding() => Attempt.Get(() =>
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        return Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.ANSICodePage);
    }).Recover(Encoding.Latin1);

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
    /// <summary>Exit code for "done, and a reboot is required".</summary>
    public const int RebootRequired = 3010;

    /// <summary>
    /// Runs pnputil. Exit codes 0 and 3010 (reboot required) are success; every other one is a failure that carries the code and what pnputil said,
    /// so no caller can mistake "it ran" for "it worked".
    /// </summary>
    public static Result<ProcessOutput, WdiFailure> Run(params string[] args) =>
        ProcessRunner.Run(Path.Combine(Environment.SystemDirectory, "pnputil.exe"), args).Bind(Judge);

    internal static Result<ProcessOutput, WdiFailure> Judge(ProcessOutput p) => p.ExitCode is 0 or RebootRequired
        ? p
        : new WdiFailure(p.ExitCode == 5 ? WdiError.NeedsAdmin : WdiError.Other,
            string.Create(CultureInfo.InvariantCulture, $"pnputil exit code {p.ExitCode}: {p.Output}")) { ExitCode = p.ExitCode };
}
