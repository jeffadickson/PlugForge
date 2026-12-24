using System.Globalization;
using System.Net.Http;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace PlugForge.Core;

/// <summary>Zadig's <c>zadig_preset.cfg</c>: a device to create without it being plugged in.</summary>
public sealed record Preset(string? Description, ushort? Vid, ushort? Pid, byte? Mi, string? Guid);

/// <summary>Zadig's <c>zadig.ini</c> defaults.</summary>
public sealed record ZadigIni
{
    public bool AdvancedMode { get; init; }
    public bool ExitOnSuccess { get; init; }
    public int? LogLevel { get; init; }
    public bool ListAll { get; init; }
    public bool IncludeHubs { get; init; }
    public bool TrimWhitespaces { get; init; }
    /// <summary>0 WinUSB, 1 libusb0, 2 libusbK, 3 Custom (Zadig numbering).</summary>
    public int? DefaultDriver { get; init; }
    public bool ExtractOnly { get; init; }
    public string? DefaultDir { get; init; }
    public string? InstallCert { get; init; }

    public string? DefaultDriverName => DefaultDriver switch { 0 => "winusb", 1 => "libusb0", 2 => "libusbk", 3 => "user", _ => null };
}

/// <summary>Tolerant INI reader for Zadig's two configuration files (# and ; comments, quoted values, \\ escapes).</summary>
public static class IniFiles
{
    public static Dictionary<string, Dictionary<string, string>> Parse(string text)
    {
        var sections = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string>? current = null;
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            if (line[0] == '[' && line[^1] == ']')
            {
                string name = line[1..^1].Trim();
                if (!sections.TryGetValue(name, out current)) sections[name] = current = new(StringComparer.OrdinalIgnoreCase);
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq <= 0 || current is null) continue;
            string key = line[..eq].Trim();
            string value = line[(eq + 1)..].Trim();
            if (value.Length >= 2 && value[0] == '"' && value[^1] == '"') value = value[1..^1].Replace("\\\\", "\\");
            current[key] = value;
        }
        return sections;
    }

    private static bool Bool(Dictionary<string, string> s, string key) => s.TryGetValue(key, out string? v) && bool.TryParse(v, out bool b) && b;

    private static int? Int(Dictionary<string, string> s, string key) =>
        s.TryGetValue(key, out string? v) && int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out int i) ? i : null;

    /// <summary>A missing VID / PID / MI is null; one that is present but not a valid id is a failure (a preset must never select another interface).</summary>
    public static Result<Preset, WdiFailure> ParsePreset(string text)
    {
        var s = Parse(text).GetValueOrDefault("device") ?? new(StringComparer.OrdinalIgnoreCase);
        ushort? vid = null, pid = null;
        byte? mi = null;
        if (s.GetValueOrDefault("VID") is { Length: > 0 } v)
        {
            if (!UsbIds.ParseId(v, "VID").TryGetValue(out ushort id, out WdiFailure? bad)) return bad.While("preset");
            vid = id;
        }
        if (s.GetValueOrDefault("PID") is { Length: > 0 } p)
        {
            if (!UsbIds.ParseId(p, "PID").TryGetValue(out ushort id, out WdiFailure? bad)) return bad.While("preset");
            pid = id;
        }
        if (s.GetValueOrDefault("MI") is { Length: > 0 } m)
        {
            if (!UsbIds.ParseInterface(m).TryGetValue(out byte id, out WdiFailure? bad)) return bad.While("preset");
            mi = id;
        }
        return new Preset(s.GetValueOrDefault("Description"), vid, pid, mi, s.GetValueOrDefault("GUID"));
    }

    public static ZadigIni ParseIni(string text)
    {
        var all = Parse(text);
        var g = all.GetValueOrDefault("general") ?? new(StringComparer.OrdinalIgnoreCase);
        var d = all.GetValueOrDefault("device") ?? new(StringComparer.OrdinalIgnoreCase);
        var dr = all.GetValueOrDefault("driver") ?? new(StringComparer.OrdinalIgnoreCase);
        var sec = all.GetValueOrDefault("security") ?? new(StringComparer.OrdinalIgnoreCase);
        return new ZadigIni
        {
            AdvancedMode = Bool(g, "advanced_mode"),
            ExitOnSuccess = Bool(g, "exit_on_success"),
            LogLevel = Int(g, "log_level"),
            ListAll = Bool(d, "list_all"),
            IncludeHubs = Bool(d, "include_hubs"),
            TrimWhitespaces = Bool(d, "trim_whitespaces"),
            DefaultDriver = Int(dr, "default_driver"),
            ExtractOnly = Bool(dr, "extract_only"),
            DefaultDir = dr.GetValueOrDefault("default_dir"),
            InstallCert = sec.GetValueOrDefault("install_cert"),
        };
    }

    public static Result<Preset, WdiFailure> LoadPreset(string path) =>
        Attempt.Get($"Could not read preset '{path}'", () => File.ReadAllText(path)).Bind(ParsePreset);

    /// <summary>Loads the ini at <paramref name="path"/>, else <c>zadig.ini</c> in the current directory or beside the executable, else defaults.</summary>
    public static Result<ZadigIni, WdiFailure> LoadIni(string? path = null)
    {
        // An elevated process never reads zadig.ini from the (possibly user-writable) current directory.
        string?[] candidates = { path, Environment.GetEnvironmentVariable("PLUGFORGE_INI"), SystemInfo.IsElevated() ? null : "zadig.ini",
                                 Path.Combine(AppContext.BaseDirectory, "zadig.ini") };
        foreach (string? candidate in candidates)
        {
            if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate))
                return Attempt.Get($"Could not read '{candidate}'", () => ParseIni(File.ReadAllText(candidate)));
        }
        if (!string.IsNullOrWhiteSpace(path)) return new WdiFailure(WdiError.NotFound, $"Config file '{path}' not found");
        return new ZadigIni();
    }
}

/// <summary>Zadig's update checker, against the public libwdi GitHub releases (the release assets are named zadig-X.Y.exe).</summary>
public static partial class UpdateCheck
{
    /// <summary>Zadig version this port was derived from (examples/zadig.h: "Zadig 2.9.792").</summary>
    public const string PortedFrom = "2.9";

    public sealed record UpdateInfo(string PortedFromVersion, string? LatestZadig, string? LatestLibwdi, string? Url, string? PublishedAt, bool UpdateAvailable, string? Notes);

    [GeneratedRegex(@"zadig-(\d+(?:\.\d+)*)\.exe", RegexOptions.IgnoreCase)]
    private static partial Regex AssetRegex();

    /// <summary>Compares dotted versions numerically.</summary>
    public static bool IsNewer(string latest, string current) =>
        Version.TryParse(latest.Contains('.') ? latest : latest + ".0", out Version? a)
        && Version.TryParse(current.Contains('.') ? current : current + ".0", out Version? b) && a > b;

    public static Result<UpdateInfo, WdiFailure> Parse(string releaseJson) => Attempt.Get(() => ParseRelease(releaseJson));

    private static UpdateInfo ParseRelease(string releaseJson)
    {
        using JsonDocument doc = JsonDocument.Parse(releaseJson);
        JsonElement r = doc.RootElement;
        string? tag = r.TryGetProperty("tag_name", out JsonElement t) ? t.GetString() : null;
        string? url = r.TryGetProperty("html_url", out JsonElement u) ? u.GetString() : null;
        string? published = r.TryGetProperty("published_at", out JsonElement p) ? p.GetString() : null;
        string? body = r.TryGetProperty("body", out JsonElement b) ? b.GetString() : null;
        string? zadig = null;
        if (r.TryGetProperty("assets", out JsonElement assets))
            foreach (JsonElement a in assets.EnumerateArray())
                if (a.TryGetProperty("name", out JsonElement n) && AssetRegex().Match(n.GetString() ?? "") is { Success: true } m)
                    zadig = m.Groups[1].Value;
        return new UpdateInfo(PortedFrom, zadig, tag, url, published, zadig is not null && IsNewer(zadig, PortedFrom), body?.Length > 600 ? body[..600] + "..." : body);
    }

    /// <summary>One anonymous GET to the public GitHub API (no user data sent beyond a generic User-Agent).</summary>
    public static async Task<Result<UpdateInfo, WdiFailure>> CheckAsync(CancellationToken ct = default)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("PlugForge-update-check");
        try
        {
            string json = await http.GetStringAsync("https://api.github.com/repos/pbatard/libwdi/releases/latest", ct).ConfigureAwait(false);
            return Parse(json).MapError(f => f.While("Update check failed") with { Error = WdiError.Io });
        }
        // A timeout arrives as TaskCanceledException, which RailwayForge's Try deliberately lets through as a cancellation.
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return WdiFailure.From(ex).While("Update check failed") with { Error = WdiError.Io };
        }
    }
}
