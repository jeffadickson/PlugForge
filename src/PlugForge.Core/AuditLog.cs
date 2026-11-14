using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;

namespace PlugForge.Core;

/// <summary>
/// Tamper-evident audit trail: JSON lines, each carrying the SHA-256 of the previous line (a hash chain), written through an
/// append-only handle so unprivileged users (who may only append after <c>plugforge harden</c>) cannot rewrite history.
/// Location: <c>%ProgramData%\PlugForge\audit.jsonl</c>; <c>PLUGFORGE_AUDIT</c> overrides it except in the trusted runner.
/// </summary>
[SupportedOSPlatform("windows")]
public static class AuditLog
{
    private const uint FileAppendData = 0x0004;
    private const uint Synchronize = 0x00100000;
    private const uint OpenAlways = 4;
    private const uint ShareAll = 7;
    private const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    /// <summary>Set by the elevated runner: ignore the environment, never fall back to a per-user file.</summary>
    public static bool TrustedMode { get; set; }

    /// <summary>Identifies the runner request being served; stamped on every audit entry written while it runs.</summary>
    public static readonly AsyncLocal<string?> RequestId = new();

    /// <summary>Rotate when the file exceeds this many bytes (only possible for administrators).</summary>
    public static long MaxBytes { get; set; } = 5 * 1024 * 1024;

    public static int KeepRotated { get; set; } = 5;

    /// <summary>When true (always, outside the test suite), <see cref="HasEntry"/> only trusts an audit file that is administrator-only.</summary>
    public static bool RequireProtectedAnchor { get; set; } = true;

    public static string PrimaryPath =>
        !TrustedMode && Environment.GetEnvironmentVariable("PLUGFORGE_AUDIT") is { Length: > 0 } p ? p
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PlugForge", "audit.jsonl");

    private static string FallbackPath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PlugForge", "audit.jsonl");

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    /// <summary>
    /// Appends one entry. Returns true when it went to the primary (protected) log; false means only the per-user fallback
    /// (flagged "fallback") received it, or nothing did. Callers that perform privileged changes should treat false as fatal.
    /// </summary>
    public static bool Write(string action, string outcome, object? details, ILogger? logger = null)
    {
        using var mutex = new Mutex(false, @"Local\PlugForgeAuditLog");
        bool locked = false;
        try
        {
            try { locked = mutex.WaitOne(TimeSpan.FromSeconds(5)); }
            catch (AbandonedMutexException) { locked = true; }

            if (TryAppend(PrimaryPath, action, outcome, details, fallback: false, logger)) return true;
            if (!TrustedMode) TryAppend(FallbackPath, action, outcome, details, fallback: true, logger);
            return false;
        }
        finally
        {
            if (locked) mutex.ReleaseMutex();
        }
    }

    private static bool TryAppend(string file, string action, string outcome, object? details, bool fallback, ILogger? logger)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            string prev = LastHash(file);

            using WindowsIdentity me = WindowsIdentity.GetCurrent();
            var entry = new JsonObject
            {
                ["time"] = DateTimeOffset.Now.ToString("o"),
                ["user"] = me.Name,
                ["sid"] = me.User?.Value,
                ["machine"] = Environment.MachineName,
                ["elevated"] = SystemInfo.IsElevated(),
                ["pid"] = Environment.ProcessId,
                ["request"] = RequestId.Value,
                ["action"] = action,
                ["outcome"] = outcome,
                ["details"] = details is null ? null : JsonSerializer.SerializeToNode(details),
            };
            if (fallback) entry["fallback"] = true;
            entry["prev"] = prev;
            string body = entry.ToJsonString();
            entry["hash"] = Hash(prev, body);
            string line = entry.ToJsonString() + "\n";

            MaybeRotate(file);
            using SafeFileHandle handle = CreateFileW(file, FileAppendData | Synchronize, ShareAll, IntPtr.Zero, OpenAlways, 0x80, IntPtr.Zero);
            if (handle.IsInvalid) throw new UnauthorizedAccessException("cannot open audit log for append: " + Marshal.GetLastWin32Error());
            using var fs = new FileStream(handle, FileAccess.Write, 1);
            byte[] bytes = new UTF8Encoding(false).GetBytes(line);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush();
            logger?.LogDebug("audit: {Line}", line.TrimEnd());
            if (!fallback) MirrorToEventLog(line.TrimEnd(), outcome);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger?.LogDebug("audit log '{File}' not writable: {Message}", file, ex.Message);
            return false;
        }
    }

    private static string Hash(string prev, string body) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(prev + "|" + body))).ToLowerInvariant();

    /// <summary>The hash of the last entry (chain head), or the genesis value for a new log.</summary>
    internal static string LastHash(string file)
    {
        try
        {
            using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length == 0) return GenesisHash;
            int take = (int)Math.Min(fs.Length, 16 * 1024);
            fs.Seek(-take, SeekOrigin.End);
            var buf = new byte[take];
            int read = fs.Read(buf, 0, take);
            string[] lines = Encoding.UTF8.GetString(buf, 0, read).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            for (int i = lines.Length - 1; i >= 0; i--)
            {
                try
                {
                    if (JsonNode.Parse(lines[i]) is JsonObject o && o["hash"]?.GetValue<string>() is { } h) return h;
                }
                catch (JsonException) { /* partial first line of the window */ }
            }
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
        return GenesisHash;
    }

    private static void MaybeRotate(string file)
    {
        try
        {
            var info = new FileInfo(file);
            if (!info.Exists || info.Length < MaxBytes) return;
            for (int i = KeepRotated - 1; i >= 1; i--)
                if (File.Exists($"{file}.{i}")) File.Move($"{file}.{i}", $"{file}.{i + 1}", overwrite: true);
            File.Move(file, file + ".1", overwrite: true);     // fails (and is ignored) for non-administrators, as intended
            File.Delete($"{file}.{KeepRotated + 1}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>
    /// True when the protected audit log (current file plus rotated ones whose hash chain is intact) holds an entry with this action whose
    /// <c>details</c> satisfy <paramref name="detailsMatch"/>. Used to anchor data kept in user-writable places to something only an
    /// administrator can have written.
    /// </summary>
    public static bool HasEntry(string action, Func<JsonNode?, bool> detailsMatch)
    {
        string primary = PrimaryPath;
        // Anchoring only means something when ordinary users cannot append to the log: before `harden` a forged entry would verify too.
        if (RequireProtectedAnchor && !(File.Exists(primary) && Security.IsTrustedFile(primary))) return false;
        var files = new List<string> { primary };
        for (int i = 1; i <= KeepRotated; i++) files.Add($"{primary}.{i}");
        foreach (string file in files)
        {
            try
            {
                if (!File.Exists(file) || !Verify(file).Ok) continue;
                foreach (string line in File.ReadLines(file))
                {
                    if (string.IsNullOrWhiteSpace(line)) continue;
                    JsonNode? o = JsonNode.Parse(line);
                    if (o?["action"]?.GetValue<string>() == action && o["fallback"] is null && detailsMatch(o["details"])) return true;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidOperationException) { }
        }
        return false;
    }

    /// <summary>Verifies a log's hash chain. Returns (true, count, 0) or (false, count, firstBadLine).</summary>
    public static (bool Ok, int Count, int BadLine) Verify(string? file = null)
    {
        file ??= PrimaryPath;
        string prev = GenesisHash;
        int n = 0;
        bool first = true;
        foreach (string line in File.ReadLines(file))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            n++;
            try
            {
                var o = (JsonObject)JsonNode.Parse(line)!;
                string? hash = o["hash"]?.GetValue<string>();
                string? p = o["prev"]?.GetValue<string>();
                o.Remove("hash");
                // After rotation the first entry of this file points at the previous file's head.
                if (first) { prev = p ?? prev; first = false; }
                if (p != prev || hash != Hash(prev, o.ToJsonString())) return (false, n, n);
                prev = hash!;
            }
            catch (Exception ex) when (ex is JsonException or InvalidCastException or NullReferenceException) { return (false, n, n); }
        }
        return (true, n, 0);
    }

    /// <summary>Source name registered by <c>harden</c> in the Application log.</summary>
    public const string EventSource = "PlugForge";

    /// <summary>
    /// Mirrors each audit entry (including its chain hash) into the Windows Application event log so it can be forwarded off the
    /// machine (Windows Event Forwarding / a SIEM agent). That also anchors the hash chain externally: an administrator who rewrites
    /// the local file cannot rewrite what was already shipped. Silent no-op when the source is not registered.
    /// </summary>
    /// <summary>Event ids per outcome so forwarding rules and custom views can filter: 1001 started, 1002 succeeded/completed/accepted, 1003 failed, 1004 denied, 1005 refused, 1000 other.</summary>
    public static int EventIdFor(string outcome) => outcome switch
    {
        "started" => 1001, "succeeded" or "completed" or "accepted" => 1002, "failed" => 1003, "denied" => 1004, "refused" => 1005, _ => 1000,
    };

    private static void MirrorToEventLog(string line, string outcome)
    {
        try
        {
            if (!System.Diagnostics.EventLog.SourceExists(EventSource)) return;
            int id = EventIdFor(outcome);
            var type = id is 1003 ? System.Diagnostics.EventLogEntryType.Error : id is 1004 or 1005 ? System.Diagnostics.EventLogEntryType.Warning : System.Diagnostics.EventLogEntryType.Information;
            System.Diagnostics.EventLog.WriteEntry(EventSource, line.Length > 30000 ? line[..30000] : line, type, id);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or InvalidOperationException or UnauthorizedAccessException or IOException or System.ComponentModel.Win32Exception) { }
    }

    /// <summary>Registers the event source (administrators only; called by <c>harden</c>).</summary>
    public static bool RegisterEventSource()
    {
        try
        {
            if (!System.Diagnostics.EventLog.SourceExists(EventSource))
                System.Diagnostics.EventLog.CreateEventSource(EventSource, "Application");
            return true;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or InvalidOperationException or UnauthorizedAccessException or IOException or System.ComponentModel.Win32Exception)
        {
            return false;
        }
    }
}
