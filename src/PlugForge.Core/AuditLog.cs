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

/// <summary>Where an audit entry went.</summary>
public enum AuditSink
{
    /// <summary>The primary, machine-wide log.</summary>
    Primary,
    /// <summary>Only the per-user journal (the entry is flagged "fallback"): the primary log is not writable for this user.</summary>
    Fallback,
}

/// <summary>Result of checking a log's hash chain: <paramref name="BadLine"/> is the first entry that breaks it (0 when intact).</summary>
public readonly record struct AuditCheck(bool Ok, int Count, int BadLine);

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
    /// Appends an entry that MUST be in the primary (protected) log: anything less is a failure. Used before privileged changes, and to anchor backups.
    /// </summary>
    public static Result<WdiFailure> Record(string action, string outcome, object? details, ILogger? logger = null) =>
        Write(action, outcome, details, logger).Bind(sink => Result.FromCondition(sink == AuditSink.Primary,
            new WdiFailure(WdiError.Access, $"the audit log '{PrimaryPath}' is not writable; the entry went to the per-user journal only")));

    /// <summary>
    /// Appends an entry about something that has already been decided or done (a refusal, an outcome): failing to record it cannot change that,
    /// so the failure is reported in the log instead of failing the operation.
    /// </summary>
    public static void Note(string action, string outcome, object? details, ILogger? logger = null) =>
        Write(action, outcome, details, logger).Match(_ => Result.Ok<WdiFailure>(), f => f.While($"audit entry '{action} {outcome}' was not recorded")).Tolerate(logger);

    /// <summary>Appends one entry and says which log received it; a failure means no log did.</summary>
    public static Result<AuditSink, WdiFailure> Write(string action, string outcome, object? details, ILogger? logger = null)
    {
        using var mutex = new Mutex(false, @"Local\PlugForgeAuditLog");
        bool locked = false;
        try
        {
            try { locked = mutex.WaitOne(TimeSpan.FromSeconds(5)); }
            catch (AbandonedMutexException) { locked = true; }     // the previous owner died; the mutex is ours now
            if (!locked) logger?.LogWarning("another process held the audit log for 5 seconds; writing without the lock");

            if (!Append(PrimaryPath, action, outcome, details, fallback: false, logger).TryGetError(out WdiFailure? primary)) return AuditSink.Primary;
            if (TrustedMode) return primary;
            logger?.LogDebug("{Message}", primary.Message);        // expected for an ordinary user on a hardened machine
            if (!Append(FallbackPath, action, outcome, details, fallback: true, logger).TryGetError(out WdiFailure? journal)) return AuditSink.Fallback;
            return primary with { Message = $"{primary.Message}; {journal.Message}" };
        }
        finally
        {
            if (locked) mutex.ReleaseMutex();
        }
    }

    private static Result<WdiFailure> Append(string file, string action, string outcome, object? details, bool fallback, ILogger? logger) =>
        Attempt.Do($"audit log '{file}' is not writable", () =>
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            string prev = LastHash(file, logger);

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

            Rotate(file).Tolerate(logger, LogLevel.Debug);         // only administrators can rotate, as intended; the entry still goes in
            using SafeFileHandle handle = CreateFileW(file, FileAppendData | Synchronize, ShareAll, IntPtr.Zero, OpenAlways, 0x80, IntPtr.Zero);
            if (handle.IsInvalid) Marshal.ThrowExceptionForHR(Marshal.GetHRForLastWin32Error());   // becomes this method's failure
            using var fs = new FileStream(handle, FileAccess.Write, 1);
            byte[] bytes = new UTF8Encoding(false).GetBytes(line);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush();
            logger?.LogDebug("audit: {Line}", line.TrimEnd());
            if (!fallback) MirrorToEventLog(line.TrimEnd(), outcome, logger);
        });

    private static string Hash(string prev, string body) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(prev + "|" + body))).ToLowerInvariant();

    /// <summary>The hash of the last entry (chain head), or the genesis value for a new log.</summary>
    internal static string LastHash(string file, ILogger? logger = null)
    {
        if (!File.Exists(file)) return GenesisHash;
        using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (fs.Length == 0) return GenesisHash;
        // The window normally holds several entries; it grows until it holds the last one whole.
        for (long window = 16 * 1024; ; window *= 4)
        {
            int take = (int)Math.Min(fs.Length, window);
            fs.Seek(-take, SeekOrigin.End);
            var buf = new byte[take];
            int read = fs.ReadAtLeast(buf, take, throwOnEndOfStream: false);
            string[] lines = Encoding.UTF8.GetString(buf, 0, read).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            for (int i = lines.Length - 1; i >= 0; i--)
                if (ParseEntry(lines[i]).TryGetOk(out AuditEntry entry)) return entry.Hash;    // the window's first line may be cut off
            if (take >= fs.Length || window > int.MaxValue / 8) break;
        }
        logger?.LogWarning("audit log '{File}' holds no readable entry; a new hash chain starts here (`audit-verify` will report the break)", file);
        return GenesisHash;
    }

    private readonly record struct AuditEntry(string Hash, string? Prev, string Body, string? Action, JsonNode? Details, bool IsFallback);

    /// <summary>One line of the log. Anything that is not a complete entry (cut off, edited, not JSON) is a failure.</summary>
    private static Result<AuditEntry, WdiFailure> ParseEntry(string line) => Attempt.Run<AuditEntry>(() =>
    {
        if (JsonNode.Parse(line) is not JsonObject o || o["hash"]?.GetValue<string>() is not { } hash)
            return new WdiFailure(WdiError.InvalidParam, "not an audit entry");
        string? prev = o["prev"]?.GetValue<string>();
        o.Remove("hash");
        return new AuditEntry(hash, prev, o.ToJsonString(), o["action"]?.GetValue<string>(), o["details"], o["fallback"] is not null);
    });

    private static Result<WdiFailure> Rotate(string file) => Attempt.Do($"audit log '{file}' was not rotated", () =>
    {
        var info = new FileInfo(file);
        if (!info.Exists || info.Length < MaxBytes) return;
        for (int i = KeepRotated - 1; i >= 1; i--)
            if (File.Exists($"{file}.{i}")) File.Move($"{file}.{i}", $"{file}.{i + 1}", overwrite: true);
        File.Move(file, file + ".1", overwrite: true);
        File.Delete($"{file}.{KeepRotated + 1}");
    });

    /// <summary>
    /// True when the protected audit log (current file plus rotated ones whose hash chain is intact) holds an entry with this action whose
    /// <c>details</c> satisfy <paramref name="detailsMatch"/>. Used to anchor data kept in user-writable places to something only an
    /// administrator can have written. A log that could not be read is a failure, so "not recorded" always means the logs were really checked.
    /// </summary>
    public static Result<bool, WdiFailure> HasEntry(string action, Func<JsonNode?, bool> detailsMatch)
    {
        string primary = PrimaryPath;
        // Anchoring only means something when ordinary users cannot append to the log: before `harden` a forged entry would verify too.
        if (RequireProtectedAnchor && !(File.Exists(primary) && Security.IsTrustedFile(primary))) return false;
        var files = new List<string> { primary };
        for (int i = 1; i <= KeepRotated; i++) files.Add($"{primary}.{i}");
        WdiFailure? unchecked_ = null;
        foreach (string file in files.Where(File.Exists))
        {
            if (Contains(file).TryGetValue(out bool found, out WdiFailure? f))
            {
                if (found) return true;
            }
            else unchecked_ ??= f;
        }
        return unchecked_ is null ? false : unchecked_;

        Result<bool, WdiFailure> Contains(string file) => Attempt.Run<bool>(() =>
        {
            if (!Verify(file).TryGetValue(out AuditCheck check, out WdiFailure? unreadable)) return unreadable;
            if (!check.Ok) return new WdiFailure(WdiError.Io, $"the hash chain of audit log '{file}' is broken at entry {check.BadLine}");
            foreach (string line in File.ReadLines(file).Where(l => !string.IsNullOrWhiteSpace(l)))
                if (ParseEntry(line).TryGetOk(out AuditEntry e) && e.Action == action && !e.IsFallback && detailsMatch(e.Details)) return true;
            return false;
        });
    }

    /// <summary>
    /// Verifies a log's hash chain: (true, count, 0) or (false, count, firstBadLine). A broken chain is an answer; a log that cannot be read is a failure.
    /// </summary>
    public static Result<AuditCheck, WdiFailure> Verify(string? file = null)
    {
        string path = file ?? PrimaryPath;
        return Attempt.Get($"cannot read audit log '{path}'", () =>
        {
            string prev = GenesisHash;
            int n = 0;
            foreach (string line in File.ReadLines(path))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                n++;
                if (!ParseEntry(line).TryGetOk(out AuditEntry e)) return new AuditCheck(false, n, n);
                // After rotation the first entry of this file points at the previous file's head.
                if (n == 1) prev = e.Prev ?? prev;
                if (e.Prev != prev || e.Hash != Hash(prev, e.Body)) return new AuditCheck(false, n, n);
                prev = e.Hash;
            }
            return new AuditCheck(true, n, 0);
        });
    }

    /// <summary>Source name registered by <c>harden</c> in the Application log.</summary>
    public const string EventSource = "PlugForge";

    /// <summary>
    /// Mirrors each audit entry (including its chain hash) into the Windows Application event log so it can be forwarded off the
    /// machine (Windows Event Forwarding / a SIEM agent). That also anchors the hash chain externally: an administrator who rewrites
    /// the local file cannot rewrite what was already shipped. Does nothing when the source is not registered.
    /// </summary>
    private static void MirrorToEventLog(string line, string outcome, ILogger? logger)
    {
        // An ordinary user may not even ask whether an unregistered source exists (it means searching the Security log): that is "not registered".
        if (!Attempt.Get(() => System.Diagnostics.EventLog.SourceExists(EventSource)).OrFallback(false, logger, LogLevel.Debug)) return;
        int id = EventIdFor(outcome);
        var type = id is 1003 ? System.Diagnostics.EventLogEntryType.Error : id is 1004 or 1005 ? System.Diagnostics.EventLogEntryType.Warning : System.Diagnostics.EventLogEntryType.Information;
        Attempt.Do("audit entry was not mirrored to the Application event log", () =>
            System.Diagnostics.EventLog.WriteEntry(EventSource, line.Length > 30000 ? line[..30000] : line, type, id)).Tolerate(logger);
    }

    /// <summary>Event ids per outcome so forwarding rules and custom views can filter: 1001 started, 1002 succeeded/completed/accepted, 1003 failed, 1004 denied, 1005 refused, 1000 other.</summary>
    public static int EventIdFor(string outcome) => outcome switch
    {
        "started" => 1001, "succeeded" or "completed" or "accepted" => 1002, "failed" => 1003, "denied" => 1004, "refused" => 1005, _ => 1000,
    };

    /// <summary>Registers the event source (administrators only; called by <c>harden</c>).</summary>
    public static Result<WdiFailure> RegisterEventSource() => Attempt.Do($"the event log source '{EventSource}' could not be registered", () =>
    {
        if (!System.Diagnostics.EventLog.SourceExists(EventSource))
            System.Diagnostics.EventLog.CreateEventSource(EventSource, "Application");
    });
}
