using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace PlugForge.Core;

/// <summary>
/// Integrity record for a <c>restore --backup</c> folder. The backup folder usually lives somewhere a normal user can write, so what
/// <c>restore-backup</c> later re-installs as administrator must be provably what <c>restore --backup</c> exported: a manifest lists
/// the SHA-256 of every file, and the SHA-256 of the manifest itself is written to the administrator-protected audit log. A restore
/// only proceeds when the manifest on disk still hashes to a value found in a valid audit chain and every file still matches it.
/// </summary>
internal static class BackupManifest
{
    public const string FileName = "backup-manifest.json";
    public const string AuditAction = "backup-manifest";

    /// <summary>Hashes every file under <paramref name="root"/> (except the manifest), writes the manifest, and returns the manifest's SHA-256.</summary>
    public static Result<string, WdiFailure> Write(string root, bool direct = false) => Attempt.Run<string>(() =>
    {
        var files = new JsonArray();
        foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
        {
            if (string.Equals(Path.GetRelativePath(root, f), FileName, StringComparison.OrdinalIgnoreCase)) continue;
            files.Add(new JsonObject { ["path"] = Path.GetRelativePath(root, f).Replace('\\', '/'), ["sha256"] = HashFile(f) });
        }
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes(new JsonObject { ["version"] = 1, ["files"] = files }.ToJsonString());
        if (direct) File.WriteAllBytes(Path.Combine(root, FileName), bytes);
        else if (Security.SafeWriteFile(Path.Combine(root, FileName), bytes).TryGetError(out WdiFailure? notWritten)) return notWritten;
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    });

    /// <summary>
    /// Checks <paramref name="root"/> against its manifest and the audit log. Success means the backup is authentic; a failure says why it is not
    /// (or why that could not be established).
    /// </summary>
    public static Result<WdiFailure> Verify(string root, string originalPath) => Attempt.Run(() =>
    {
        static WdiFailure Reject(string why) => new(WdiError.PolicyDenied, why);

        string manifestPath = Path.Combine(root, FileName);
        if (!File.Exists(manifestPath)) return Reject($"{FileName} is missing: only backups made by `restore --backup` on this machine can be restored");
        byte[] bytes = File.ReadAllBytes(manifestPath);
        string manifestHash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        if (!AuditLog.HasEntry(AuditAction, e => string.Equals(e?["manifestSha256"]?.GetValue<string>(), manifestHash, StringComparison.OrdinalIgnoreCase)
                                                  && string.Equals(e?["directory"]?.GetValue<string>(), originalPath, StringComparison.OrdinalIgnoreCase))
                .TryGetValue(out bool recorded, out WdiFailure? logUnreadable))
            return logUnreadable.While("the backup manifest could not be looked up in this machine's audit log");
        if (!recorded)
            return Reject("the backup manifest is not recorded in this machine's audit log (the folder was not written by this machine's `restore --backup`, or was altered, or moved)");

        if (!ReadFileHashes(bytes).TryGetValue(out Dictionary<string, string>? expected, out WdiFailure? malformed)) return malformed;

        var actual = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            string rel = Path.GetRelativePath(root, f).Replace('\\', '/');
            if (string.Equals(rel, FileName, StringComparison.OrdinalIgnoreCase)) continue;
            if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) return Reject($"'{rel}' is a link");
            actual[rel] = HashFile(f);
        }
        foreach ((string rel, string hash) in actual)
        {
            if (!expected.TryGetValue(rel, out string? want)) return Reject($"'{rel}' is not in the manifest (a file was added)");
            if (!string.Equals(want, hash, StringComparison.OrdinalIgnoreCase)) return Reject($"'{rel}' no longer matches the manifest (it was modified)");
        }
        foreach (string rel in expected.Keys)
            if (!actual.ContainsKey(rel)) return Reject($"'{rel}' is listed in the manifest but missing");
        return Result.Ok<WdiFailure>();
    });

    private static Result<Dictionary<string, string>, WdiFailure> ReadFileHashes(byte[] manifest) => Attempt.Run<Dictionary<string, string>>(() =>
    {
        var malformed = new WdiFailure(WdiError.PolicyDenied, "the backup manifest is malformed");
        if (JsonNode.Parse(manifest)?["files"] is not JsonArray files) return malformed;
        var hashes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (JsonNode? n in files)
        {
            if (n?["path"]?.GetValue<string>() is not { } path || n["sha256"]?.GetValue<string>() is not { } hash) return malformed;
            hashes[path] = hash;
        }
        return hashes;
    }).MapError(f => f with { Error = WdiError.PolicyDenied, Message = f.Cause is JsonException ? "the backup manifest is not valid JSON" : "the backup manifest is malformed" });

    private static string HashFile(string path)
    {
        using FileStream fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }
}
