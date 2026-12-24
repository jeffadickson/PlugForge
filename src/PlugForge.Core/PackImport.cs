using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace PlugForge.Core;

/// <summary>
/// <c>pack-import</c>: turns a libusb0 / libusbK release archive that the user downloaded into a driver-pack folder, without any
/// network access of its own. The archive's SHA-256 (as published by the vendor) is mandatory and must match before a single byte is
/// extracted; extraction refuses path traversal, links, oversized archives and non-driver file types; the result is checked with
/// <c>pack-verify</c>. .zip is read with the BCL, .7z (libusbK releases) with SharpCompress, in both cases only after the hash matched.
/// </summary>
public static partial class PlugForgeOperations
{
    private sealed record PackEntry(string FullName, bool IsDirectory, long Size, bool IsLink, Func<Stream> Open);

    private const int MaxPackEntries = 5000;
    private const long MaxPackBytes = 512L * 1024 * 1024;
    private static readonly string[] PackFileTypes = [".sys", ".dll", ".exe", ".inf", ".cat", ".txt", ".md"];

    public static OperationResult ImportPack(string archive, string sha256, string outDir, ILogger? logger = null) =>
        Attempt.Operation(() => ImportPackCore(archive, sha256, outDir, logger ?? NullLogger.Instance));

    private static OperationResult ImportPackCore(string archive, string sha256, string outDir, ILogger logger)
    {
        string? staging = null;
        try
        {
            if (!GuardrailPolicy.Current.AllowDriverPacks)
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + GuardrailPolicy.Current.Because("driver packs are not allowed (set allowDriverPacks)"));
            if (archive.StartsWith('-') || outDir.StartsWith('-'))
                return OperationResult.Fail(WdiError.InvalidParam, "The archive and output folder must be paths, not options");
            if (sha256 is null || !System.Text.RegularExpressions.Regex.IsMatch(sha256, "^[0-9A-Fa-f]{64}$"))
                return OperationResult.Fail(WdiError.InvalidParam, "--sha256 must be the archive's 64-hex-digit SHA-256 as published by the vendor (it is mandatory)");
            if (Security.ValidateInputPath(archive, "driver pack archive").TryGetError(out WdiFailure? badArchive)) return badArchive;
            if (!File.Exists(archive)) return OperationResult.Fail(WdiError.NotFound, $"Archive not found: {archive}");
            if (!archive.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) && !archive.EndsWith(".7z", StringComparison.OrdinalIgnoreCase))
                return OperationResult.Fail(WdiError.InvalidParam, "Only .zip and .7z archives can be imported; extract other formats yourself and run `pack-verify` on the folder");

            string outFull = Path.GetFullPath(outDir);
            if (Security.ValidateOutputDirectory(outFull).TryGetError(out WdiFailure? badOutput)) return badOutput;
            if (Directory.Exists(outFull) && Directory.EnumerateFileSystemEntries(outFull).Any())
                return OperationResult.Fail(WdiError.InvalidParam, $"The output folder must be empty or not exist yet: {outFull}");

            // 1. Hash the archive BEFORE reading anything out of it.
            string actual;
            using (FileStream s = File.OpenRead(archive)) actual = Convert.ToHexString(SHA256.HashData(s));
            if (!string.Equals(actual, sha256, StringComparison.OrdinalIgnoreCase))
                return OperationResult.Fail(WdiError.PolicyDenied, $"Archive SHA-256 mismatch: expected {sha256.ToLowerInvariant()}, the file is {actual.ToLowerInvariant()}. Nothing was extracted.");

            // 2. Extract into a private temp folder, entry by entry, with every entry's destination re-checked.
            // Elevated: stage where only administrators can write, so nothing can be swapped between the hash check and the copy.
            if (!SystemInfo.IsElevated()) staging = Path.Combine(Path.GetTempPath(), "PlugForge", "pack-" + Guid.NewGuid().ToString("N"));
            else if (!Security.CreateAdminStagingDirectory().TryGetValue(out staging, out WdiFailure? noStage)) return noStage;
            Directory.CreateDirectory(staging);
            string stagingFull = Path.GetFullPath(staging) + Path.DirectorySeparatorChar;
            int extracted = 0, skipped = 0;
            long total = 0;
            IDisposable? holder = null;
            List<PackEntry> entries;
            if (archive.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                ZipArchive zip = ZipFile.OpenRead(archive);
                holder = zip;
                entries = zip.Entries.Select(e => new PackEntry(e.FullName, e.FullName.EndsWith('/') || e.Name.Length == 0, e.Length,
                    ((e.ExternalAttributes >> 16) & 0xF000) == 0xA000, e.Open)).ToList();
            }
            else
            {
                // .7z (what libusbK releases ship as), read in-process by SharpCompress only AFTER the SHA-256 above matched.
                var sevenZip = SharpCompress.Archives.SevenZip.SevenZipArchive.OpenArchive(archive);
                holder = sevenZip;
                entries = sevenZip.Entries.Select(e => new PackEntry(e.Key ?? "", e.IsDirectory, e.Size, false, e.OpenEntryStream)).ToList();
            }
            using (holder)
            {
                if (entries.Count > MaxPackEntries)
                    return OperationResult.Fail(WdiError.InvalidParam, $"The archive has {entries.Count} entries (limit {MaxPackEntries})");
                foreach (PackEntry entry in entries)
                {
                    if (entry.IsDirectory || entry.FullName.Length == 0) continue;
                    string dest = Path.GetFullPath(Path.Combine(staging, entry.FullName));
                    if (!dest.StartsWith(stagingFull, StringComparison.OrdinalIgnoreCase))
                        return OperationResult.Fail(WdiError.PolicyDenied, $"Archive entry '{entry.FullName}' tries to leave the extraction folder; nothing was imported");
                    if (entry.FullName.Contains(':') || entry.IsLink) { skipped++; continue; }                // alternate stream or symlink entry
                    if (!PackFileTypes.Contains(Path.GetExtension(entry.FullName).ToLowerInvariant())) { skipped++; continue; }
                    total += entry.Size;
                    if (total > MaxPackBytes) return OperationResult.Fail(WdiError.InvalidParam, $"The archive expands to more than {MaxPackBytes / (1024 * 1024)} MB");
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    using Stream src = entry.Open();
                    using FileStream dst = new(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    src.CopyTo(dst);
                    extracted++;
                }
            }
            // 3. Find the folder that holds the architecture sub-folders (the archive usually nests it: bin\amd64\...).
            string arch = SystemInfo.NativeArchFolder();
            string? packRoot = Directory.EnumerateDirectories(staging, arch, SearchOption.AllDirectories)
                .Select(d => Path.GetDirectoryName(d)!).OrderBy(d => d.Length).FirstOrDefault();
            if (packRoot is null)
                return OperationResult.Fail(WdiError.NotFound, $"No '{arch}' folder in the archive: it does not look like a libusb0/libusbK binary release for this machine");

            // 4. Copy the pack out with the link-safe copier, then verify the result exactly like pack-verify.
            if (Security.SafeCopyDirectory(packRoot, outFull).TryGetError(out WdiFailure? notCopied)) return notCopied;
            OperationResult verdict = VerifyPack(outFull);
            string pinNote = GuardrailPolicy.Current.PinnedPackHashes.Length > 0
                ? " The policy pins pack hashes: installs only accept binaries whose SHA-256 is pinned (compare with the hashes below)."
                : "";
            return verdict.Success
                ? OperationResult.Ok($"Imported {extracted} file(s) into {outFull} ({skipped} skipped as non-driver content); archive hash verified.{pinNote}", new { directory = outFull, extracted, skipped, archiveSha256 = actual.ToLowerInvariant(), verify = verdict.Data })
                : OperationResult.Fail(verdict.Error, $"Imported into {outFull}, but the pack is not usable: {verdict.Message}", new { directory = outFull, archiveSha256 = actual.ToLowerInvariant(), verify = verdict.Data });
        }
        finally
        {
            if (staging is not null) Attempt.RemoveTemporaryDirectory(staging, logger);
        }
    }
}
