using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace PlugForge.Core;

/// <summary>
/// Trust-boundary helpers: who may write a file, whether a path is safe to write as an administrator, and strict validation
/// of values that end up inside INF files, certificate subjects and command lines.
/// </summary>
[SupportedOSPlatform("windows")]
public static partial class Security
{
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier LocalSystem = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Users = new(WellKnownSidType.BuiltinUsersSid, null);
    private static readonly SecurityIdentifier AuthenticatedUsers = new(WellKnownSidType.AuthenticatedUserSid, null);
    private static readonly SecurityIdentifier Everyone = new(WellKnownSidType.WorldSid, null);
    private static readonly SecurityIdentifier CreatorOwner = new(WellKnownSidType.CreatorOwnerSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private const FileSystemRights WriteLike =
        FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteExtendedAttributes |
        FileSystemRights.WriteAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    // ---- ACL inspection -----------------------------------------------------------------------------------------------
    /// <summary>True when only SYSTEM / Administrators / TrustedInstaller own and can modify the file or directory.</summary>
    public static bool IsAdminOnlyWritable(string path)
    {
        try
        {
            FileSystemSecurity acl = Directory.Exists(path)
                ? new DirectoryInfo(path).GetAccessControl()
                : new FileInfo(path).GetAccessControl();

            if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner
                || !(owner == Admins || owner == LocalSystem || owner == TrustedInstaller))
                return false;

            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow || (rule.FileSystemRights & WriteLike) == 0) continue;
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;   // inherit-only ACEs do not apply to this object itself
                var sid = (SecurityIdentifier)rule.IdentityReference;
                if (sid == Admins || sid == LocalSystem || sid == TrustedInstaller || sid == CreatorOwner) continue;
                return false;     // any other principal (Users, Authenticated Users, Everyone, a specific account...) can write
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or PlatformNotSupportedException)
        {
            return false;         // cannot prove it is safe => not safe
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle handle, System.Text.StringBuilder buffer, uint length, uint flags);

    /// <summary>The real path behind a handle (links and junctions resolved), without the <c>\\?\</c> prefix.</summary>
    internal static Result<string, WdiFailure> FinalPath(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
    {
        var sb = new System.Text.StringBuilder(1024);
        uint n = GetFinalPathNameByHandleW(handle, sb, (uint)sb.Capacity, 0);
        if (n == 0 || n >= sb.Capacity) return new WdiFailure(WdiError.Io, "Cannot resolve the real path of a file handle");
        string p = sb.ToString();
        return p.StartsWith(@"\\?\", StringComparison.Ordinal) ? p[4..] : p;
    }

    /// <summary>The real path of a directory after following every link on the way.</summary>
    internal static Result<string, WdiFailure> FinalDirectoryPath(string directory)
    {
        using var h = CreateFileW(directory, 0, 7, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0x02000000 /* BACKUP_SEMANTICS */, IntPtr.Zero);
        if (h.IsInvalid) return new WdiFailure(WdiError.Io, $"Cannot open directory '{directory}'");
        return FinalPath(h);
    }

    private static bool InsideOrSame(string path, string root) =>
        string.Equals(path.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
        || (path.TrimEnd('\\') + "\\").StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase);

    /// <summary>Fails with <paramref name="otherwise"/> unless the real path behind <paramref name="handle"/> is inside <paramref name="containerFinal"/>.</summary>
    private static Result<WdiFailure> RequireInside(Microsoft.Win32.SafeHandles.SafeFileHandle handle, string containerFinal, string otherwise)
    {
        if (!FinalPath(handle).TryGetValue(out string? real, out WdiFailure? unresolved)) return unresolved;
        return Result.FromCondition(InsideOrSame(real, containerFinal), new WdiFailure(WdiError.PolicyDenied, otherwise));
    }

    /// <summary>As <see cref="RequireInside"/> for a directory given by path.</summary>
    private static Result<WdiFailure> RequireDirectoryInside(string directory, string rootFinal, string otherwise)
    {
        if (!FinalDirectoryPath(directory).TryGetValue(out string? real, out WdiFailure? unresolved)) return unresolved;
        return Result.FromCondition(InsideOrSame(real, rootFinal), new WdiFailure(WdiError.PolicyDenied, otherwise));
    }

    private static readonly string[] CopyableExtensions = [".inf", ".cat", ".sys", ".dll", ".exe"];


    [System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle handle, int infoClass, ref int info, uint size);

    /// <summary>
    /// Deletes the directory entry <paramref name="target"/> itself, never what a link at that name points to, and only after the SAME handle
    /// that will delete it has been verified: it is opened once (DELETE, FILE_FLAG_OPEN_REPARSE_POINT), its real path must be inside
    /// <paramref name="containerFinal"/> (so a swapped-in parent junction is caught, not only a swapped leaf), and then deletion is requested on
    /// that handle (FileDispositionInfo). There is no window between the check and the delete.
    /// </summary>
    private static Result<WdiFailure> DeleteEntryNoFollow(string target, string containerFinal)
    {
        using var h = CreateFileW(target, 0x00010000 /* DELETE */ | 0x80 /* FILE_READ_ATTRIBUTES */, 7, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0x00200000 /* OPEN_REPARSE_POINT */, IntPtr.Zero);
        if (h.IsInvalid) return new WdiFailure(WdiError.Access, $"Could not replace '{target}'");
        if (RequireInside(h, containerFinal, $"'{target}' resolves outside its folder; replace aborted").TryGetError(out WdiFailure? outside)) return outside;
        return Result.FromCondition(DeleteOnClose(h), new WdiFailure(WdiError.Access, $"Could not replace '{target}'"));
    }

    /// <summary>Requests deletion of the file behind <paramref name="handle"/> (which must have DELETE access) when it is closed. False when Windows refused.</summary>
    private static bool DeleteOnClose(Microsoft.Win32.SafeHandles.SafeFileHandle handle)
    {
        int deleteFile = 1;
        return SetFileInformationByHandle(handle, 4 /* FileDispositionInfo */, ref deleteFile, sizeof(int));
    }

    /// <summary>
    /// Creates a NEW file at <paramref name="target"/> (never opening an existing one or following a planted link) and verifies, on the very handle
    /// that will receive the data, that its real path is inside <paramref name="containerFinal"/>. If it is not, the file is deleted through that
    /// same handle, so there is no path-based cleanup that a swapped directory could redirect. An existing entry is replaced only after its own real
    /// path is confirmed inside and it was removed with <see cref="DeleteEntryNoFollow"/>.
    /// </summary>
    private static Result<FileStream, WdiFailure> CreateVerifiedFile(string target, string containerFinal, string what)
    {
        string outsideMessage = $"'{target}' resolves outside its folder; {what} aborted";
        for (int attempt = 0; attempt < 2; attempt++)
        {
            // GENERIC_WRITE | DELETE, no sharing, CREATE_NEW, FILE_ATTRIBUTE_NORMAL
            Microsoft.Win32.SafeHandles.SafeFileHandle h = CreateFileW(target, 0x40000000 | 0x00010000, 0, IntPtr.Zero, 1, 0x80, IntPtr.Zero);
            if (!h.IsInvalid)
            {
                if (RequireInside(h, containerFinal, outsideMessage).TryGetError(out WdiFailure? outside))
                {
                    bool removed = DeleteOnClose(h);
                    h.Dispose();
                    return removed ? outside : outside with { Message = outside.Message + "; the empty file it created there could not be removed" };
                }
                return new FileStream(h, FileAccess.Write, 4096);
            }
            int error = System.Runtime.InteropServices.Marshal.GetLastWin32Error();
            h.Dispose();
            if (attempt == 0 && error is 80 or 183)      // ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS
            {
                using (var existing = CreateFileW(target, 0, 7, IntPtr.Zero, 3, 0x00200000, IntPtr.Zero))
                {
                    if (existing.IsInvalid) return new WdiFailure(WdiError.PolicyDenied, outsideMessage);
                    if (RequireInside(existing, containerFinal, outsideMessage).TryGetError(out WdiFailure? planted)) return planted;
                }
                if (DeleteEntryNoFollow(target, containerFinal).TryGetError(out WdiFailure? kept)) return kept;
                continue;
            }
            return new WdiFailure(WdiError.Access, $"Could not create '{target}' (error {error})");
        }
        return new WdiFailure(WdiError.Access, $"Could not create '{target}'");
    }

    /// <summary>
    /// Creates <paramref name="dir"/> one level at a time below an already verified root: before each level is created, its parent's real path
    /// must still be inside <paramref name="rootFinal"/>, so a swapped-in junction never receives a new directory.
    /// </summary>
    private static Result<WdiFailure> CreateDirectoriesInside(string root, string rootFinal, string dir)
    {
        string current = root;
        foreach (string segment in Path.GetRelativePath(root, dir).Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == ".") continue;
            string next = Path.Combine(current, segment);
            if (!Directory.Exists(next))
            {
                if (RequireDirectoryInside(current, rootFinal, $"'{current}' resolves outside the output folder (a link was planted); aborted").TryGetError(out WdiFailure? outside))
                    return outside;
                if (Attempt.Do(() => Directory.CreateDirectory(next)).TryGetError(out WdiFailure? failed)) return failed;
            }
            current = next;
        }
        return Result.Ok<WdiFailure>();
    }

    /// <summary>
    /// Copies a finished driver package into a (possibly user-writable) folder from an elevated process without being steered by a
    /// junction or symlink that an unprivileged user planted or swapped in after validation: only package file types are copied; every
    /// directory is re-resolved to its real path right before use and must still be inside the destination; files are created with
    /// <c>CreateNew</c> (an existing file is replaced only after its real path is confirmed inside the destination), and the real path of
    /// each new file is checked again before any content is written.
    /// </summary>
    public static Result<WdiFailure> SafeCopyDirectory(string source, string destination, bool anyFileType = false) => Attempt.Run(() =>
    {
        if (!Canonicalize(destination, "output path").TryGetValue(out string? root, out WdiFailure? badPath)) return badPath;
        if (RequireNoLinks(root, "The output path").TryGetError(out WdiFailure? link)) return link;   // before anything is created
        Directory.CreateDirectory(root);
        if (!FinalDirectoryPath(root).TryGetValue(out string? rootFinal, out WdiFailure? unresolved)) return unresolved;
        // The REAL root must still satisfy the rules (a junction swapped in after validation is caught here).
        if (CheckRootRules(rootFinal).TryGetError(out WdiFailure? refused)) return refused;

        foreach (string file in Directory.EnumerateFiles(source, "*", SearchOption.AllDirectories))
        {
            if (!anyFileType && !CopyableExtensions.Contains(Path.GetExtension(file).ToLowerInvariant())) continue;
            if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) continue;

            string target = Path.Combine(root, Path.GetRelativePath(source, file));
            string dir = Path.GetDirectoryName(target)!;
            if (CreateDirectoriesInside(root, rootFinal, dir).TryGetError(out WdiFailure? noDirectory)) return noDirectory;
            if (RequireDirectoryInside(dir, rootFinal, $"'{dir}' resolves outside the output folder (a link was planted); copy aborted").TryGetError(out WdiFailure? outside))
                return outside;

            if (!CreateVerifiedFile(target, rootFinal, "copy").TryGetValue(out FileStream? created, out WdiFailure? notCreated)) return notCreated;
            using FileStream fs = created;
            using FileStream src = File.OpenRead(file);
            src.CopyTo(fs);
        }
        return Result.Ok<WdiFailure>();
    });

    /// <summary>
    /// Creates a per-run staging directory under <c>%ProgramData%\PlugForge\staging</c> that only SYSTEM and Administrators can
    /// enter (the ACL is applied at creation, so there is no window in which a user could plant files).
    /// </summary>
    public static Result<string, WdiFailure> CreateAdminStagingDirectory() => Attempt.Run<string>(() =>
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PlugForge", "staging");
        DirectorySecurity Protected()
        {
            var sec = new DirectorySecurity();
            sec.SetOwner(Admins);
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            sec.AddAccessRule(new FileSystemAccessRule(LocalSystem, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            sec.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            return sec;
        }
        // Never trust a pre-existing folder: %ProgramData%\PlugForge may have been created by an unprivileged process before `harden`, and
        // a user who can rename entries in the parent could swap the staging directory between signing steps.
        string parent = Path.GetDirectoryName(root)!;
        if (!Directory.Exists(parent) || !IsAdminOnlyWritable(parent))
        {
            OperationResult hardened = ElevatedRunner.Harden();
            if (!hardened.Success || !IsAdminOnlyWritable(parent))
                return new WdiFailure(WdiError.Access, $"'{parent}' is writable by non-administrators; run `plugforge harden` from an elevated prompt first"
                                                       + (hardened.Success ? "" : $" ({hardened.Message})"));
        }
        if (Directory.Exists(root) && !IsAdminOnlyWritable(root)) Directory.Delete(root, recursive: true);
        if (!Directory.Exists(root)) new DirectoryInfo(root).Create(Protected());
        string dir = Path.Combine(root, Guid.NewGuid().ToString("N"));
        new DirectoryInfo(dir).Create(Protected());
        return dir;
    });

    private const FileSystemRights AncestorRisk =
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    /// <summary>
    /// An ancestor directory is acceptable when no unprivileged principal can delete or rename entries in it, change its
    /// permissions or take it over. Ordinary Windows ancestors (C:\ and C:\ProgramData) let users CREATE new entries, which does
    /// not let them replace an existing protected child, so creating is allowed here (unlike on the file or its own directory).
    /// </summary>
    private static bool IsSafeAncestor(string dir)
    {
        try
        {
            DirectorySecurity acl = new DirectoryInfo(dir).GetAccessControl();
            if (acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner
                || !(owner == Admins || owner == LocalSystem || owner == TrustedInstaller))
                return false;
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if ((rule.FileSystemRights & AncestorRisk) == 0) continue;
                if ((rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;   // applies to descendants only, not to this directory
                var sid = (SecurityIdentifier)rule.IdentityReference;
                if (sid == Admins || sid == LocalSystem || sid == TrustedInstaller) continue;
                // CREATOR OWNER on an inherit-only ACE only applies to children the user creates themselves.
                if (sid == CreatorOwner && (rule.InheritanceFlags != InheritanceFlags.None) && (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or PlatformNotSupportedException)
        {
            return false;
        }
    }

    /// <summary>
    /// A file an elevated process may trust: the file and its directory are administrator-only (nobody else can write them),
    /// no ancestor lets non-administrators delete, rename or re-own the path, and nothing on the way is a link.
    /// </summary>
    public static bool IsTrustedFile(string file)
    {
        string full = Path.GetFullPath(file);
        if (full.StartsWith(@"\\", StringComparison.Ordinal) || !File.Exists(full) || HasReparsePoint(full)) return false;
        string? dir = Path.GetDirectoryName(full);
        if (dir is null || !IsAdminOnlyWritable(full) || !IsAdminOnlyWritable(dir)) return false;
        for (dir = Path.GetDirectoryName(dir); !string.IsNullOrEmpty(dir); dir = Path.GetDirectoryName(dir))
            if (!IsSafeAncestor(dir)) return false;
        return true;
    }

    /// <summary>
    /// Whether the path, or any existing ancestor, is a symlink / junction / mount point. A part that does not exist yet cannot be a link;
    /// a part that exists but cannot be examined is a failure, not a "no".
    /// </summary>
    public static Result<bool, WdiFailure> ContainsLink(string path)
    {
        if (!Attempt.Get(() => Path.GetFullPath(path)).TryGetValue(out string? current, out WdiFailure? invalid)) return invalid;
        while (!string.IsNullOrEmpty(current))
        {
            string part = current;
            if (Attempt.Get(() => File.GetAttributes(part)).TryGetValue(out FileAttributes attributes, out WdiFailure? f))
            {
                if ((attributes & FileAttributes.ReparsePoint) != 0) return true;
            }
            else if (f.Error != WdiError.NotFound)
            {
                return f.While($"cannot check whether '{part}' is a link");
            }
            current = Path.GetDirectoryName(part);
        }
        return false;
    }

    /// <summary>True if the path contains a link, or if that cannot be ruled out (fail closed).</summary>
    public static bool HasReparsePoint(string path) => ContainsLink(path).Recover(_ => true);

    /// <summary>Fails when <paramref name="path"/> contains a link, or when that cannot be ruled out.</summary>
    private static Result<WdiFailure> RequireNoLinks(string path, string subject)
    {
        if (!ContainsLink(path).TryGetValue(out bool linked, out WdiFailure? unknown)) return unknown with { Error = WdiError.PolicyDenied };
        return Result.FromCondition(!linked, new WdiFailure(WdiError.PolicyDenied, $"{subject} contains a symbolic link or junction"));
    }

    // ---- path policy --------------------------------------------------------------------------------------------------
    private static IEnumerable<string> ProtectedRoots()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PlugForge");
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft");
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern uint GetLongPathNameW(string shortPath, System.Text.StringBuilder longPath, uint size);

    /// <summary>
    /// Text that came from an agent or a device, made safe to show a human in an approval prompt: control and line/paragraph separators are dropped and every non-ASCII character is shown as <U+XXXX>
    /// and the length is limited. Surrogate pairs stay whole.
    /// </summary>
    public static string PromptText(string? text, int max = 60)
    {
        // Printable ASCII is shown as is; everything else is shown as <U+XXXX>, so look-alike letters from other scripts (Cyrillic "а" for "a"),
        // bidi overrides and zero-width characters can never make one name pass for another. Enumerating runes keeps surrogate pairs whole.
        var sb = new System.Text.StringBuilder();
        foreach (System.Text.Rune r in (text ?? "").EnumerateRunes())
        {
            if (r.Value is >= 0x20 and < 0x7F) sb.Append((char)r.Value);
            else if (System.Text.Rune.GetUnicodeCategory(r) is UnicodeCategory.Control or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator) continue;
            else sb.Append($"<U+{r.Value:X4}>");
            if (sb.Length > max) break;
        }
        return sb.Length > max ? sb.ToString(0, max) + "..." : sb.ToString();
    }

    /// <summary>
    /// Canonical form used for every policy comparison: absolute, no device/UNC prefixes (<c>\\?\</c>, <c>\\.\</c>, <c>\\server</c>),
    /// no alternate data streams, and 8.3 short names expanded (so <c>C:\PROGRA~1</c> cannot dodge a protected-root check).
    /// Fails for forms that are never legitimate here.
    /// </summary>
    public static Result<string, WdiFailure> Canonicalize(string path, string what)
    {
        if (!Attempt.Get(() => Path.GetFullPath(path)).TryGetValue(out string? full, out WdiFailure? invalid))
            return new WdiFailure(WdiError.InvalidParam, $"{what}: not a valid path ({invalid.Cause?.GetType().Name})") { Cause = invalid.Cause };
        if (full.StartsWith(@"\\", StringComparison.Ordinal))
            return new WdiFailure(WdiError.PolicyDenied, $"{what}: network, device and extended-length (\\\\...) paths are not allowed");
        if (full.IndexOf(':', 2) >= 0)
            return new WdiFailure(WdiError.PolicyDenied, $"{what}: alternate data streams are not allowed");

        // Expand 8.3 names on the deepest existing ancestor and re-attach the rest.
        string existing = full;
        var rest = new Stack<string>();
        while (!string.IsNullOrEmpty(existing) && !File.Exists(existing) && !Directory.Exists(existing))
        {
            rest.Push(Path.GetFileName(existing));
            existing = Path.GetDirectoryName(existing) ?? "";
        }
        if (existing.Length > 0)
        {
            var sb = new System.Text.StringBuilder(1024);
            uint n = GetLongPathNameW(existing, sb, (uint)sb.Capacity);
            string longForm = n > 0 && n < sb.Capacity ? sb.ToString() : existing;
            full = rest.Aggregate(longForm, Path.Combine);
        }
        return full;
    }

    /// <summary>
    /// Set by the elevated runner while it serves one user's request: when the policy has no <c>allowedOutputRoots</c>, a requester
    /// may only write under their own profile, so a request can never make SYSTEM drop files into another application's folder.
    /// </summary>
    public static readonly AsyncLocal<string?> RequesterProfileRoot = new();

    /// <summary>The profile folder of a user SID (from the ProfileList registry key).</summary>
    public static Result<string, WdiFailure> ProfileRootOf(string sid) => Attempt.Run<string>(() =>
    {
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid);
        if (key?.GetValue("ProfileImagePath") is string p && p.Length > 0) return Environment.ExpandEnvironmentVariables(p);
        return new WdiFailure(WdiError.NotFound, $"no profile folder is registered for user {sid}");
    });

    /// <summary>The root checks that apply to a REAL (link-resolved) directory path.</summary>
    private static Result<WdiFailure> CheckRootRules(string full)
    {
        foreach (string root in ProtectedRoots())
            if (!string.IsNullOrEmpty(root) && IsUnder(full, root))
                return new WdiFailure(WdiError.PolicyDenied, $"Writing driver files under '{root}' is not allowed");

        GuardrailPolicy policy = GuardrailPolicy.Current;
        if (policy.LoadFailure is { } unknownPolicy) return unknownPolicy;

        // Optional allow-list (recommended for the SYSTEM runner): only these roots may receive driver files.
        if (policy.AllowedOutputRoots.Length > 0)
        {
            foreach (string r in policy.AllowedOutputRoots.Where(r => !string.IsNullOrWhiteSpace(r)))
            {
                if (!Canonicalize(r, "allowed output root").TryGetValue(out string? root, out WdiFailure? badRoot)) return badRoot;
                if (IsUnder(full, root)) return Result.Ok<WdiFailure>();
            }
            return new WdiFailure(WdiError.PolicyDenied, $"Output path '{full}' is not under any folder in the policy's allowedOutputRoots");
        }
        if (RequesterProfileRoot.Value is { } profile)
        {
            // null = not serving a runner request. An empty value means "serving a request but the profile is unknown": fail CLOSED.
            if (profile.Length == 0)
                return new WdiFailure(WdiError.PolicyDenied, "The requesting user's profile folder could not be determined; set allowedOutputRoots in the policy to allow output folders");
            if (!Canonicalize(profile, "profile").TryGetValue(out string? profileRoot, out WdiFailure? badProfile)) return badProfile;
            if (!IsUnder(full, profileRoot))
                return new WdiFailure(WdiError.PolicyDenied, $"Output path '{full}' is outside the requesting user's profile ('{profile}'); set allowedOutputRoots in the policy to allow other folders");
        }
        return Result.Ok<WdiFailure>();
    }

    /// <summary>Validates a directory PlugForge is about to write driver files into (possibly as administrator).</summary>
    public static Result<WdiFailure> ValidateOutputDirectory(string path)
    {
        if (!Canonicalize(path, "output path").TryGetValue(out string? full, out WdiFailure? badPath)) return badPath;
        if (CheckRootRules(full).TryGetError(out WdiFailure? refused)) return refused;
        return RequireNoLinks(full, "The output path");
    }

    /// <summary>
    /// Writes one file into a possibly user-writable folder from an elevated process without following planted links: the directory is
    /// re-resolved to its real path (which must still pass the root rules) right before use, the file is created with CreateNew (an
    /// existing file is replaced only after its real path is confirmed inside), and the new file's real path is checked before any
    /// content is written.
    /// </summary>
    public static Result<WdiFailure> SafeWriteFile(string path, byte[] content) => Attempt.Run(() =>
    {
        if (!Canonicalize(path, "output file").TryGetValue(out string? full, out WdiFailure? badPath)) return badPath;
        string dir = Path.GetDirectoryName(full)!;
        if (RequireNoLinks(dir, "The output path").TryGetError(out WdiFailure? link)) return link;
        Directory.CreateDirectory(dir);
        if (!FinalDirectoryPath(dir).TryGetValue(out string? dirFinal, out WdiFailure? unresolved)) return unresolved;
        if (CheckRootRules(dirFinal).TryGetError(out WdiFailure? refused)) return refused;

        string target = Path.Combine(dirFinal, Path.GetFileName(full));
        if (!CreateVerifiedFile(target, dirFinal, "write").TryGetValue(out FileStream? created, out WdiFailure? notCreated)) return notCreated;
        using FileStream fs = created;
        fs.Write(content);
        return Result.Ok<WdiFailure>();
    });


    /// <summary>Validates a directory/file PlugForge will read driver material from.</summary>
    public static Result<WdiFailure> ValidateInputPath(string path, string what)
    {
        if (!Canonicalize(path, what).TryGetValue(out string? full, out WdiFailure? badPath)) return badPath;
        return RequireNoLinks(full, $"{what}: the path");
    }

    private static bool IsUnder(string path, string root)
    {
        string r = Path.GetFullPath(root).TrimEnd('\\') + "\\";
        return (path.TrimEnd('\\') + "\\").StartsWith(r, StringComparison.OrdinalIgnoreCase);
    }

    // ---- value validation ---------------------------------------------------------------------------------------------
    [GeneratedRegex(@"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")]
    private static partial Regex GuidRegex();

    [GeneratedRegex(@"^(VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(&REV_[0-9A-Fa-f]{4})?(&MI_[0-9A-Fa-f]{2})?|MS_COMP_[A-Za-z0-9]{1,16})$", RegexOptions.IgnoreCase)]
    private static partial Regex HardwareIdRegex();

    [GeneratedRegex(@"^CN=[A-Za-z0-9 _.,:()&\\\-]{1,120}\((PlugForge|libwdi) autogenerated\)$")]
    private static partial Regex CertSubjectRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_.\- ]{1,64}\.inf$")]
    private static partial Regex InfNameRegex();

    private static Result<string, WdiFailure> Valid(bool ok, string value, string otherwise) =>
        Result.FromCondition(ok, value, new WdiFailure(WdiError.InvalidParam, otherwise));

    public static Result<string, WdiFailure> RequireGuid(string guid) =>
        Valid(GuidRegex().IsMatch(guid.Trim()), guid.Trim(), "Device interface GUID must look like {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}");

    public static Result<string, WdiFailure> RequireHardwareId(string id) =>
        Valid(HardwareIdRegex().IsMatch(id.Trim()), id.Trim().ToUpperInvariant(),
            "Hardware id must look like VID_xxxx&PID_xxxx[&REV_xxxx][&MI_xx] (or MS_COMP_<name>)");

    /// <summary>True when the subject has the shape we generate (and nothing else).</summary>
    public static bool IsOurCertificateSubject(string subject) => CertSubjectRegex().IsMatch(subject.Trim());

    /// <summary>Custom certificate subjects must carry our autogenerated marker, so they can never name a real CA.</summary>
    public static Result<string, WdiFailure> RequireCertSubject(string subject) =>
        Valid(CertSubjectRegex().IsMatch(subject.Trim()), subject.Trim(), "Certificate subject must look like CN=<text> (PlugForge autogenerated)");

    public static Result<string, WdiFailure> RequireInfName(string name) =>
        Valid(string.Equals(Path.GetFileName(name), name, StringComparison.Ordinal) && InfNameRegex().IsMatch(name), name,
            "inf name must be a simple file name ending in .inf (no directories)");

    /// <summary>Text that goes into an INF [Strings] value: no control characters, no line breaks, bounded length, quotes doubled.</summary>
    public static string SanitizeInfText(string value, int maxLength = 200)
    {
        var sb = new System.Text.StringBuilder(Math.Min(value.Length, maxLength));
        foreach (char c in value)
        {
            if (sb.Length >= maxLength) break;
            if (char.IsControl(c)) { sb.Append(' '); continue; }
            if (c == '"') sb.Append("\"\"");
            else if (c == '%') sb.Append("%%");
            else sb.Append(c);
        }
        return sb.ToString().Trim();
    }

    public static string Describe(this SecurityIdentifier sid) =>
        sid.Value.ToString(CultureInfo.InvariantCulture);
}
