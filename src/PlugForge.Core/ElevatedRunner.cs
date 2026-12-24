using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace PlugForge.Core;

/// <summary>
/// Runs system-changing commands without a UAC prompt, so an unattended agent or script can use them.
/// <para>
/// One elevated <c>setup</c> registers an on-demand scheduled task that runs <c>plugforge elevated serve</c> with the
/// highest privileges as the installing user. Afterwards an unelevated process drops a JSON request into a directory only
/// that user (and administrators) can write, starts the task, and reads back the result. The guardrail policy and audit
/// log still apply inside the elevated process.
/// </para>
/// <para>
/// Security note: this deliberately lets processes running as that user make the changes listed in the policy without a
/// prompt (the same trade-off as any "run as administrator" scheduled task). Keep the policy restrictive.
/// </para>
/// </summary>
[SupportedOSPlatform("windows")]
public static class ElevatedRunner
{
    public const string TaskName = "PlugForge Elevated Runner";
    private const string OwnerFile = "runner.json";

    /// <summary>One private request folder per trusted user (SID); users cannot see each other's requests or results.</summary>
    public static string UserDirectory(string sid) => Path.Combine(Directory_, sid);

    public static string Directory_ => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PlugForge", "runner");

    // ---- status -------------------------------------------------------------------------------------------------------
    /// <summary>Whether the task exists. A failure means Windows could not be asked, which is not the same as "no".</summary>
    public static Result<bool, WdiFailure> QueryInstalled() => RunSchtasks("/Query", "/TN", TaskName).Map(p => p.ExitCode == 0);

    /// <summary>True when the runner can be used; a task that cannot be queried cannot be used either.</summary>
    public static bool IsInstalled => QueryInstalled().Recover(false);

    // ---- setup / remove (elevated) ------------------------------------------------------------------------------------
    /// <summary>
    /// Registers the on-demand elevated task.
    /// Default: runs as the installing user (their own interactive token, highest privileges) and only that user can use it.
    /// <paramref name="system"/>: runs as SYSTEM and serves exactly the listed <paramref name="allowUsers"/> (DOMAIN\name or name),
    /// for managed machines where there is no single interactive installer (Intune / SCCM run setup as SYSTEM).
    /// </summary>
    public static OperationResult Setup(string? exePath = null, ILogger? logger = null, bool system = false, IReadOnlyList<string>? allowUsers = null, bool allowBroadGroup = false) => Attempt.Operation(() =>
    {
        logger ??= NullLogger.Instance;
        if (!SystemInfo.IsElevated())
            return OperationResult.Fail(WdiError.NeedsAdmin, "Run `plugforge elevated setup` once from an elevated (administrator) prompt.");
        if (GuardrailPolicy.Current.ReadOnly)
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + GuardrailPolicy.Current.ReadOnlyReason);

        string? exe = exePath ?? Environment.ProcessPath;
        if (exe is null) return OperationResult.Fail(WdiError.NotFound, "Cannot determine the plugforge executable path");
        using WindowsIdentity me = WindowsIdentity.GetCurrent();

        // Who may use the runner.
        var allowed = new List<(SecurityIdentifier Sid, string Name)>();
        if (system)
        {
            if (allowUsers is null || allowUsers.Count == 0)
                return OperationResult.Fail(WdiError.InvalidParam, "SYSTEM mode needs at least one --allow-user (DOMAIN\\name): nobody is trusted by default");
            foreach (string u in allowUsers)
            {
                if (!Attempt.Get(() => (SecurityIdentifier)new NTAccount(u).Translate(typeof(SecurityIdentifier))).TryGetValue(out SecurityIdentifier? sid, out WdiFailure? unresolved))
                    return OperationResult.Fail(WdiError.NotFound, $"User '{u}' could not be resolved ({unresolved.Cause?.Message ?? unresolved.Message})");
                if ((IsBroadPrincipal(sid.Value) || !IsSingleUser(sid)) && !allowBroadGroup)
                    return OperationResult.Fail(WdiError.PolicyDenied, $"'{u}' is not a single user account (a group, a well-known group, or unresolvable): every member would get administrator actions through the runner. Name specific user accounts, or pass --allow-broad-group if you really mean it.");
                allowed.Add((sid, u));
            }
        }
        else
        {
            if (me.User is null) return OperationResult.Fail(WdiError.Other, "Cannot determine the current user SID");
            allowed.Add((me.User, me.Name));
        }

        // Lock down %ProgramData%\PlugForge first: policy and audit must be outside the unprivileged user's reach.
        OperationResult hardened = Harden(logger);
        if (!hardened.Success) return hardened;

        // The task runs this program with the highest privileges, so it must live where only administrators can write.
        if (!Security.IsTrustedFile(exe) || !Security.IsAdminOnlyWritable(Path.GetDirectoryName(exe)!))
        {
            string installDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PlugForge");
            logger.LogInformation("'{Exe}' is writable by non-administrators; copying the application to '{Dir}'", exe, installDir);
            if (!InstallApplicationCopy(Path.GetDirectoryName(exe)!, installDir, Path.GetFileName(exe)).TryGetValue(out exe, out WdiFailure? notCopied))
                return notCopied.While($"could not copy the application to '{installDir}'");
            if (!Security.IsTrustedFile(exe))
                return OperationResult.Fail(WdiError.Access, $"'{installDir}' is not protected against non-administrators; refusing to register a privileged task for it");
        }

        string dir = Directory_;
        System.IO.Directory.CreateDirectory(dir);
        LockDown(dir, []);                                   // the runner root is administrator-only ...
        foreach (var a in allowed)                           // ... and every trusted user gets a PRIVATE request folder
        {
            string userDir = UserDirectory(a.Sid.Value);
            System.IO.Directory.CreateDirectory(userDir);
            LockDown(userDir, [a.Sid]);
        }
        File.WriteAllText(Path.Combine(dir, OwnerFile), JsonSerializer.Serialize(new
        {
            sids = allowed.Select(a => a.Sid.Value),
            users = allowed.Select(a => a.Name),
            system,
            exe,
        }));
        // Only administrators may change who is trusted.
        LockDownFile(Path.Combine(dir, OwnerFile));

        string xml = BuildTaskXml(allowed.Select(a => a.Sid.Value).ToList(), exe, string.Join(", ", allowed.Select(a => a.Name)), system);
        string xmlPath = Path.Combine(Path.GetTempPath(), "plugforge-task-" + Guid.NewGuid().ToString("N") + ".xml");
        File.WriteAllText(xmlPath, xml, Encoding.Unicode);
        try
        {
            if (Schtasks("/Create", "/TN", TaskName, "/XML", xmlPath, "/F").TryGetError(out WdiFailure? notCreated)) return notCreated.While("schtasks /Create failed");
        }
        finally { Attempt.Do("could not remove the temporary task definition", () => File.Delete(xmlPath)).Tolerate(logger); }

        string who = string.Join(", ", allowed.Select(a => a.Name));
        AuditLog.Note("elevated-setup", "succeeded", new { users = who, exe, dir, system }, logger);
        return OperationResult.Ok($"Installed scheduled task '{TaskName}' ({(system ? "SYSTEM" : "as the installing user")}) for {who}. `plugforge elevated run` now works without a UAC prompt.",
            new { task = TaskName, users = who, system, exe, requestDirectory = dir });
    });


    private const int MaxAppFiles = 2000;

    /// <summary>Copies the application (not the user's build folder) to an administrator-only location and returns the new exe path.</summary>
    private static Result<string, WdiFailure> InstallApplicationCopy(string sourceDir, string installDir, string exeName) => Attempt.Run<string>(() =>
    {
        System.IO.Directory.CreateDirectory(installDir);
        int count = 0;
        foreach (string file in System.IO.Directory.EnumerateFiles(sourceDir, "*", SearchOption.AllDirectories))
        {
            if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) continue;
            if (++count > MaxAppFiles) return new WdiFailure(WdiError.Overflow, "Application folder has too many files");
            string target = Path.Combine(installDir, Path.GetRelativePath(sourceDir, file));
            System.IO.Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }
        return Path.Combine(installDir, exeName);
    });

    /// <summary>
    /// <c>harden</c>: makes <c>%ProgramData%\PlugForge</c> administrator-owned and read-only for users, with an append-only
    /// audit log, so neither the policy nor the audit trail can be edited by the unprivileged accounts the tool serves.
    /// </summary>
    public static OperationResult Harden(ILogger? logger = null)
    {
        if (!SystemInfo.IsElevated())
            return OperationResult.Fail(WdiError.NeedsAdmin, "Run `plugforge harden` from an elevated (administrator) prompt.");
        string root = Path.GetDirectoryName(Directory_)!;
        return Attempt.Get(() =>
        {
            System.IO.Directory.CreateDirectory(root);
            var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

            var dirAcl = new DirectorySecurity();
            dirAcl.SetOwner(adminsSid);
            dirAcl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            dirAcl.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            dirAcl.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            dirAcl.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(root).SetAccessControl(dirAcl);

            // audit.jsonl: only administrators (the elevated runner / an elevated CLI) write the chain; users can only read it.
            // Unprivileged callers record to their own per-user fallback journal instead, so nobody can forge a verifying entry.
            string audit = Path.Combine(root, "audit.jsonl");
            if (!File.Exists(audit)) File.WriteAllBytes(audit, []);
            var fileAcl = new FileSecurity();
            fileAcl.SetOwner(adminsSid);
            fileAcl.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            fileAcl.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileAcl.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
            fileAcl.AddAccessRule(new FileSystemAccessRule(usersSid,
                FileSystemRights.ReadData | FileSystemRights.ReadAttributes | FileSystemRights.Synchronize, AccessControlType.Allow));
            bool eventSource = !AuditLog.RegisterEventSource().TryGetError(out WdiFailure? notMirrored);
            new FileInfo(audit).SetAccessControl(fileAcl);

            if (AuditLog.Record("harden", "succeeded", new { root }, logger).TryGetError(out WdiFailure? notRecorded))
                return notRecorded.While($"'{root}' was locked down, but the audit log in it cannot be written");
            return OperationResult.Ok($"'{root}' is now administrator-owned; users can only read the policy and the audit log" +
                (eventSource ? "; audit entries are mirrored to the Application event log (source PlugForge)." : $". Audit entries are NOT mirrored to the Application event log: {notMirrored!.Message}"), new { root, eventSource });
        }).Match(r => r, f => OperationResult.Fail(WdiError.Access, "Could not harden the data directory: " + f.Message));
    }

    public static OperationResult Remove(ILogger? logger = null)
    {
        if (!SystemInfo.IsElevated())
            return OperationResult.Fail(WdiError.NeedsAdmin, "Run `plugforge elevated remove` from an elevated (administrator) prompt.");
        bool kept = Schtasks("/Delete", "/TN", TaskName, "/F").TryGetError(out WdiFailure? notDeleted);
        // The request folder holds the record of who is trusted: a leftover one must be reported, not forgotten.
        bool leftover = Attempt.Do($"the runner folder '{Directory_}' could not be deleted", () => { if (System.IO.Directory.Exists(Directory_)) System.IO.Directory.Delete(Directory_, recursive: true); })
            .TryGetError(out WdiFailure? folder);
        AuditLog.Note("elevated-remove", kept || leftover ? "failed" : "succeeded", new { task = notDeleted?.Message, folder = folder?.Message }, logger);
        if (kept) return OperationResult.Fail(notDeleted!.ExitCode is null ? notDeleted.Error : WdiError.NotFound, "Task was not removed (is it installed?): " + notDeleted.Message + (leftover ? "; " + folder!.Message : ""));
        return leftover ? OperationResult.Fail(folder!.Error, "Scheduled task removed, but " + folder.Message) : OperationResult.Ok("Scheduled task removed.");
    }

    // ---- client (unelevated) ------------------------------------------------------------------------------------------
    /// <summary>Sends a JSON command (any form <see cref="JsonCommands"/> accepts) to the elevated task and waits for the result JSON.</summary>
    public static Result<string, WdiFailure> Run(string json, TimeSpan? timeout = null, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        if (!QueryInstalled().TryGetValue(out bool installed, out WdiFailure? unknown)) return unknown.While("cannot tell whether the elevated runner is installed");
        if (!installed)
            return new WdiFailure(WdiError.NeedsAdmin,
                "The elevated runner is not installed. Run `plugforge elevated setup` once from an administrator prompt (or run this command elevated).");

        using WindowsIdentity me = WindowsIdentity.GetCurrent();
        if (me.User is null) return new WdiFailure(WdiError.Other, "Cannot determine the current user SID");
        string dir = UserDirectory(me.User.Value);
        string id = Guid.NewGuid().ToString("N");
        string request = Path.Combine(dir, $"request.{id}.json");
        string result = Path.Combine(dir, $"result.{id}.json");
        if (Attempt.Do(() =>
            {
                File.WriteAllText(request + ".tmp", json, new UTF8Encoding(false));
                File.Move(request + ".tmp", request);      // atomic publish: serve only sees complete files
            }).TryGetError(out WdiFailure? notQueued))
            return notQueued with { Message = $"Cannot write to the runner request directory; was `elevated setup` run by this user? ({notQueued.Message})" };

        logger.LogDebug("elevated request {Id} queued; starting task", id);
        if (Schtasks("/Run", "/TN", TaskName).TryGetError(out WdiFailure? notStarted))
            return notStarted with { Message = "Could not start the elevated task: " + notStarted.Message + Withdraw() };

        DateTime deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromMinutes(5));
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(result))
            {
                if (!ReadWhenReady(result).TryGetValue(out string? text, out WdiFailure? unread))
                    return unread.While("the elevated runner finished, but its result could not be read (see the audit log for the outcome)");
                Attempt.Do("could not delete the runner's result file", () => File.Delete(result)).Tolerate(logger);
                logger.LogDebug("elevated request {Id} completed", id);
                return text;
            }
            Thread.Sleep(150);
        }
        return new WdiFailure(WdiError.Timeout, "Timed out waiting for the elevated runner" + Withdraw());

        // Takes the request back. When that is not possible the caller must know that the change may still happen.
        string Withdraw()
        {
            if (!File.Exists(request)) return "; it already picked the request up, so the change may still be made (check `plugforge list` and the audit log before retrying)";
            return Attempt.Do(() => File.Delete(request)).Match(() => "; the request was withdrawn, nothing was changed",
                f => $"; the request could not be withdrawn ({f.Message}), so the change may still be made later");
        }
    }

    /// <summary>
    /// Forwards one driver command to the elevated runner and converts its JSON reply back into an <see cref="OperationResult"/>.
    /// </summary>
    internal static OperationResult Delegate(string command, DriverRequest r, ILogger logger) => DelegateJson(RequestJson(command, r), logger);

    /// <summary>The request as the runner's JSON command. Every field a person can set must be here: the runner cannot do what it is not told.</summary>
    internal static JsonObject RequestJson(string command, DriverRequest r)
    {
        // The runner works in another folder: a relative path must be resolved here, where the user typed it.
        static string? Full(string? path) => string.IsNullOrWhiteSpace(path) ? null : Path.GetFullPath(path);
        return new JsonObject
        {
            ["command"] = command,
            ["device"] = r.DeviceId,
            ["vid"] = r.Vid?.ToString("X4"),
            ["pid"] = r.Pid?.ToString("X4"),
            ["mi"] = r.Mi?.ToString("X2"),
            ["serial"] = r.Serial,
            ["location"] = r.Location,
            ["allMatching"] = r.AllMatching,
            ["hardwareId"] = r.HardwareId,
            ["name"] = r.Name,
            ["manufacturer"] = r.Manufacturer,
            ["inf"] = r.Inf,
            ["driver"] = r.Driver,
            ["wcid"] = r.Wcid,
            ["guid"] = r.Guid,
            ["noCat"] = r.NoCat,
            ["noSign"] = r.NoSign,
            ["certSubject"] = r.CertSubject,
            ["driverPack"] = Full(r.DriverPack),
            ["external"] = Full(r.ExternalInf),
            ["preset"] = Full(r.Preset),
            ["out"] = Full(r.Out),
            ["filter"] = r.Filter,
            ["timeoutMs"] = r.TimeoutMs,
            ["keepFiles"] = r.KeepFiles,
        };
    }

    /// <summary>Sends a prepared command object (it must carry "command") and converts the reply.</summary>
    internal static OperationResult DelegateJson(JsonObject node, ILogger logger)
    {
        logger.LogInformation("Not elevated: delegating '{Command}' to the elevated runner (no UAC prompt)", node["command"]);
        return Run(node.ToJsonString(), logger: logger).Bind(ParseReply).Match(r => r, f => f);
    }

    /// <summary>Reads the runner's reply. One that is not in the expected shape says nothing about the change, so it is a failure, never a success.</summary>
    internal static Result<OperationResult, WdiFailure> ParseReply(string reply) => Attempt.Get("the elevated runner sent an unreadable reply (see the audit log for the outcome)", () =>
    {
        using JsonDocument doc = JsonDocument.Parse(reply);
        JsonElement e = doc.RootElement;
        bool ok = e.GetProperty("success").GetBoolean();
        WdiError error = e.TryGetProperty("errorCode", out JsonElement c) ? (WdiError)c.GetInt32() : WdiError.Other;
        string message = e.TryGetProperty("message", out JsonElement m) ? m.GetString() ?? "" : "";
        object? data = e.TryGetProperty("data", out JsonElement d) ? d.Clone() : null;
        return new OperationResult(ok, ok ? WdiError.Success : error, message, data);
    });

    // ---- server (runs elevated, from the scheduled task) --------------------------------------------------------------
    /// <summary>
    /// Environment variables a same-user process could set to inject code or redirect the runtime into the elevated process.
    /// The task definition clears them; the server refuses to run if any survived.
    /// </summary>
    internal static readonly string[] DangerousEnvironment =
    [
        "DOTNET_STARTUP_HOOKS", "DOTNET_ADDITIONAL_DEPS", "DOTNET_SHARED_STORE", "DOTNET_ROOT", "DOTNET_ROOT(x86)", "DOTNET_ROOT_X64",
        "DOTNET_ROOT_ARM64", "DOTNET_MULTILEVEL_LOOKUP", "COREHOST_TRACE", "COREHOST_TRACEFILE", "PLUGFORGE_POLICY", "PLUGFORGE_AUDIT",
        "PLUGFORGE_INI", "PLUGFORGE_LOG_FILE",
    ];

    private static readonly System.Text.RegularExpressions.Regex RequestId = new("^[0-9a-f]{32}$", System.Text.RegularExpressions.RegexOptions.Compiled);
    private const long MaxRequestBytes = 1024 * 1024;

    /// <summary>Processes every pending request file, then returns the number handled. A failure means it refused to serve at all.</summary>
    public static Result<int, WdiFailure> Serve(ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        return ServeAll(logger).TapError(f => f.Log(logger, LogLevel.Error));
    }

    private static Result<int, WdiFailure> ServeAll(ILogger logger)
    {
        // From here on only machine-protected inputs count: no environment overrides, no per-user policy or audit file.
        GuardrailPolicy.TrustedOnly = true;
        AuditLog.TrustedMode = true;

        if (!SystemInfo.IsElevated())
            return new WdiFailure(WdiError.NeedsAdmin, "`elevated serve` must run elevated (it is started by the scheduled task)");

        foreach (string name in DangerousEnvironment)
        {
            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable(name)))
            {
                AuditLog.Note("elevated-serve", "refused", new { reason = "dangerous environment variable", name }, logger);
                return new WdiFailure(WdiError.PolicyDenied, $"Refusing to serve: environment variable {name} is set");
            }
        }

        string? self = Environment.ProcessPath;
        if (self is null || !Security.IsTrustedFile(self))
        {
            AuditLog.Note("elevated-serve", "refused", new { reason = "program is writable by non-administrators", exe = self }, logger);
            return new WdiFailure(WdiError.PolicyDenied, $"Refusing to serve: '{self}' is not in an administrator-only location");
        }

        if (!ReadRecord().TryGetValue(out RunnerRecord? record, out WdiFailure? noRecord))
        {
            AuditLog.Note("elevated-serve", "refused", new { reason = noRecord.Message }, logger);
            return noRecord.While("Refusing to serve: the list of trusted users is unavailable");
        }
        if (record.Sids.Count == 0) return new WdiFailure(WdiError.NotFound, $"No trusted user recorded in {Directory_}; run `elevated setup`");
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        int handled = 0;
        foreach (string trusted in record.Sids)
        {
            string udir = UserDirectory(trusted);
            if (!System.IO.Directory.Exists(udir)) continue;
            // One user's folder that cannot be served must not keep the others waiting.
            if (Attempt.Get(() => ServeUserDirectory(udir, trusted, adminsSid, logger)).TryGetValue(out int count, out WdiFailure? notServed)) { handled += count; continue; }
            notServed.While($"requests of {trusted} were not served").Log(logger, LogLevel.Error);
            AuditLog.Note("elevated-serve", "failed", new { user = trusted, reason = notServed.Message }, logger);
        }
        return handled;
    }

    /// <summary>Processes one user's request folder. Every user has a private folder, so users cannot read or swap each other's requests and results.</summary>
    private static int ServeUserDirectory(string dir, string expectedSid, SecurityIdentifier adminsSid, ILogger logger)
    {
        int handled = 0;
        foreach (string request in System.IO.Directory.EnumerateFiles(dir, "request.*.json").OrderBy(File.GetCreationTimeUtc))
        {
            string id = Path.GetFileName(request)["request.".Length..^".json".Length];
            if (!RequestId.IsMatch(id)) continue;             // only ids this client generates: no path tricks, no odd file names
            string claimed = Path.Combine(dir, $"claimed.{id}.json");
            // Atomic claim: parallel task instances never double-run. "Not found" means another instance was faster, which is fine.
            if (Attempt.Do($"request {id} could not be claimed", () => File.Move(request, claimed)).TryGetError(out WdiFailure? notClaimed))
            {
                notClaimed.Log(logger, notClaimed.Error == WdiError.NotFound ? LogLevel.Debug : LogLevel.Error);
                continue;
            }
            AuditLog.RequestId.Value = id;
            Security.RequesterProfileRoot.Value = Security.ProfileRootOf(expectedSid).OrFallback("", logger);   // unknown profile = deny (fail closed)

            string? ownerValue = null;
            string output = Attempt.Get(() =>
            {
                var info = new FileInfo(claimed);
                SecurityIdentifier? owner = info.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                ownerValue = owner?.Value;
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0 || info.Length > MaxRequestBytes)
                {
                    AuditLog.Note("elevated-serve", "denied", new { id, owner = ownerValue, reason = "link or oversized request" }, logger);
                    return Failure(WdiError.InvalidParam, "Request file is a link or larger than 1 MB");
                }
                if (owner is null || !(string.Equals(owner.Value, expectedSid, StringComparison.OrdinalIgnoreCase) || owner == adminsSid))
                {
                    AuditLog.Note("elevated-serve", "denied", new { id, owner = ownerValue, reason = "request not owned by the trusted user" }, logger);
                    return Failure(WdiError.Access, "Request file is not owned by the trusted user");
                }
                // Already-confirmed by the caller; the (machine-protected) guardrail policy still applies.
                AuditLog.Note("elevated-serve", "accepted", new { id, owner = ownerValue }, logger);
                JsonCommands.RefuseHumanOnly.Value = true;
                return JsonCommands.Run(File.ReadAllText(claimed), requireConfirm: false, logger);
            }).Recover(f =>
            {
                // Whatever one user's request throws, it must only fail THAT request, never stop the runner for everybody else.
                // The requester gets only the exception type; the detail (paths, system messages) stays in the elevated process's log and audit trail.
                string type = f.Cause?.GetType().Name ?? f.Error.ToString();
                f.While($"Request {id} failed unexpectedly").Log(logger, LogLevel.Error);
                AuditLog.Note("elevated-serve", "failed", new { id, exception = type, reason = f.Message }, logger);
                return Failure(WdiError.Other, $"The request failed unexpectedly ({type}); see the audit log on this machine for details");
            });

            // CreateNew: never write through a pre-planted file or link; the final move replaces a link rather than following it.
            // A user who plants something unmovable (e.g. a directory named result.<id>.json) must only lose their OWN request, never stop
            // the runner for everybody else, so publishing is fully contained.
            string tmp = Path.Combine(dir, $"result.{id}.{Guid.NewGuid():N}.tmp");
            if (Attempt.Do(() =>
                {
                    using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                        fs.Write(new UTF8Encoding(false).GetBytes(output));
                    File.Move(tmp, Path.Combine(dir, $"result.{id}.json"), overwrite: true);
                }).TryGetError(out WdiFailure? unpublished))
            {
                unpublished.While($"Could not publish the result of request {id}").Log(logger, LogLevel.Error);
                AuditLog.Note("elevated-serve", "failed", new { id, reason = "result could not be published: " + unpublished.Message }, logger);
                Attempt.Do($"'{tmp}' was left behind", () => File.Delete(tmp)).Tolerate(logger);
            }
            Attempt.Do($"'{claimed}' was left behind", () => File.Delete(claimed)).Tolerate(logger);
            JsonCommands.RefuseHumanOnly.Value = false;
            AuditLog.RequestId.Value = null;
            Security.RequesterProfileRoot.Value = null;
            handled++;
        }
        return handled;
    }

    private static string Failure(WdiError e, string message) =>
        JsonSerializer.Serialize(new { success = false, error = e.ToString(), errorCode = (int)e, message });

    // ---- helpers ------------------------------------------------------------------------------------------------------
    /// <summary>
    /// The scheduled task. It starts <c>cmd.exe</c> only to scrub the environment variables that could inject code into the
    /// elevated process, then runs the (administrator-protected) program.
    /// </summary>
    public static string BuildTaskXml(string sid, string exePath, string userName) =>
        BuildTaskXml([sid], exePath, userName, system: false);

    /// <param name="allowedSids">Users who may start the task (granted run rights in the task's security descriptor).</param>
    /// <param name="system">Run as SYSTEM (managed machines) instead of as the single installing user.</param>
    public static string BuildTaskXml(IReadOnlyList<string> allowedSids, string exePath, string description, bool system)
    {
        string clear = string.Join("&", DangerousEnvironment.Where(n => !n.Contains('(')).Select(n => $"set {n}=")) + "&set DOTNET_EnableDiagnostics=0";
        string cmdExe = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string arguments = $"/d /s /c \"{clear}&\"{exePath}\" elevated serve\"";

        // Who may START the task: the listed users (read+execute), Administrators and SYSTEM (full).
        string sddl = "D:(A;;FA;;;BA)(A;;FA;;;SY)" + string.Concat(allowedSids.Select(s => $"(A;;FRFX;;;{s})"));
        string principal = system
            ? """
              <UserId>S-1-5-18</UserId>
              <LogonType>ServiceAccount</LogonType>
              <RunLevel>HighestAvailable</RunLevel>
              """
            : $"""
              <UserId>{System.Security.SecurityElement.Escape(allowedSids[0])}</UserId>
              <LogonType>InteractiveToken</LogonType>
              <RunLevel>HighestAvailable</RunLevel>
              """;

        return $"""
        <?xml version="1.0" encoding="UTF-16"?>
        <Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
          <RegistrationInfo>
            <Description>Runs PlugForge driver commands for {System.Security.SecurityElement.Escape(description)} with elevated rights on demand (no UAC prompt). Created by `plugforge elevated setup`.</Description>
            <SecurityDescriptor>{System.Security.SecurityElement.Escape(sddl)}</SecurityDescriptor>
          </RegistrationInfo>
          <Triggers />
          <Principals>
            <Principal id="Author">
              {principal}
            </Principal>
          </Principals>
          <Settings>
            <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
            <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
            <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
            <AllowHardTerminate>true</AllowHardTerminate>
            <StartWhenAvailable>false</StartWhenAvailable>
            <AllowStartOnDemand>true</AllowStartOnDemand>
            <Enabled>true</Enabled>
            <Hidden>false</Hidden>
            <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
            <Priority>7</Priority>
          </Settings>
          <Actions Context="Author">
            <Exec>
              <Command>{System.Security.SecurityElement.Escape(cmdExe)}</Command>
              <Arguments>{System.Security.SecurityElement.Escape(arguments)}</Arguments>
            </Exec>
          </Actions>
        </Task>
        """;
    }


    /// <summary>Who <c>elevated setup</c> trusted, and whether the task runs as SYSTEM.</summary>
    internal sealed record RunnerRecord(IReadOnlyCollection<string> Sids, bool System);

    /// <summary>Reads the trust record. <see cref="WdiError.NotFound"/> means the runner was never set up; every other failure means it cannot be known.</summary>
    internal static Result<RunnerRecord, WdiFailure> ReadRecord(string? directory = null)
    {
        string file = Path.Combine(directory ?? Directory_, OwnerFile);
        if (!File.Exists(file)) return new WdiFailure(WdiError.NotFound, $"'{file}' does not exist; run `elevated setup`");
        return Attempt.Get($"'{file}' cannot be read", () =>
        {
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(file));
            JsonElement root = doc.RootElement;
            var sids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (root.TryGetProperty("sids", out JsonElement arr) && arr.ValueKind == JsonValueKind.Array)
                foreach (JsonElement e in arr.EnumerateArray())
                    if (e.GetString() is { Length: > 0 } s) sids.Add(s);
            if (root.TryGetProperty("sid", out JsonElement single) && single.GetString() is { Length: > 0 } one) sids.Add(one);
            return new RunnerRecord(sids, root.TryGetProperty("system", out JsonElement system) && system.ValueKind == JsonValueKind.True);
        });
    }

    /// <summary>True for well-known SIDs that stand for many people (Everyone, Authenticated Users, Users, Interactive, any Domain Users).</summary>
    internal static bool IsBroadPrincipal(string sid) =>
        sid is "S-1-1-0" or "S-1-5-11" or "S-1-5-32-545" or "S-1-5-4" or "S-1-5-32-546" or "S-1-5-7" || sid.EndsWith("-513", StringComparison.Ordinal) || sid.EndsWith("-515", StringComparison.Ordinal);

    [System.Runtime.InteropServices.DllImport("advapi32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern bool LookupAccountSidW(string? systemName, byte[] sid, System.Text.StringBuilder name, ref uint nameLength,
                                                 System.Text.StringBuilder domain, ref uint domainLength, out int use);

    /// <summary>True only when the SID resolves to a single USER account (SidTypeUser): groups, well-known groups, aliases and unresolvable SIDs are not.</summary>
    internal static bool IsSingleUser(SecurityIdentifier sid)
    {
        byte[] bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var name = new System.Text.StringBuilder(256);
        var domain = new System.Text.StringBuilder(256);
        uint nl = 256, dl = 256;
        return LookupAccountSidW(null, bytes, name, ref nl, domain, ref dl, out int use) && use == 1;
    }

    /// <summary>Directory ACL: SYSTEM + Administrators full control, the installing user modify; nobody else.</summary>
    private static void LockDown(string dir, IEnumerable<SecurityIdentifier> users)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        foreach (SecurityIdentifier user in users)
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.Modify, inherit, PropagationFlags.None, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(security);
    }

    /// <summary>The trust record is read-only for the user: only administrators can re-point the runner.</summary>
    private static void LockDownFile(string file)
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));
        new FileInfo(file).SetAccessControl(security);
    }

    private static Result<string, WdiFailure> ReadWhenReady(string file)
    {
        for (int i = 0; ; i++)
        {
            Result<string, WdiFailure> read = Attempt.Get(() => File.ReadAllText(file));
            if (read.IsOk || i >= 20) return read;
            Thread.Sleep(50);        // the runner may still hold the file for a moment
        }
    }

    private static Result<ProcessOutput, WdiFailure> RunSchtasks(params string[] args) => ProcessRunner.Run(Path.Combine(Environment.SystemDirectory, "schtasks.exe"), args);

    /// <summary>As <see cref="RunSchtasks"/>, with a non-zero exit code as a failure.</summary>
    private static Result<WdiFailure> Schtasks(params string[] args) => RunSchtasks(args).Bind(p =>
        Result.FromCondition(p.ExitCode == 0, new WdiFailure(WdiError.Other, p.Output) { ExitCode = p.ExitCode }));
}
