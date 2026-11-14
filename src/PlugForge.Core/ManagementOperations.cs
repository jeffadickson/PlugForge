using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace PlugForge.Core;

/// <summary>Device / driver-store management beyond Zadig's install flow (the features of pnputil, DriverStore Explorer, USBDeview, USB Tree View).</summary>
public static partial class PlugForgeOperations
{
    // ---- read-only ----------------------------------------------------------------------------------------------------
    /// <summary><c>drivers</c>: published driver packages, with the devices using each.</summary>
    public static OperationResult Drivers(string? className = null, string? provider = null, bool ownOnly = false, ILogger? logger = null)
    {
        IReadOnlyList<UsbDevice> devices = SafeList(logger);
        var packages = DriverStore.List(className, provider, devices);
        if (ownOnly) packages = packages.Where(p => DriverStore.IsOwnProvider(p.Provider)).ToList();
        return OperationResult.Ok($"{packages.Count} driver package(s)", packages);
    }

    /// <summary><c>tree</c>: USB hub/device hierarchy.</summary>
    public static OperationResult Tree(ILogger? logger = null)
    {
        var roots = UsbTree.Build();
        return OperationResult.Ok($"{roots.Count} root(s)", new { text = UsbTree.Render(roots), tree = UsbTree.ToJsonModel(roots) });
    }

    /// <summary><c>export</c>: device list as csv or json, to a file or returned inline.</summary>
    public static OperationResult Export(string format, string? path, bool all = false, ILogger? logger = null)
    {
        string fmt = format.Trim().ToLowerInvariant();
        if (fmt is not ("csv" or "json")) return OperationResult.Fail(WdiError.InvalidParam, "format must be csv or json");
        var devices = DeviceEnumerator.List(new ListOptions { ListAll = all, ListHubs = all, TrimWhitespace = true }, logger).Select(DeviceView.From).ToList();
        string text = fmt == "csv" ? UsbTree.ExportCsv(devices) : UsbTree.ExportJson(devices);
        if (!string.IsNullOrWhiteSpace(path))
        {
            try
            {
                Security.ValidateOutputDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                if (!path.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) && !path.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                    return OperationResult.Fail(WdiError.InvalidParam, "Export file name must end in .csv or .json");
            }
            catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
        }
        if (string.IsNullOrWhiteSpace(path))
            return OperationResult.Ok($"{devices.Count} device(s)", fmt == "json" ? new { format = fmt, text = (string?)null, devices = (object?)devices } : new { format = fmt, text = (string?)text, devices = (object?)null });
        try
        {
            Security.SafeWriteFile(path, new System.Text.UTF8Encoding(false).GetBytes(text));
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return OperationResult.Fail(WdiError.Access, ex.Message);
        }
        return OperationResult.Ok($"{devices.Count} device(s) written to {Path.GetFullPath(path)}", new { format = fmt, path = Path.GetFullPath(path), count = devices.Count });
    }

    /// <summary><c>inf</c>: INF wizard - generate an INF (no catalog, no installation) for any hardware id.</summary>
    public static OperationResult Inf(DriverRequest r, ILogger? logger = null) =>
        Prepare(r with { NoCat = true, NoSign = true }, logger);

    /// <summary><c>check-updates</c>.</summary>
    public static OperationResult CheckUpdates(ILogger? logger = null)
    {
        if (!GuardrailPolicy.Current.AllowNetwork)
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: network access is not allowed");
        try
        {
            UpdateCheck.Result r = UpdateCheck.CheckAsync().GetAwaiter().GetResult();
            string msg = r.UpdateAvailable
                ? $"A newer Zadig ({r.LatestZadig}) is available than the 2.9 this port derives from: {r.Url}"
                : $"Up to date with upstream Zadig {r.LatestZadig ?? "?"} (libwdi {r.LatestLibwdi}).";
            return OperationResult.Ok(msg, r);
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }

    // ---- mutating -----------------------------------------------------------------------------------------------------
    /// <summary><c>driver-remove</c>: delete a published driver package (pnputil /delete-driver).</summary>
    public static OperationResult RemoveDriverPackage(string publishedName, bool uninstall, bool force, bool dryRun, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        if (!DriverStore.IsValidPublishedName(publishedName))
            return OperationResult.Fail(WdiError.InvalidParam, "Package name must look like oem42.inf");
        DriverPackage? pkg = DriverStore.Get(publishedName, SafeList(logger));
        if (pkg is null) return OperationResult.Fail(WdiError.NotFound, $"{publishedName} is not in the driver store");

        string summary = $"remove driver package {pkg.PublishedName} (provider {pkg.Provider ?? "?"}, class {pkg.ClassName ?? "?"}, " +
                         $"used by {pkg.Devices.Count} device(s)){(uninstall ? ", uninstalling from devices" : "")}{(force ? ", forced" : "")}";
        GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluatePackageRemoval(pkg);
        if (!decision.Allowed) return Denied("driver-remove", summary, decision.Reason, logger);
        if (dryRun) return OperationResult.Ok("[dry run] " + summary, new { dryRun = true, package = pkg });

        return Mutate("driver-remove", new JsonObject { ["name"] = publishedName, ["uninstall"] = uninstall, ["force"] = force }, logger, () =>
        {
            if (AuditStart("driver-remove", new { summary, name = publishedName, uninstall, force }, logger) is { } auditFail) return auditFail;
            var args = new List<string> { "/delete-driver", pkg.PublishedName };
            if (uninstall) args.Add("/uninstall");
            if (force) args.Add("/force");
            return RunPnputil("driver-remove", summary, args.ToArray(), logger);
        });
    }

    /// <summary>
    /// <c>restore</c>: put a device back on its default (in-box / Windows Update) driver. Removes the package bound to the
    /// device AND any older package of ours published for the same hardware id (every install publishes a fresh oemNN.inf,
    /// and PnP would otherwise rebind an older one), then the self-signed certificate made for that device, then rescans.
    /// </summary>
    public static OperationResult Restore(DriverRequest r, bool dryRun, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        try
        {
            if (r.Backup is { } bk && bk.StartsWith('-')) return OperationResult.Fail(WdiError.InvalidParam, $"--backup needs a folder, but got '{bk}' (an option?)");
            UsbDevice device = ResolveConnected(r, logger);
            if (device.DriverInfPath is null || !DriverStore.IsValidPublishedName(device.DriverInfPath))
                return OperationResult.Ok($"'{device.Description}' already uses a built-in driver ({device.Driver ?? "none"}); nothing to restore.");

            IReadOnlyList<UsbDevice> all = SafeList(logger);
            DriverPackage? bound = DriverStore.Get(device.DriverInfPath, all);
            if (bound is null) return OperationResult.Fail(WdiError.NotFound, $"The bound package {device.DriverInfPath} is not in the driver store");

            // Our own older packages for the same hardware id.
            string hwId = UsbIds.FormatHardwareId(device.Vid, device.Pid, device.IsComposite, device.Mi);
            var targets = new List<DriverPackage> { bound };
            foreach (DriverPackage p in DriverStore.List(devices: all))
            {
                if (string.Equals(p.PublishedName, bound.PublishedName, StringComparison.OrdinalIgnoreCase)) continue;
                if (DriverStore.IsOwnPackage(p) && DriverStore.MatchesHardwareId(p.MatchIds, hwId)) targets.Add(p);
            }

            // /uninstall strips EVERY device using a package, not just this one: refuse to do that silently.
            var affected = targets.SelectMany(t => t.Devices).Distinct().ToList();
            if (affected.Count > 1 && !r.AllMatching)
                return OperationResult.Fail(WdiError.InvalidParam,
                    $"Removing {string.Join(", ", targets.Select(t => t.PublishedName))} also removes the driver from {affected.Count} devices ({string.Join("; ", affected)}). " +
                    "Re-run with --all-matching (JSON \"allMatching\": true) to restore all of them.", new { devices = affected });

            string summary = $"restore default driver for \"{device.Description}\" ({device.VidPid}): remove {string.Join(", ", targets.Select(t => t.PublishedName))} " +
                             $"(provider {bound.Provider ?? "?"}), the self-signed certificate for it, and rescan";
            GuardrailPolicy.Decision d1 = GuardrailPolicy.Current.EvaluateDeviceControl(device, "restore");
            if (!d1.Allowed) return Denied("restore", summary, d1.Reason, logger);
            foreach (DriverPackage t in targets)
            {
                GuardrailPolicy.Decision d2 = GuardrailPolicy.Current.EvaluatePackageRemoval(t);
                if (!d2.Allowed) return Denied("restore", summary, d2.Reason, logger);
            }
            string? backupPath = string.IsNullOrWhiteSpace(r.Backup) ? null : Path.GetFullPath(r.Backup!);
            if (backupPath is not null)
            {
                Security.ValidateOutputDirectory(backupPath);   // dry run applies the same refusals as the real run
                if (Directory.Exists(backupPath) && Directory.EnumerateFileSystemEntries(backupPath).Any())
                    return OperationResult.Fail(WdiError.InvalidParam, $"The backup folder must be empty or not exist yet: {backupPath}");
            }
            if (dryRun) return OperationResult.Ok("[dry run] " + summary + (backupPath is null ? " (tip: add --backup DIR to export the packages and certificates first so this can be undone)" : $"; backup would go to {backupPath}"), new { dryRun = true, device = DeviceView.From(device), packages = targets, backupPath });

            JsonObject args = DeviceArgs(device);
            return Mutate("restore", args, logger, () =>
            {
                if (AuditStart("restore", new { summary, device = device.DeviceId, packages = targets.Select(t => t.PublishedName) }, logger) is { } auditFail) return auditFail;
                // Optional undo: export what is about to be removed (driver packages via pnputil, certificates as .cer).
                string? backedUp = null;
                if (!string.IsNullOrWhiteSpace(r.Backup))
                {
                    Security.ValidateOutputDirectory(r.Backup!);
                    string backupRoot = Path.GetFullPath(r.Backup!);
                    if (!SystemInfo.IsElevated()) return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required.");
                    if (Directory.Exists(backupRoot) && Directory.EnumerateFileSystemEntries(backupRoot).Any())
                        return OperationResult.Fail(WdiError.InvalidParam, $"The backup folder must be empty or not exist yet: {backupRoot} (so nothing pre-planted can be blessed by the integrity manifest)");

                    // Everything is built in an administrator-only staging folder (nobody can plant a link or a file there), the manifest is computed
                    // from THAT, and only then is the result copied to the requested folder with the link-safe copier. The manifest's hash goes into the
                    // protected audit log, so restore-backup can later prove the folder is exactly what was exported here.
                    string exportStage = Security.CreateAdminStagingDirectory();
                    try
                    {
                        foreach (DriverPackage t in targets)
                        {
                            string name = Path.GetFileNameWithoutExtension(t.PublishedName);
                            (int code, string output) = Pnputil.Run("/export-driver", t.PublishedName, Path.Combine(exportStage, name));
                            if (!Pnputil.Succeeded(code))
                                return OperationResult.Fail(WdiError.Io, $"Backup of {t.PublishedName} failed ({Pnputil.ExitCodeText(code)}: {output}); nothing was removed");
                        }
                        try
                        {
                            Pki.SelfSigner.ExportOurCertificates(Path.Combine(exportStage, "certificates"),
                                c => string.Equals(c.Subject, $"CN=USB\\{hwId} (PlugForge autogenerated)", StringComparison.OrdinalIgnoreCase)
                                  || string.Equals(c.Subject, $"CN=USB\\{hwId} (libwdi autogenerated)", StringComparison.OrdinalIgnoreCase), direct: true);
                        }
                        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException or IOException)
                        {
                            logger.LogWarning("Certificate backup failed: {Message}", ex.Message);
                        }
                        string manifestHash = BackupManifest.Write(exportStage, direct: true);
                        Directory.CreateDirectory(backupRoot);
                        Security.ValidateOutputDirectory(backupRoot);   // re-check the REAL path after creation: a directory swapped for a junction is refused
                        Security.SafeCopyDirectory(exportStage, backupRoot, anyFileType: true);
                        if (!AuditLog.Write(BackupManifest.AuditAction, "recorded", new { directory = backupRoot, manifestSha256 = manifestHash }, logger))
                            return OperationResult.Fail(WdiError.Access, "The backup could not be recorded in the protected audit log (run `plugforge harden --yes`); nothing was removed");
                        if (BackupManifest.Verify(backupRoot, backupRoot) is { } copyProblem)
                            return OperationResult.Fail(WdiError.Io, $"The backup copy does not match what was exported ({copyProblem}); nothing was removed");
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        return OperationResult.Fail(WdiError.Io, $"Backup failed ({ex.Message}); nothing was removed");
                    }
                    finally
                    {
                        try { Directory.Delete(exportStage, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                    }
                    backedUp = backupRoot;
                    logger.LogInformation("Backup written to {Dir}", backupRoot);
                }

                OperationResult last = OperationResult.Ok("nothing removed");
                foreach (DriverPackage t in targets)
                {
                    last = RunPnputil("restore", $"{summary} [{t.PublishedName}]", ["/delete-driver", t.PublishedName, "/uninstall", "/force"], logger);
                    if (!last.Success) return last;
                }

                // The certificate made for this device's catalog (our marker is checked before anything is removed).
                int certs = 0;
                try
                {
                    string subject = $"CN=USB\\{hwId} (PlugForge autogenerated)";
                    string legacy = $"CN=USB\\{hwId} (libwdi autogenerated)";
                    foreach (string s in new[] { subject, legacy })
                        certs += Pki.SelfSigner.RemoveFromStore(s, System.Security.Cryptography.X509Certificates.StoreName.Root)
                               + Pki.SelfSigner.RemoveFromStore(s, System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher);

                    // WCID certificates (subject USBMS_COMP_*) are shared by every WCID package of that driver: remove them once
                    // no remaining package of ours references an MS_COMP_ id.
                    bool wcidStillUsed = DriverStore.List().Any(p => DriverStore.IsOwnPackage(p) && p.MatchIds.Any(i => i.StartsWith("MS_COMP_", StringComparison.OrdinalIgnoreCase)));
                    if (!wcidStillUsed)
                        foreach (var c in Pki.SelfSigner.ListOurCertificates().Where(c => c.Subject.Contains("MS_COMP_", StringComparison.OrdinalIgnoreCase)))
                            certs += Pki.SelfSigner.RemoveByThumbprint(c.Thumbprint);
                }
                catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
                {
                    logger.LogWarning("Could not remove the device certificate: {Message}", ex.Message);
                }

                Pnputil.Run("/scan-devices");
                DriverInstaller.ReenumerateDevice(device.DeviceId, logger);
                AuditLog.Write("restore", "completed", new { removedPackages = targets.Count, removedCertificates = certs }, logger);
                return OperationResult.Ok($"Removed {targets.Count} package(s) and {certs} certificate entr{(certs == 1 ? "y" : "ies")}; rescanned." + (backedUp is null ? "" : $" Backup in {backedUp}."),
                    new { summary, packages = targets.Select(t => t.PublishedName), removedCertificates = certs, output = last.Data });
            });
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }


    /// <summary><c>enable</c> / <c>disable</c> / <c>restart</c> / <c>remove-device</c>.</summary>
    public static OperationResult DeviceControl(string action, DriverRequest r, bool dryRun, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        string verb = action switch { "enable" => "/enable-device", "disable" => "/disable-device", "restart" => "/restart-device", "remove" => "/remove-device", _ => "" };
        if (verb.Length == 0) return OperationResult.Fail(WdiError.InvalidParam, "action must be enable, disable, restart or remove");
        try
        {
            UsbDevice device = ResolveConnected(r, logger);
            string summary = $"{action} \"{device.Description}\" ({device.VidPid}, {device.DeviceId})";
            GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluateDeviceControl(device, action);
            if (!decision.Allowed) return Denied(action, summary, decision.Reason, logger);
            if (dryRun) return OperationResult.Ok("[dry run] " + summary, new { dryRun = true, device = DeviceView.From(device) });

            string command = action == "remove" ? "remove-device" : action;
            return Mutate(command, DeviceArgs(device), logger, () =>
            {
                if (AuditStart(command, new { summary, device = device.DeviceId }, logger) is { } auditFail) return auditFail;
                return RunPnputil(command, summary, [verb, device.DeviceId!], logger);
            });
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------
    private static IReadOnlyList<UsbDevice> SafeList(ILogger? logger)
    {
        try { return DeviceEnumerator.List(new ListOptions { ListAll = true, ListHubs = true, TrimWhitespace = true }, logger); }
        catch (WdiException ex) when (ex.Error == WdiError.NoDevice) { return []; }
    }

    private static UsbDevice ResolveConnected(DriverRequest r, ILogger logger)
    {
        DeviceResolver.Resolution res = DeviceResolver.Resolve(r.DeviceId, r.Vid, r.Pid, r.Mi, null, logger, r.Serial, r.Location);
        if (!res.Connected || res.Device.DeviceId is null)
            throw new WdiException(WdiError.NoDevice, "No connected device matches" + (r.Vid is null ? "" : $" {r.Vid:X4}:{r.Pid:X4}") + (r.Mi is null ? "" : $" MI {r.Mi:X2}") + (r.Serial is null ? "" : $" serial '{r.Serial}'") + (r.Location is null ? "" : $" location '{r.Location}'") + (r.DeviceId is null ? "" : $" instance '{r.DeviceId}'") + " (see `list --all`; this command needs a connected device)");
        return res.Device;
    }

    private static JsonObject DeviceArgs(UsbDevice d) => new() { ["device"] = d.DeviceId };

    private static OperationResult Denied(string action, string summary, string reason, ILogger logger)
    {
        logger.LogDebug("policy denied: {Reason}", reason);
        AuditLog.Write(action, "denied", new { summary, reason }, logger);
        return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + reason, new { summary });
    }

    /// <summary>Runs <paramref name="local"/> when elevated, hands the command to the no-UAC runner when installed, else reports NeedsAdmin.</summary>
    private static OperationResult Mutate(string command, JsonObject args, ILogger logger, Func<OperationResult> local)
    {
        if (SystemInfo.IsElevated()) return local();
        if (ElevatedRunner.IsInstalled)
        {
            args["command"] = command;
            return ElevatedRunner.DelegateJson(args, logger);
        }
        return OperationResult.Fail(WdiError.NeedsAdmin, "This process needs to be run with administrative privileges (or install the runner: `plugforge elevated setup`).");
    }

    private static OperationResult RunPnputil(string action, string summary, string[] args, ILogger logger)
    {
        logger.LogDebug("pnputil {Args}", string.Join(' ', args));
        (int code, string output) = Pnputil.Run(args);
        logger.LogDebug("pnputil exit {Code}: {Output}", code, output);
        bool ok = Pnputil.Succeeded(code);
        AuditLog.Write(action, ok ? "succeeded" : "failed", new { summary, code, output }, logger);
        string message = ok ? (code == 3010 ? "Done; a reboot is required." : "Done.") : $"{Pnputil.ExitCodeText(code)}: {output}";
        return ok ? OperationResult.Ok(message, new { summary, output, rebootRequired = code == 3010 })
                  : OperationResult.Fail(code == 5 ? WdiError.NeedsAdmin : WdiError.Other, message, new { summary, output });
    }

    /// <summary>
    /// Records the start of a change. When elevated, a change without a durable audit entry is refused: privileged
    /// operations must always leave a trail.
    /// </summary>
    internal static OperationResult? AuditStart(string action, object details, ILogger? logger)
    {
        bool ok = AuditLog.Write(action, "started", details, logger);
        return !ok && SystemInfo.IsElevated()
            ? OperationResult.Fail(WdiError.Access, "The audit log is not writable; refusing to make privileged changes without an audit trail (run `plugforge harden`).")
            : null;
    }
}
