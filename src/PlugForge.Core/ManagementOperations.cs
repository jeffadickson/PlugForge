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
        // Without the device list every package would look unused, so that is a failure, not an empty column.
        if (!AllDevices(logger).TryGetValue(out IReadOnlyList<UsbDevice>? devices, out WdiFailure? notListed)) return notListed;
        if (!DriverStore.List(className, provider, devices).TryGetValue(out DriverStoreListing? listing, out WdiFailure? noStore)) return noStore;
        IReadOnlyList<DriverPackage> packages = ownOnly ? listing.Packages.Where(p => DriverStore.IsOwnProvider(p.Provider)).ToList() : listing.Packages;
        foreach (WdiFailure p in listing.Problems) p.Log(logger, LogLevel.Warning);
        return OperationResult.Ok($"{packages.Count} driver package(s)" +
            (listing.Problems.Count == 0 ? "" : $" ({listing.Problems.Count} problem(s): {string.Join("; ", listing.Problems.Select(p => p.Message))})"), packages);
    }

    /// <summary><c>tree</c>: USB hub/device hierarchy.</summary>
    public static OperationResult Tree(ILogger? logger = null) => UsbTree.Build(logger).Match(
        roots => OperationResult.Ok($"{roots.Count} root(s)", new { text = UsbTree.Render(roots), tree = UsbTree.ToJsonModel(roots) }), f => f);

    /// <summary><c>export</c>: device list as csv or json, to a file or returned inline.</summary>
    public static OperationResult Export(string format, string? path, bool all = false, ILogger? logger = null)
    {
        string fmt = format.Trim().ToLowerInvariant();
        if (fmt is not ("csv" or "json")) return OperationResult.Fail(WdiError.InvalidParam, "format must be csv or json");
        if (!DeviceEnumerator.List(new ListOptions { ListAll = all, ListHubs = all, TrimWhitespace = true }, logger).TryGetValue(out IReadOnlyList<UsbDevice>? found, out WdiFailure? notListed)) return notListed;
        var devices = found.Select(DeviceView.From).ToList();
        string text = fmt == "csv" ? UsbTree.ExportCsv(devices) : UsbTree.ExportJson(devices);
        if (string.IsNullOrWhiteSpace(path))
            return OperationResult.Ok($"{devices.Count} device(s)", fmt == "json" ? new { format = fmt, text = (string?)null, devices = (object?)devices } : new { format = fmt, text = (string?)text, devices = (object?)null });

        if (!Attempt.Get(() => Path.GetFullPath(path)).TryGetValue(out string? full, out WdiFailure? badPath)) return badPath;
        if (Security.ValidateOutputDirectory(Path.GetDirectoryName(full) ?? full).TryGetError(out WdiFailure? refused)) return refused;
        if (!path.EndsWith(".csv", StringComparison.OrdinalIgnoreCase) && !path.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            return OperationResult.Fail(WdiError.InvalidParam, "Export file name must end in .csv or .json");
        return Security.SafeWriteFile(path, new System.Text.UTF8Encoding(false).GetBytes(text)).Match(
            () => OperationResult.Ok($"{devices.Count} device(s) written to {full}", new { format = fmt, path = full, count = devices.Count }), f => f);
    }

    /// <summary><c>inf</c>: INF wizard - generate an INF (no catalog, no installation) for any hardware id.</summary>
    public static OperationResult Inf(DriverRequest r, ILogger? logger = null) =>
        Prepare(r with { NoCat = true, NoSign = true }, logger);

    /// <summary><c>check-updates</c>.</summary>
    public static OperationResult CheckUpdates(ILogger? logger = null)
    {
        if (!GuardrailPolicy.Current.AllowNetwork)
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + GuardrailPolicy.Current.Because("network access is not allowed"));
        return UpdateCheck.CheckAsync().GetAwaiter().GetResult().Match(r => OperationResult.Ok(r.UpdateAvailable
                ? $"A newer Zadig ({r.LatestZadig}) is available than the 2.9 this port derives from: {r.Url}"
                : $"Up to date with upstream Zadig {r.LatestZadig ?? "?"} (libwdi {r.LatestLibwdi}).", r), f => f);
    }

    // ---- mutating -----------------------------------------------------------------------------------------------------
    /// <summary><c>driver-remove</c>: delete a published driver package (pnputil /delete-driver).</summary>
    public static OperationResult RemoveDriverPackage(string publishedName, bool uninstall, bool force, bool dryRun, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        if (!DriverStore.IsValidPublishedName(publishedName))
            return OperationResult.Fail(WdiError.InvalidParam, "Package name must look like oem42.inf");
        if (!AllDevices(logger).Bind(devices => DriverStore.Get(publishedName, devices)).TryGetValue(out DriverPackage? pkg, out WdiFailure? noPackage)) return noPackage;

        string summary = $"remove driver package {pkg.PublishedName} (provider {pkg.Provider ?? "?"}, class {pkg.ClassName ?? "?"}, " +
                         $"used by {pkg.Devices.Count} device(s)){(uninstall ? ", uninstalling from devices" : "")}{(force ? ", forced" : "")}";
        GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluatePackageRemoval(pkg);
        if (!decision.Allowed) return Denied("driver-remove", summary, decision.Reason, logger);
        if (dryRun) return OperationResult.Ok("[dry run] " + summary, new { dryRun = true, package = pkg });

        return Mutate("driver-remove", new JsonObject { ["name"] = publishedName, ["uninstall"] = uninstall, ["force"] = force }, logger, () =>
        {
            if (AuditStart("driver-remove", new { summary, name = publishedName, uninstall, force }, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;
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
        ILogger log = logger ?? NullLogger.Instance;
        return Attempt.Operation(() => RestoreCore(r, dryRun, log));
    }

    private static OperationResult RestoreCore(DriverRequest r, bool dryRun, ILogger logger)
    {
        if (r.Backup is { } bk && bk.StartsWith('-')) return OperationResult.Fail(WdiError.InvalidParam, $"--backup needs a folder, but got '{bk}' (an option?)");
        if (!ResolveConnected(r, logger).TryGetValue(out UsbDevice? device, out WdiFailure? noDevice)) return noDevice;
        if (device.DriverInfPath is null || !DriverStore.IsValidPublishedName(device.DriverInfPath))
            return OperationResult.Ok($"'{device.Description}' already uses a built-in driver ({device.Driver ?? "none"}); nothing to restore.");

        if (!AllDevices(logger).TryGetValue(out IReadOnlyList<UsbDevice>? all, out WdiFailure? notListed)) return notListed;
        if (!DriverStore.Get(device.DriverInfPath, all).TryGetValue(out DriverPackage? bound, out WdiFailure? noPackage)) return noPackage.While("the package bound to the device");
        if (!DriverStore.List(devices: all).TryGetValue(out DriverStoreListing? store, out WdiFailure? noStore)) return noStore;
        var warnings = new List<string>();
        if (store.Problems.Count > 0)
            warnings.Add($"older packages of ours for this device may remain, because {string.Join("; ", store.Problems.Select(p => p.Message))}");

        // Our own older packages for the same hardware id.
        string hwId = UsbIds.FormatHardwareId(device.Vid, device.Pid, device.IsComposite, device.Mi);
        var targets = new List<DriverPackage> { bound };
        foreach (DriverPackage p in store.Packages)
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
            if (Security.ValidateOutputDirectory(backupPath).TryGetError(out WdiFailure? badBackup)) return badBackup;   // dry run applies the same refusals as the real run
            if (Directory.Exists(backupPath) && Directory.EnumerateFileSystemEntries(backupPath).Any())
                return OperationResult.Fail(WdiError.InvalidParam, $"The backup folder must be empty or not exist yet: {backupPath}");
        }
        if (dryRun) return OperationResult.Ok("[dry run] " + summary + (backupPath is null ? " (tip: add --backup DIR to export the packages and certificates first so this can be undone)" : $"; backup would go to {backupPath}"), new { dryRun = true, device = DeviceView.From(device), packages = targets, backupPath });

        return Mutate("restore", RestoreArgs(device, r, backupPath), logger, () =>
        {
            if (AuditStart("restore", new { summary, device = device.DeviceId, packages = targets.Select(t => t.PublishedName) }, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;

            // Optional undo: export what is about to be removed (driver packages via pnputil, certificates as .cer).
            if (backupPath is not null)
            {
                if (BackUp(backupPath, targets, hwId, logger).TryGetError(out WdiFailure? noBackup))
                {
                    AuditLog.Note("restore", "failed", new { summary, reason = noBackup.Message }, logger);
                    return noBackup with { Message = $"Backup failed ({noBackup.Message}); nothing was removed" };
                }
                logger.LogInformation("Backup written to {Dir}", backupPath);
            }

            OperationResult last = OperationResult.Ok("nothing removed");
            for (int i = 0; i < targets.Count; i++)
            {
                last = RunPnputil("restore", $"{summary} [{targets[i].PublishedName}]", ["/delete-driver", targets[i].PublishedName, "/uninstall", "/force"], logger);
                if (!last.Success)
                    return last with { Message = $"{targets[i].PublishedName}: {last.Message} ({i} of {targets.Count} package(s) had been removed before that)" + (backupPath is null ? "" : $" Backup in {backupPath}.") };
            }

            // The packages are gone; anything below that fails leaves something behind and is reported with the result.
            int certs = RemoveDeviceCertificates(hwId, logger, warnings);
            Pnputil.Run("/scan-devices").Match(_ => Result.Ok<WdiFailure>(), f => f.While("Windows was not asked to rescan (unplug and replug the device)")).Tolerate(logger, warnings);
            DriverInstaller.ReenumerateDevice(device.DeviceId, logger).Tolerate(logger, warnings);
            AuditLog.Note("restore", "completed", new { removedPackages = targets.Count, removedCertificates = certs, warnings }, logger);
            return OperationResult.Ok($"Removed {targets.Count} package(s) and {certs} certificate entr{(certs == 1 ? "y" : "ies")}; rescanned." + (backupPath is null ? "" : $" Backup in {backupPath}.") +
                                      string.Concat(warnings.Select(w => " WARNING: " + w)),
                new { summary, packages = targets.Select(t => t.PublishedName), removedCertificates = certs, warnings, output = last.Data });
        });
    }

    /// <summary>
    /// Exports the packages and the device's certificates to <paramref name="backupRoot"/>. Any failure fails the whole backup: a partial one
    /// must never be taken for an undo.
    /// </summary>
    private static Result<WdiFailure> BackUp(string backupRoot, IReadOnlyList<DriverPackage> targets, string hwId, ILogger logger) => Attempt.Run(() =>
    {
        if (Security.ValidateOutputDirectory(backupRoot).TryGetError(out WdiFailure? badPath)) return badPath;
        if (Directory.Exists(backupRoot) && Directory.EnumerateFileSystemEntries(backupRoot).Any())
            return new WdiFailure(WdiError.InvalidParam, $"the backup folder must be empty or not exist yet: {backupRoot}, so nothing pre-planted can be blessed by the integrity manifest");

        // Everything is built in an administrator-only staging folder (nobody can plant a link or a file there), the manifest is computed
        // from THAT, and only then is the result copied to the requested folder with the link-safe copier. The manifest's hash goes into the
        // protected audit log, so restore-backup can later prove the folder is exactly what was exported here.
        if (!Security.CreateAdminStagingDirectory().TryGetValue(out string? stage, out WdiFailure? noStage)) return noStage;
        try
        {
            foreach (DriverPackage t in targets)
                if (Pnputil.Run("/export-driver", t.PublishedName, Path.Combine(stage, Path.GetFileNameWithoutExtension(t.PublishedName))).TryGetError(out WdiFailure? notExported))
                    return notExported.While(t.PublishedName);
            if (Pki.SelfSigner.ExportOurCertificates(Path.Combine(stage, "certificates"), c => IsDeviceCertificate(c.Subject, hwId), direct: true).TryGetError(out WdiFailure? noCertificates))
                return noCertificates.While("certificates");
            if (!BackupManifest.Write(stage, direct: true).TryGetValue(out string? manifestHash, out WdiFailure? noManifest)) return noManifest;

            Directory.CreateDirectory(backupRoot);
            // SafeCopyDirectory re-checks the REAL path after creation: a directory swapped for a junction is refused.
            if (Security.SafeCopyDirectory(stage, backupRoot, anyFileType: true).TryGetError(out WdiFailure? notCopied)) return notCopied;
            if (AuditLog.Record(BackupManifest.AuditAction, "recorded", new { directory = backupRoot, manifestSha256 = manifestHash }, logger).TryGetError(out WdiFailure? notRecorded))
                return notRecorded.While("it could not be recorded in the protected audit log; run `plugforge harden --yes`");
            return BackupManifest.Verify(backupRoot, backupRoot).MapError(f => f.While("the copy does not match what was exported"));
        }
        finally { Attempt.RemoveTemporaryDirectory(stage, logger); }
    });

    private static string[] DeviceCertificateSubjects(string hwId) => [$"CN=USB\\{hwId} (PlugForge autogenerated)", $"CN=USB\\{hwId} (libwdi autogenerated)"];

    private static bool IsDeviceCertificate(string subject, string hwId) => DeviceCertificateSubjects(hwId).Contains(subject, StringComparer.OrdinalIgnoreCase);

    /// <summary>Removes the certificates made for this device's catalogs (our marker is checked before anything is removed). What could not be removed goes to <paramref name="warnings"/>.</summary>
    private static int RemoveDeviceCertificates(string hwId, ILogger logger, List<string> warnings)
    {
        int removed = 0;
        void Count(Result<int, WdiFailure> step) =>
            step.Match(n => { removed += n; return Result.Ok<WdiFailure>(); }, f => f.While("a certificate made for this device may still be trusted (see `plugforge cert-list`)")).Tolerate(logger, warnings);

        foreach (string subject in DeviceCertificateSubjects(hwId))
        {
            Count(Pki.SelfSigner.RemoveFromStore(subject, System.Security.Cryptography.X509Certificates.StoreName.Root));
            Count(Pki.SelfSigner.RemoveFromStore(subject, System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher));
        }

        // WCID certificates (subject USBMS_COMP_*) are shared by every WCID package of that driver: remove them once
        // no remaining package of ours references an MS_COMP_ id. If that cannot be established, they stay and we say so.
        if (!Pki.SelfSigner.ListOurCertificates().TryGetValue(out var certificates, out WdiFailure? notListed)) { Count(notListed); return removed; }
        var shared = certificates.Where(c => c.Subject.Contains("MS_COMP_", StringComparison.OrdinalIgnoreCase)).Select(c => c.Thumbprint).Distinct().ToList();
        if (shared.Count == 0) return removed;
        if (!DriverStore.List().TryGetValue(out DriverStoreListing? store, out WdiFailure? noStore)) { Count(noStore); return removed; }
        if (store.Problems.Count > 0) { Count(store.Problems[0]); return removed; }
        if (!store.Packages.Any(p => DriverStore.IsOwnPackage(p) && p.MatchIds.Any(i => i.StartsWith("MS_COMP_", StringComparison.OrdinalIgnoreCase))))
            foreach (string thumbprint in shared) Count(Pki.SelfSigner.RemoveByThumbprint(thumbprint));
        return removed;
    }

    /// <summary><c>enable</c> / <c>disable</c> / <c>restart</c> / <c>remove-device</c>.</summary>
    public static OperationResult DeviceControl(string action, DriverRequest r, bool dryRun, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        string verb = action switch { "enable" => "/enable-device", "disable" => "/disable-device", "restart" => "/restart-device", "remove" => "/remove-device", _ => "" };
        if (verb.Length == 0) return OperationResult.Fail(WdiError.InvalidParam, "action must be enable, disable, restart or remove");
        if (!ResolveConnected(r, logger).TryGetValue(out UsbDevice? device, out WdiFailure? noDevice)) return noDevice;
        string summary = $"{action} \"{device.Description}\" ({device.VidPid}, {device.DeviceId})";
        GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluateDeviceControl(device, action);
        if (!decision.Allowed) return Denied(action, summary, decision.Reason, logger);
        if (dryRun) return OperationResult.Ok("[dry run] " + summary, new { dryRun = true, device = DeviceView.From(device) });

        string command = action == "remove" ? "remove-device" : action;
        return Mutate(command, DeviceArgs(device), logger, () =>
        {
            if (AuditStart(command, new { summary, device = device.DeviceId }, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;
            return RunPnputil(command, summary, [verb, device.DeviceId!], logger);
        });
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------
    /// <summary>Every connected device. Safety checks count on it being complete, so a listing that failed is a failure, never "none".</summary>
    private static Result<IReadOnlyList<UsbDevice>, WdiFailure> AllDevices(ILogger? logger) =>
        DeviceEnumerator.List(new ListOptions { ListAll = true, ListHubs = true, TrimWhitespace = true }, logger);

    private static Result<UsbDevice, WdiFailure> ResolveConnected(DriverRequest r, ILogger logger)
    {
        if (!DeviceResolver.Resolve(r.DeviceId, r.Vid, r.Pid, r.Mi, null, logger, r.Serial, r.Location).TryGetValue(out DeviceResolver.Resolution? res, out WdiFailure? unresolved)) return unresolved;
        if (!res.Connected || res.Device.DeviceId is null)
            return new WdiFailure(WdiError.NoDevice, "No connected device matches" + (r.Vid is null ? "" : $" {r.Vid:X4}:{r.Pid:X4}") + (r.Mi is null ? "" : $" MI {r.Mi:X2}") + (r.Serial is null ? "" : $" serial '{r.Serial}'") + (r.Location is null ? "" : $" location '{r.Location}'") + (r.DeviceId is null ? "" : $" instance '{r.DeviceId}'") + " (see `list --all`; this command needs a connected device)");
        return res.Device;
    }

    private static JsonObject DeviceArgs(UsbDevice d) => new() { ["device"] = d.DeviceId };

    /// <summary>What the runner is told for a restore: the same scope as asked for here, and the backup first.</summary>
    internal static JsonObject RestoreArgs(UsbDevice d, DriverRequest r, string? backupPath) =>
        new() { ["device"] = d.DeviceId, ["allMatching"] = r.AllMatching, ["backup"] = backupPath };

    private static OperationResult Denied(string action, string summary, string reason, ILogger logger)
    {
        logger.LogDebug("policy denied: {Reason}", reason);
        AuditLog.Note(action, "denied", new { summary, reason }, logger);
        return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + reason, new { summary });
    }

    /// <summary>Runs <paramref name="local"/> when elevated, hands the command to the no-UAC runner when installed, else reports NeedsAdmin.</summary>
    private static OperationResult Mutate(string command, JsonObject args, ILogger logger, Func<OperationResult> local)
    {
        if (SystemInfo.IsElevated()) return local();
        if (!ElevatedRunner.QueryInstalled().TryGetValue(out bool installed, out WdiFailure? unknown))
            return OperationResult.Fail(WdiError.NeedsAdmin, $"This process needs to be run with administrative privileges (and it cannot be told whether the elevated runner is installed: {unknown.Message}).");
        if (!installed)
            return OperationResult.Fail(WdiError.NeedsAdmin, "This process needs to be run with administrative privileges (or install the runner: `plugforge elevated setup`).");
        args["command"] = command;
        return ElevatedRunner.DelegateJson(args, logger);
    }

    private static OperationResult RunPnputil(string action, string summary, string[] args, ILogger logger)
    {
        logger.LogDebug("pnputil {Args}", string.Join(' ', args));
        Result<ProcessOutput, WdiFailure> run = Pnputil.Run(args);
        logger.LogDebug("pnputil: {Result}", run);
        if (!run.TryGetValue(out ProcessOutput? p, out WdiFailure? failed))
        {
            AuditLog.Note(action, "failed", new { summary, code = failed.ExitCode, output = failed.Message }, logger);
            return OperationResult.Fail(failed.Error, failed.Message, new { summary, output = failed.Message });
        }
        bool reboot = p.ExitCode == Pnputil.RebootRequired;
        AuditLog.Note(action, "succeeded", new { summary, code = p.ExitCode, output = p.Output }, logger);
        return OperationResult.Ok(reboot ? "Done; a reboot is required." : "Done.", new { summary, output = p.Output, rebootRequired = reboot });
    }

    /// <summary>
    /// Records the start of a change. When elevated, a change without a durable audit entry is refused: privileged
    /// operations must always leave a trail.
    /// </summary>
    internal static Result<WdiFailure> AuditStart(string action, object details, ILogger? logger)
    {
        if (SystemInfo.IsElevated())
            return AuditLog.Record(action, "started", details, logger).MapError(f => f with
            {
                Error = WdiError.Access,
                Message = $"The audit log is not writable; refusing to make privileged changes without an audit trail (run `plugforge harden`). {f.Message}",
            });
        AuditLog.Note(action, "started", details, logger);
        return Result.Ok<WdiFailure>();
    }
}
