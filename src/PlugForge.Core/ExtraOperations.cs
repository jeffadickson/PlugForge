using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using PlugForge.Core.Pki;

namespace PlugForge.Core;

/// <summary>Pack verification, certificate lifecycle and audit verification.</summary>
public static partial class PlugForgeOperations
{
    /// <summary><c>pack-verify</c>: check a libusb0 / libusbK driver pack layout and print SHA-256 hashes so they can be compared with the vendor's release.</summary>
    public static OperationResult VerifyPack(string dir) => Attempt.Operation(() =>
    {
        if (Security.ValidateInputPath(dir, "driver pack").TryGetError(out WdiFailure? badPath)) return badPath;
        if (!Directory.Exists(dir)) return OperationResult.Fail(WdiError.NotFound, $"'{dir}' is not a directory");

        string native = SystemInfo.NativeArchFolder();
        var report = new List<object>();
        bool anyUsable = false;
        foreach (DriverType type in new[] { DriverType.LibUsb0, DriverType.LibUsbK })
        {
            bool ok = true;
            var missing = new List<string>();
            foreach (string f in DriverPackager.RequiredPackFiles(type, native))
                if (!File.Exists(Path.Combine(dir, native, f))) { ok = false; missing.Add($"{native}\\{f}"); }
            report.Add(new { driver = type.ToString(), architecture = native, usable = ok, missing });
            anyUsable |= ok;
        }

        var files = new List<object>();
        var unreadable = new List<string>();
        // Enumerate defensively: a directory that is not a driver pack (or has locked files) must give a verdict, not a crash.
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (string f in Directory.EnumerateFiles(dir, "*", options).Take(500))
        {
            string ext = Path.GetExtension(f).ToLowerInvariant();
            if (ext is not (".sys" or ".dll" or ".exe" or ".inf" or ".cat")) continue;
            if (Attempt.Get(() =>
                {
                    using FileStream s = File.OpenRead(f);
                    return new { file = Path.GetRelativePath(dir, f), bytes = s.Length, sha256 = Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant() };
                }).TryGetOk(out var hashed)) files.Add(hashed);
            else unreadable.Add(Path.GetRelativePath(dir, f));
        }
        // Success means at least one of the two drivers is fully present for this machine; otherwise CI must see a failure.
        var data = new { directory = Path.GetFullPath(dir), drivers = report, files, unreadable };
        return anyUsable
            ? OperationResult.Ok("Pack is complete for at least one driver on this architecture", data)
            : OperationResult.Fail(WdiError.NotFound, "Pack is incomplete for this architecture (see drivers[].missing)", data);
    });

    /// <summary><c>cert-list</c>.</summary>
    public static OperationResult CertList() => SelfSigner.ListOurCertificates().Match(certs =>
        OperationResult.Ok($"{certs.Count} certificate entr{(certs.Count == 1 ? "y" : "ies")} ({certs.Select(c => c.Thumbprint).Distinct().Count()} distinct certificate(s), one entry per machine store) created by PlugForge/libwdi are trusted machine-wide", certs), f => f);

    /// <summary>
    /// The <c>USB\VID_xxxx&amp;PID_xxxx[&amp;MI_xx]</c> hardware ids a set of INF files declares. One file that cannot be read fails the whole
    /// question: its ids would otherwise escape the policy's device lists.
    /// </summary>
    internal static Result<HashSet<string>, WdiFailure> UsbHardwareIdsIn(IEnumerable<string> infFiles)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rx = new System.Text.RegularExpressions.Regex(@"USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(&MI_[0-9A-Fa-f]{2})?", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        foreach (string f in infFiles)
        {
            if (!Attempt.Get($"cannot check which devices '{f}' is for", () => File.ReadAllText(f)).TryGetValue(out string? text, out WdiFailure? unreadable)) return unreadable;
            foreach (System.Text.RegularExpressions.Match m in rx.Matches(text)) ids.Add(m.Value);
        }
        return ids;
    }

    /// <summary>Applies the guardrail policy's device lists to every VID:PID the INFs declare. Returns the first refusal, or null.</summary>
    private static string? DevicePolicyProblem(IEnumerable<string> hardwareIds)
    {
        foreach (string id in hardwareIds)
        {
            var m = System.Text.RegularExpressions.Regex.Match(id, @"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
            if (!m.Success) continue;
            GuardrailPolicy.Decision d = GuardrailPolicy.Current.EvaluateUsbId(Convert.ToInt32(m.Groups[1].Value, 16), Convert.ToInt32(m.Groups[2].Value, 16));
            if (!d.Allowed) return d.Reason;
        }
        return null;
    }
    /// <summary>
    /// <c>restore-backup</c>: the undo for <c>restore --backup DIR</c>. Re-imports the saved certificates into Root and TrustedPublisher
    /// (only certificates of the exact shape PlugForge/libwdi generate) and re-adds each saved driver package with <c>pnputil /add-driver /install</c>.
    /// Without confirmation it only previews. Needs an elevated prompt; widens machine trust, so it is a human-only command.
    /// </summary>
    public static OperationResult RestoreBackup(string directory, bool confirm, ILogger? logger = null)
    {
        ILogger log = logger ?? NullLogger.Instance;
        return Attempt.Operation(() => RestoreBackupCore(directory, confirm, log));
    }

    private static OperationResult RestoreBackupCore(string directory, bool confirm, ILogger logger)
    {
        if (directory.StartsWith('-')) return OperationResult.Fail(WdiError.InvalidParam, "The backup folder looks like an option; pass the folder that restore --backup wrote");
        if (Security.ValidateInputPath(directory, "backup folder").TryGetError(out WdiFailure? badPath)) return badPath;
        string root = Path.GetFullPath(directory);
        if (!Directory.Exists(root)) return OperationResult.Fail(WdiError.NotFound, $"Backup folder not found: {root}");

        string certDir = Path.Combine(root, "certificates");
        string[] certFiles = Directory.Exists(certDir) ? Directory.GetFiles(certDir, "*.cer") : [];
        string[] infs = Directory.GetDirectories(root, "oem*").OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
            .SelectMany(d => Directory.GetFiles(d, "*.inf")).ToArray();
        if (infs.Length == 0) return OperationResult.Fail(WdiError.NotFound, $"No saved driver packages (oemNN\\*.inf) in {root}");

        string summary = $"re-add {infs.Length} driver package(s) and {certFiles.Length} certificate(s) from {root}";
        if (!UsbHardwareIdsIn(infs).TryGetValue(out HashSet<string>? declaredIds, out WdiFailure? unreadableInf)) return unreadableInf;
        if (DevicePolicyProblem(declaredIds) is { } blockedBy)
        {
            AuditLog.Note("restore-backup", "denied", new { directory = root, reason = blockedBy }, logger);
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + blockedBy);
        }
        if (GuardrailPolicy.Current.ReadOnly) return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + GuardrailPolicy.Current.ReadOnlyReason);
        if (certFiles.Length > 0)
        {
            GuardrailPolicy.Decision d = GuardrailPolicy.Current.EvaluateTrustCertificate();
            if (!d.Allowed)
            {
                AuditLog.Note("restore-backup", "denied", new { directory = root, reason = d.Reason }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + d.Reason);
            }
        }
        if (!confirm)
        {
            string? why = BackupManifest.Verify(root, root).Match(() => (string?)null, f => f.Message);
            return OperationResult.Ok("Preview only (pass --yes to apply): " + summary +
                    (why is null ? " [backup verified against this machine's audit log]" : $" [NOT restorable: {why}]"),
                new { dryRun = true, directory = root, packages = infs, certificates = certFiles, authentic = why is null, problem = why });
        }
        if (!SystemInfo.IsElevated()) return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required.");
        // The backup anchor is only as strong as the audit log: before `harden`, any user can append entries to it.
        string auditDir = Path.GetDirectoryName(AuditLog.PrimaryPath)!;
        if (!Directory.Exists(auditDir) || !Security.IsAdminOnlyWritable(auditDir))
            return OperationResult.Fail(WdiError.PolicyDenied, "The audit log folder is not administrator-only, so a backup cannot be authenticated; run `plugforge harden --yes` first");
        if (AuditStart("restore-backup", new { summary, directory = root }, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;

        // The folder may be user-writable. Copy it into an administrator-only staging folder FIRST, then verify the COPY against the manifest whose
        // hash is anchored in the protected audit log, and install only from the verified copy (nothing can change between check and use).
        if (!Security.CreateAdminStagingDirectory().TryGetValue(out string? stage, out WdiFailure? noStage)) return noStage;
        try
        {
            foreach (string f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                string dest = Path.Combine(stage, Path.GetRelativePath(root, f));
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                using FileStream src = new(f, FileMode.Open, FileAccess.Read, FileShare.Read);
                using FileStream dst = new(dest, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                src.CopyTo(dst);
            }
            if (BackupManifest.Verify(stage, root).TryGetError(out WdiFailure? bad))
            {
                AuditLog.Note("restore-backup", "denied", new { directory = root, reason = bad.Message }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Backup refused: " + bad.Message);
            }

            string[] stagedCerts = Directory.Exists(Path.Combine(stage, "certificates")) ? Directory.GetFiles(Path.Combine(stage, "certificates"), "*.cer") : [];
            string[] stagedInfs = Directory.GetDirectories(stage, "oem*").OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
                .SelectMany(d => Directory.GetFiles(d, "*.inf")).ToArray();
            // The policy's device lists apply to the verified (staged) INFs too, not only to the folder as it was when previewed.
            if (!UsbHardwareIdsIn(stagedInfs).TryGetValue(out HashSet<string>? restoredIds, out WdiFailure? unreadableCopy)) return unreadableCopy;
            if (DevicePolicyProblem(restoredIds) is { } stagedBlock)
            {
                AuditLog.Note("restore-backup", "denied", new { directory = root, reason = stagedBlock }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + stagedBlock);
            }

            // What was there before this restore: rollback may only remove what appeared during it (diff the stores; never parse pnputil's text).
            // Without both lists a rollback would be guesswork, so nothing is changed.
            if (!SelfSigner.ListOurCertificates().TryGetValue(out var certsBefore, out WdiFailure? noCertList)) return noCertList;
            if (!DriverStore.PublishedNames().TryGetValue(out IReadOnlyList<string>? packagesBefore, out WdiFailure? noStoreList)) return noStoreList;
            var undo = new RestoreUndo(certsBefore.Select(c => c.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase),
                packagesBefore.ToHashSet(StringComparer.OrdinalIgnoreCase), restoredIds, []);

            int certsAdded = 0;
            var skipped = new List<string>();
            foreach (string f in stagedCerts)
            {
                if (TrustSavedCertificate(f, undo).TryGetValue(out bool ours, out WdiFailure? notTrusted))
                {
                    if (ours) certsAdded++;
                    else skipped.Add($"{Path.GetFileName(f)} is not a certificate PlugForge/libwdi generated, so it was not trusted");
                    continue;
                }
                return RollBack(undo, $"certificate {Path.GetFileName(f)} could not be trusted again: {notTrusted.Message}", logger);
            }
            foreach (string s in skipped) logger.LogWarning("{Message}", s);

            var results = new List<object>();
            foreach (string inf in stagedInfs)
            {
                string name = Path.GetRelativePath(stage, inf);
                if (!Pnputil.Run("/add-driver", inf, "/install").TryGetValue(out ProcessOutput? added, out WdiFailure? notAdded))
                    return RollBack(undo, $"pnputil /add-driver {name} failed ({notAdded.Message})", logger);
                results.Add(new { inf = name, exitCode = added.ExitCode, ok = true });
            }
            AuditLog.Note("restore-backup", "succeeded", new { packages = stagedInfs.Length, certsAdded, skipped }, logger);
            return OperationResult.Ok($"Re-added {stagedInfs.Length} driver package(s) and {certsAdded} certificate(s) from {root}." + string.Concat(skipped.Select(s => $" WARNING: {s}.")),
                new { packages = results, certificates = certsAdded, skipped });
        }
        finally { Attempt.RemoveTemporaryDirectory(stage, logger); }
    }

    /// <summary>What a running <c>restore-backup</c> needs to take itself back.</summary>
    private sealed record RestoreUndo(HashSet<string> CertificatesBefore, HashSet<string> PackagesBefore, HashSet<string> RestoredIds, List<string> AddedThumbprints);

    /// <summary>Trusts one saved certificate again. False: it is not of the shape PlugForge/libwdi generate, and was left alone.</summary>
    private static Result<bool, WdiFailure> TrustSavedCertificate(string file, RestoreUndo undo) => Attempt.Run<bool>(() =>
    {
        using X509Certificate2 c = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(file));
        if (!SelfSigner.IsOurCertificate(c)) return false;
        // Noted before the first store is touched: a certificate that only reached one store must be rolled back too.
        if (!undo.CertificatesBefore.Contains(c.Thumbprint)) undo.AddedThumbprints.Add(c.Thumbprint);
        return SelfSigner.AddToStore(c, StoreName.Root).Bind(() => SelfSigner.AddToStore(c, StoreName.TrustedPublisher)).Bind(() => Result.Ok<bool, WdiFailure>(true));
    });

    /// <summary>
    /// Takes back what the restore did: the packages that appeared (uninstalled from their devices, so the in-box driver returns), then the trust it granted.
    /// Only packages that appeared during this restore AND declare one of the restored hardware ids: an unrelated package that something else
    /// staged in the meantime (Windows Update, another installer) is never touched. Every step that did not work is in the returned message.
    /// </summary>
    private static OperationResult RollBack(RestoreUndo undo, string why, ILogger logger)
    {
        int packagesRemoved = 0, certsRemoved = 0;
        var left = new List<string>();
        if (DriverStore.PublishedNames().Bind(names => DriverStore.List().Map(store => (names, store))).TryGetValue(out var now, out WdiFailure? unknown))
        {
            var readable = now.store.Packages.ToDictionary(p => p.PublishedName, StringComparer.OrdinalIgnoreCase);
            foreach (string name in now.names.Where(n => !undo.PackagesBefore.Contains(n)))
            {
                if (!readable.TryGetValue(name, out DriverPackage? p)) { left.Add($"{name} appeared but cannot be read"); continue; }
                if (!p.MatchIds.Any(undo.RestoredIds.Contains)) continue;
                if (Pnputil.Run("/delete-driver", name, "/uninstall", "/force").TryGetError(out WdiFailure? kept)) left.Add($"{name}: {kept.Message}");
                else packagesRemoved++;
            }
        }
        else left.Add("the packages it added could not be determined: " + unknown.Message);

        var stillTrusted = new List<string>();
        if (left.Count == 0)
            foreach (string t in undo.AddedThumbprints)
            {
                if (SelfSigner.RemoveByThumbprint(t).TryGetError(out WdiFailure? kept)) stillTrusted.Add($"{t} ({kept.Message})");
                else certsRemoved++;
            }

        AuditLog.Note("restore-backup", "failed", new { reason = why, packagesRemoved, packagesLeft = left, certsRemoved, stillTrusted }, logger);
        return OperationResult.Fail(WdiError.Io, $"{why}. Rolled back: {packagesRemoved} package(s) and {certsRemoved} certificate(s)." +
            (left.Count > 0 ? $" NOT rolled back: {string.Join("; ", left)}; the certificates they need were left in place (see `plugforge drivers` and `plugforge cert-list`)." : "") +
            (stillTrusted.Count > 0 ? $" WARNING: still trusted: {string.Join("; ", stillTrusted)}; remove with `plugforge cert-cleanup`." : "") +
            " If the saved certificate has expired, run `plugforge install` again instead (see DEPLOYMENT.md).");
    }

    /// <summary><c>cert-cleanup</c>: remove our self-signed certificates from the machine Root / TrustedPublisher stores.</summary>
    public static OperationResult CertCleanup(string? thumbprint, bool all, bool confirm, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        if (thumbprint is null == !all)
            return OperationResult.Fail(WdiError.InvalidParam, "Specify exactly one of thumbprint or all");
        if (GuardrailPolicy.Current.ReadOnly)
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + GuardrailPolicy.Current.ReadOnlyReason);
        // Previewing only reads the stores; changing them needs an elevated process.
        if (confirm && !SystemInfo.IsElevated())
            return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required to change machine certificate stores");

        if (!SelfSigner.ListOurCertificates().TryGetValue(out var trusted, out WdiFailure? notListed)) return notListed;
        var matching = trusted.Where(c => all || string.Equals(c.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase)).ToList();
        var targets = matching.Select(c => c.Thumbprint).Distinct().ToList();
        if (!confirm)
        {
            string lines = string.Join(Environment.NewLine, targets.Select(t =>
                $"  {t}  {matching.First(c => c.Thumbprint == t).Subject}  [{string.Join(", ", matching.Where(c => c.Thumbprint == t).Select(c => c.Store))}]"));
            return OperationResult.Ok(targets.Count == 0
                    ? "Preview only: no PlugForge/libwdi certificates are trusted on this machine."
                    : $"Preview only (pass --yes to remove): {targets.Count} certificate(s):{Environment.NewLine}{lines}",
                new { dryRun = true, thumbprints = targets });
        }
        if (AuditStart("cert-cleanup", new { thumbprints = targets }, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;
        int removed = 0;
        var stillTrusted = new List<string>();
        foreach (string t in targets)     // one that cannot be removed does not protect the others
        {
            if (SelfSigner.RemoveByThumbprint(t).TryGetValue(out int n, out WdiFailure? kept)) removed += n;
            else stillTrusted.Add($"{t}: {kept.Message}");
        }
        AuditLog.Note("cert-cleanup", stillTrusted.Count == 0 ? "succeeded" : "failed", new { removed, stillTrusted }, logger);
        string message = $"Removed {removed} certificate entr{(removed == 1 ? "y" : "ies")}.";
        return stillTrusted.Count == 0
            ? OperationResult.Ok(message, new { removed, thumbprints = targets })
            : OperationResult.Fail(WdiError.Access, $"{message} {stillTrusted.Count} certificate(s) may still be trusted: {string.Join("; ", stillTrusted)}", new { removed, thumbprints = targets, stillTrusted });
    }

    /// <summary>
    /// <c>status</c>: one compliance snapshot for fleet tooling (Intune detection / MDE / SCCM). Success means: the policy in force is
    /// trusted, the data folder is hardened, and the audit chain is intact.
    /// </summary>
    public static OperationResult Status(string? expectVersion = null, string? expectPolicySha256 = null, string? expectSigner = null, int? minCertDays = null)
    {
        GuardrailPolicy policy = GuardrailPolicy.Current;
        string source = GuardrailPolicy.SourceDescription;
        string dataDir = Path.GetDirectoryName(ElevatedRunner.Directory_)!;
        bool hardened = Directory.Exists(dataDir) && Security.IsAdminOnlyWritable(dataDir);

        string auditPath = AuditLog.PrimaryPath;
        bool auditPresent = File.Exists(auditPath);
        // A check that could not be made is a problem of its own: a compliance snapshot must not call "unknown" compliant.
        var problems = new List<string>(); var failures = new List<object>();
        void Problem(string check, string message) { problems.Add(message); failures.Add(new { check, message }); }
        if (policy.LoadFailure is { } untrusted) Problem("policy-untrusted", $"policy source is not trusted: {source} - {untrusted.Message}");
        if (!hardened) Problem("not-hardened", "data folder is not hardened (run `plugforge harden --yes`)");

        AuditCheck audit = new(true, 0, 0);
        if (auditPresent && !AuditLog.Verify(auditPath).TryGetValue(out audit, out WdiFailure? unreadableLog))             Problem("audit-unreadable", unreadableLog.Message + (unreadableLog.Error == WdiError.Access && !SystemInfo.IsElevated() ? " (only administrators may read it; run `plugforge status` elevated to check it)" : ""));
        else if (!audit.Ok) Problem("audit-broken", $"audit chain broken at entry {audit.BadLine}");

        string runner = "not installed";
        var runnerUsers = new List<object>();
        bool broadUser = false;
        bool installed = ElevatedRunner.QueryInstalled().TryGetValue(out bool hasTask, out WdiFailure? noAnswer) && hasTask;
        if (noAnswer is not null) { runner = "unknown"; Problem("runner-unknown", "cannot tell whether the no-UAC runner is installed: " + noAnswer.Message); }
        if (ElevatedRunner.ReadRecord().TryGetValue(out ElevatedRunner.RunnerRecord? record, out WdiFailure? noRecord))
        {
            foreach (string sid in record.Sids)
            {
                // An account name that does not resolve is reported as null; the SID next to it is what counts.
                string? account = Attempt.Get(() => new System.Security.Principal.SecurityIdentifier(sid).Translate(typeof(System.Security.Principal.NTAccount)).Value).Match(n => (string?)n, _ => null);
                bool broad = ElevatedRunner.IsBroadPrincipal(sid) || !Attempt.Get(() => ElevatedRunner.IsSingleUser(new System.Security.Principal.SecurityIdentifier(sid))).Recover(false);
                broadUser |= broad;
                runnerUsers.Add(new { sid, account, broad });
            }
            if (installed) runner = record.System ? "installed (SYSTEM)" : "installed (per user)";
        }
        else if (installed || noRecord.Error != WdiError.NotFound)
        {
            if (installed) runner = "installed (users unknown)";
            Problem("runner-users-unknown", "cannot tell whom the no-UAC runner trusts: " + noRecord.Message);
        }

        int certs = -1;
        DateTime? earliestExpiry = null;
        if (SelfSigner.ListOurCertificates().TryGetValue(out var own, out WdiFailure? noCertList))
        {
            certs = own.Select(c => c.Thumbprint).Distinct().Count();
            if (own.Count > 0) earliestExpiry = own.Min(c => c.NotAfter);
        }
        else Problem("certificates-unknown", noCertList.Message);

        if (broadUser)
            Problem("runner-broad-users", "the no-UAC runner trusts something that is not a single user account (Everyone / Users / a group / an unresolvable SID): any member could obtain administrator actions; re-run `plugforge elevated setup` with specific --allow-user accounts");

        // Optional expectations from the management system (Intune/SCCM): exact version, policy content hash, signer thumbprint.
        string policySha256 = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(policy, JsonCommands.JsonOptions)))).ToLowerInvariant();
        string? version = typeof(PlugForgeOperations).Assembly.GetName().Version?.ToString();
        string? signer = null;
        if (Environment.ProcessPath is { } exe
            && !Attempt.Get(() => new X509Certificate2(X509Certificate.CreateFromSignedFile(exe)).Thumbprint).TryGetValue(out signer, out WdiFailure? noSigner)
            && noSigner.Cause is not CryptographicException)          // CryptographicException = an unsigned build, which is an answer
            Problem("signer-unknown", "cannot read the program's signature: " + noSigner.Message);
        if (expectVersion is not null && !string.Equals(version, expectVersion, StringComparison.OrdinalIgnoreCase)) Problem("version", $"version is {version}, expected {expectVersion}");
        if (expectPolicySha256 is not null && !string.Equals(policySha256, expectPolicySha256, StringComparison.OrdinalIgnoreCase)) Problem("policy-hash", $"policy hash is {policySha256}, expected {expectPolicySha256}");
        if (expectSigner is not null && !string.Equals(signer, expectSigner, StringComparison.OrdinalIgnoreCase)) Problem("signer", $"signer thumbprint is {signer ?? "(unsigned)"}, expected {expectSigner}");

        if (minCertDays is { } days && earliestExpiry is { } soonest && soonest < DateTime.Now.AddDays(days))
            Problem("cert-expiring", $"a PlugForge/libwdi certificate {(soonest < DateTime.Now ? "expired" : "expires")} on {soonest:yyyy-MM-dd} (within {days} days); re-run `plugforge install` for that device and `cert-cleanup` for the old one");

        var data = new
        {
            compliant = problems.Count == 0,
            version,
            policySha256,
            signerThumbprint = signer,
            elevated = SystemInfo.IsElevated(),
            policySource = source,
            policyReadOnly = policy.ReadOnly,
            hardened,
            auditLog = auditPath,
            auditEntries = audit.Count,
            auditIntact = audit.Ok,
            runner,
            runnerUsers,
            trustedCertificates = certs,
            earliestCertificateExpiry = earliestExpiry,
            problems,
            failures,
        };
        return problems.Count == 0
            ? OperationResult.Ok("compliant", data)
            : OperationResult.Fail(WdiError.NotCompliant, "NOT compliant: " + string.Join("; ", problems), data);
    }

    /// <summary><c>audit-verify</c>: check the hash chain of an audit log.</summary>
    public static OperationResult AuditVerify(string? file)
    {
        string path = file ?? AuditLog.PrimaryPath;
        if (!File.Exists(path))
            return file is not null
                ? OperationResult.Fail(WdiError.NotFound, $"Audit log '{path}' does not exist")
                : OperationResult.Ok("No audit log yet.", new { path, entries = 0 });
        if (!AuditLog.Verify(path).TryGetValue(out AuditCheck check, out WdiFailure? unreadable)) return unreadable;
        return check.Ok
            ? OperationResult.Ok($"Audit log intact: {check.Count} entries.", new { path, entries = check.Count })
            : OperationResult.Fail(WdiError.Io, $"Audit log chain broken at entry {check.BadLine} of {check.Count} (tampering or corruption).", new { path, entries = check.Count, brokenAt = check.BadLine });
    }
}
