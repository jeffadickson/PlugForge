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
    public static OperationResult VerifyPack(string dir)
    {
        try
        {
            Security.ValidateInputPath(dir, "driver pack");
            if (!Directory.Exists(dir)) return OperationResult.Fail(WdiError.NotFound, $"'{dir}' is not a directory");

            string native = SystemInfo.NativeArchFolder();
            var report = new List<object>();
            bool all = true;
            foreach (DriverType type in new[] { DriverType.LibUsb0, DriverType.LibUsbK })
            {
                bool ok = true;
                var missing = new List<string>();
                foreach (string f in DriverPackager.RequiredPackFiles(type, native))
                    if (!File.Exists(Path.Combine(dir, native, f))) { ok = false; missing.Add($"{native}\\{f}"); }
                report.Add(new { driver = type.ToString(), architecture = native, usable = ok, missing });
                all &= ok;
            }

            var files = new List<object>();
            var unreadable = new List<string>();
            // Enumerate defensively: a directory that is not a driver pack (or has locked files) must give a verdict, not a crash.
            var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
            foreach (string f in Directory.EnumerateFiles(dir, "*", options).Take(500))
            {
                string ext = Path.GetExtension(f).ToLowerInvariant();
                if (ext is not (".sys" or ".dll" or ".exe" or ".inf" or ".cat")) continue;
                try
                {
                    using FileStream s = File.OpenRead(f);
                    files.Add(new { file = Path.GetRelativePath(dir, f), bytes = new FileInfo(f).Length, sha256 = Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant() });
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unreadable.Add(Path.GetRelativePath(dir, f)); }
            }
            // Success means at least one of the two drivers is fully present for this machine; otherwise CI must see a failure.
            bool anyUsable = report.Any(x => (bool)x.GetType().GetProperty("usable")!.GetValue(x)!);
            var data = new { directory = Path.GetFullPath(dir), drivers = report, files, unreadable };
            return anyUsable
                ? OperationResult.Ok("Pack is complete for at least one driver on this architecture", data)
                : OperationResult.Fail(WdiError.NotFound, "Pack is incomplete for this architecture (see drivers[].missing)", data);
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }

    /// <summary><c>cert-list</c>.</summary>
    public static OperationResult CertList()
    {
        try
        {
            var certs = SelfSigner.ListOurCertificates();
            return OperationResult.Ok($"{certs.Count} certificate entr{(certs.Count == 1 ? "y" : "ies")} ({certs.Select(c => c.Thumbprint).Distinct().Count()} distinct certificate(s), one entry per machine store) created by PlugForge/libwdi are trusted machine-wide", certs);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
        {
            return OperationResult.Fail(WdiError.Access, ex.Message);
        }
    }


    /// <summary>The <c>USB\VID_xxxx&amp;PID_xxxx[&amp;MI_xx]</c> hardware ids a set of INF files declares.</summary>
    private static HashSet<string> UsbHardwareIdsIn(IEnumerable<string> infFiles)
    {
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var rx = new System.Text.RegularExpressions.Regex(@"USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}(&MI_[0-9A-Fa-f]{2})?", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        foreach (string f in infFiles)
        {
            try { foreach (System.Text.RegularExpressions.Match m in rx.Matches(File.ReadAllText(f))) ids.Add(m.Value); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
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
        logger ??= NullLogger.Instance;
        try
        {
            if (directory.StartsWith('-')) return OperationResult.Fail(WdiError.InvalidParam, "The backup folder looks like an option; pass the folder that restore --backup wrote");
            Security.ValidateInputPath(directory, "backup folder");
            string root = Path.GetFullPath(directory);
            if (!Directory.Exists(root)) return OperationResult.Fail(WdiError.NotFound, $"Backup folder not found: {root}");

            string certDir = Path.Combine(root, "certificates");
            string[] certFiles = Directory.Exists(certDir) ? Directory.GetFiles(certDir, "*.cer") : [];
            string[] infs = Directory.GetDirectories(root, "oem*").OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
                .SelectMany(d => Directory.GetFiles(d, "*.inf")).ToArray();
            if (infs.Length == 0) return OperationResult.Fail(WdiError.NotFound, $"No saved driver packages (oemNN\\*.inf) in {root}");

            string summary = $"re-add {infs.Length} driver package(s) and {certFiles.Length} certificate(s) from {root}";
            if (DevicePolicyProblem(UsbHardwareIdsIn(infs)) is { } blockedBy)
            {
                AuditLog.Write("restore-backup", "denied", new { directory = root, reason = blockedBy }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + blockedBy);
            }
            if (GuardrailPolicy.Current.ReadOnly) return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: policy is read-only");
            if (certFiles.Length > 0)
            {
                GuardrailPolicy.Decision d = GuardrailPolicy.Current.EvaluateTrustCertificate();
                if (!d.Allowed)
                {
                    AuditLog.Write("restore-backup", "denied", new { directory = root, reason = d.Reason }, logger);
                    return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + d.Reason);
                }
            }
            if (!confirm)
            {
                string? why = BackupManifest.Verify(root, root);
                return OperationResult.Ok("Preview only (pass --yes to apply): " + summary +
                        (why is null ? " [backup verified against this machine's audit log]" : $" [NOT restorable: {why}]"),
                    new { dryRun = true, directory = root, packages = infs, certificates = certFiles, authentic = why is null, problem = why });
            }
            if (!SystemInfo.IsElevated()) return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required.");
            // The backup anchor is only as strong as the audit log: before `harden`, any user can append entries to it.
            string auditDir = Path.GetDirectoryName(AuditLog.PrimaryPath)!;
            if (!Directory.Exists(auditDir) || !Security.IsAdminOnlyWritable(auditDir))
                return OperationResult.Fail(WdiError.PolicyDenied, "The audit log folder is not administrator-only, so a backup cannot be authenticated; run `plugforge harden --yes` first");
            if (AuditStart("restore-backup", new { summary, directory = root }, logger) is { } auditFail) return auditFail;

            // The folder may be user-writable. Copy it into an administrator-only staging folder FIRST, then verify the COPY against the manifest whose
            // hash is anchored in the protected audit log, and install only from the verified copy (nothing can change between check and use).
            string stage = Security.CreateAdminStagingDirectory();
            var addedThumbprints = new List<string>();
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
                string? bad = BackupManifest.Verify(stage, root);
                if (bad is not null)
                {
                    AuditLog.Write("restore-backup", "denied", new { directory = root, reason = bad }, logger);
                    return OperationResult.Fail(WdiError.PolicyDenied, "Backup refused: " + bad);
                }

                string[] stagedCerts = Directory.Exists(Path.Combine(stage, "certificates")) ? Directory.GetFiles(Path.Combine(stage, "certificates"), "*.cer") : [];
                string[] stagedInfs = Directory.GetDirectories(stage, "oem*").OrderBy(d => d, StringComparer.OrdinalIgnoreCase)
                    .SelectMany(d => Directory.GetFiles(d, "*.inf")).ToArray();
                // The policy's device lists apply to the verified (staged) INFs too, not only to the folder as it was when previewed.
                HashSet<string> restoredIds = UsbHardwareIdsIn(stagedInfs);
                if (DevicePolicyProblem(restoredIds) is { } stagedBlock)
                {
                    AuditLog.Write("restore-backup", "denied", new { directory = root, reason = stagedBlock }, logger);
                    return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + stagedBlock);
                }
                var before = SelfSigner.ListOurCertificates().Select(c => c.Thumbprint).ToHashSet(StringComparer.OrdinalIgnoreCase);

                int certsAdded = 0;
                foreach (string f in stagedCerts)
                {
                    using X509Certificate2 c = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(f));
                    if (!SelfSigner.IsOurCertificate(c))
                    {
                        logger.LogWarning("Skipping {File}: not a certificate of the shape PlugForge/libwdi generate ({Subject})", Path.GetFileName(f), c.Subject);
                        continue;
                    }
                    SelfSigner.AddToStore(c, StoreName.Root);
                    SelfSigner.AddToStore(c, StoreName.TrustedPublisher);
                    if (!before.Contains(c.Thumbprint)) addedThumbprints.Add(c.Thumbprint);
                    certsAdded++;
                }
                var results = new List<object>();
                // Packages that existed before this restore: rollback may only remove what appeared during it (diff the store; never parse pnputil's text).
                HashSet<string> storeBefore = DriverStore.List().Select(p => p.PublishedName).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (string inf in stagedInfs)
                {
                    (int code, string output) = Pnputil.Run("/add-driver", inf, "/install");
                    results.Add(new { inf = Path.GetRelativePath(stage, inf), exitCode = code, ok = Pnputil.Succeeded(code) });
                    if (Pnputil.Succeeded(code)) continue;

                    // Roll back what this restore did: the packages that appeared (uninstalled from their devices, so the in-box driver returns), then the trust it granted.
                    // Only packages that appeared during this restore AND declare one of the restored hardware ids: an unrelated package that
                    // something else staged in the meantime (Windows Update, another installer) is never touched.
                    List<string> addedPackages = DriverStore.List()
                        .Where(p => !storeBefore.Contains(p.PublishedName) && p.MatchIds.Any(restoredIds.Contains))
                        .Select(p => p.PublishedName).ToList();
                    int packagesRemoved = 0, certsRemoved = 0;
                    foreach (string p in addedPackages)
                    {
                        try { if (Pnputil.Succeeded(Pnputil.Run("/delete-driver", p, "/uninstall", "/force").ExitCode)) packagesRemoved++; }
                        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                    }
                    int packagesLeft = addedPackages.Count - packagesRemoved;
                    if (packagesLeft == 0)
                    {
                        foreach (string t in addedThumbprints)
                        {
                            try { SelfSigner.RemoveByThumbprint(t); certsRemoved++; }
                            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException) { }
                        }
                    }
                    AuditLog.Write("restore-backup", "failed", new { inf = Path.GetRelativePath(stage, inf), code, packagesRemoved, packagesLeft, certsRemoved }, logger);
                    return OperationResult.Fail(WdiError.Io, $"pnputil /add-driver {Path.GetRelativePath(stage, inf)} failed ({Pnputil.ExitCodeText(code)}): {output}. Rolled back: {packagesRemoved} package(s) and {certsRemoved} certificate(s)." +
                        (packagesLeft > 0 ? $" {packagesLeft} package(s) could not be removed, so the certificates they need were left in place (see `plugforge drivers`)." : "") +
                        " If the saved certificate has expired, run `plugforge install` again instead (see DEPLOYMENT.md).");
                }
                AuditLog.Write("restore-backup", "succeeded", new { packages = stagedInfs.Length, certsAdded }, logger);
                return OperationResult.Ok($"Re-added {stagedInfs.Length} driver package(s) and {certsAdded} certificate(s) from {root}.", new { packages = results, certificates = certsAdded });
            }
            finally
            {
                try { Directory.Delete(stage, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            return OperationResult.Fail(WdiError.Access, ex.Message);
        }
    }

    /// <summary><c>cert-cleanup</c>: remove our self-signed certificates from the machine Root / TrustedPublisher stores.</summary>
    public static OperationResult CertCleanup(string? thumbprint, bool all, bool confirm, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        if (thumbprint is null == !all)
            return OperationResult.Fail(WdiError.InvalidParam, "Specify exactly one of thumbprint or all");
        if (GuardrailPolicy.Current.ReadOnly)
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: policy is read-only");
        // Previewing only reads the stores; changing them needs an elevated process.
        if (confirm && !SystemInfo.IsElevated())
            return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required to change machine certificate stores");

        try
        {
            var matching = SelfSigner.ListOurCertificates()
                .Where(c => all || string.Equals(c.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase)).ToList();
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
            if (AuditStart("cert-cleanup", new { thumbprints = targets }, logger) is { } auditFail) return auditFail;
            int removed = targets.Sum(SelfSigner.RemoveByThumbprint);
            AuditLog.Write("cert-cleanup", "succeeded", new { removed }, logger);
            return OperationResult.Ok($"Removed {removed} certificate entr{(removed == 1 ? "y" : "ies")}.", new { removed, thumbprints = targets });
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
        {
            return OperationResult.Fail(WdiError.Access, ex.Message);
        }
    }

    /// <summary>
    /// <c>status</c>: one compliance snapshot for fleet tooling (Intune detection / MDE / SCCM). Success means: the policy in force is
    /// trusted, the data folder is hardened, and the audit chain is intact.
    /// </summary>
    public static OperationResult Status(string? expectVersion = null, string? expectPolicySha256 = null, string? expectSigner = null, int? minCertDays = null)
    {
        GuardrailPolicy policy = GuardrailPolicy.Current;
        string source = GuardrailPolicy.SourceDescription;
        bool policyTrusted = !source.Contains("UNTRUSTED", StringComparison.Ordinal) && !source.Contains("INVALID", StringComparison.Ordinal)
                             && !source.Contains("UNREADABLE", StringComparison.Ordinal);
        string dataDir = Path.GetDirectoryName(ElevatedRunner.Directory_)!;
        bool hardened = Directory.Exists(dataDir) && Security.IsAdminOnlyWritable(dataDir);

        string auditPath = AuditLog.PrimaryPath;
        bool auditPresent = File.Exists(auditPath);
        (bool auditOk, int entries, int badLine) = auditPresent ? AuditLog.Verify(auditPath) : (true, 0, 0);

        string runner = "not installed";
        try
        {
            if (ElevatedRunner.IsInstalled)
            {
                string meta = Path.Combine(ElevatedRunner.Directory_, "runner.json");
                runner = File.Exists(meta) && File.ReadAllText(meta).Contains("\"system\":true", StringComparison.OrdinalIgnoreCase) ? "installed (SYSTEM)" : "installed (per user)";
            }
        }
        catch (IOException) { runner = "installed"; }

        var runnerUsers = new List<object>();
        try
        {
            foreach (string sid in ElevatedRunner.TrustedUsers())
            {
                string? account = null;
                try { account = new System.Security.Principal.SecurityIdentifier(sid).Translate(typeof(System.Security.Principal.NTAccount)).Value; }
                catch (Exception ex) when (ex is System.Security.Principal.IdentityNotMappedException or ArgumentException or SystemException) { }
                runnerUsers.Add(new { sid, account, broad = ElevatedRunner.IsBroadPrincipal(sid) || !ElevatedRunner.IsSingleUser(new System.Security.Principal.SecurityIdentifier(sid)) });
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

        int certs = -1;
        DateTime? earliestExpiry = null;
        try { var own = SelfSigner.ListOurCertificates(); certs = own.Select(c => c.Thumbprint).Distinct().Count(); if (own.Count > 0) earliestExpiry = own.Min(c => c.NotAfter); }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException) { }

        var problems = new List<string>(); var failures = new List<object>();
        void Problem(string check, string message) { problems.Add(message); failures.Add(new { check, message }); }
        if (!policyTrusted) Problem("policy-untrusted", "policy source is not trusted: " + source);
        if (!hardened) Problem("not-hardened", "data folder is not hardened (run `plugforge harden --yes`)");
        if (!auditOk) Problem("audit-broken", $"audit chain broken at entry {badLine}");
        if (runnerUsers.Any(u => (bool)u.GetType().GetProperty("broad")!.GetValue(u)!))
            Problem("runner-broad-users", "the no-UAC runner trusts something that is not a single user account (Everyone / Users / a group / an unresolvable SID): any member could obtain administrator actions; re-run `plugforge elevated setup` with specific --allow-user accounts");

        // Optional expectations from the management system (Intune/SCCM): exact version, policy content hash, signer thumbprint.
        string policySha256 = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(policy, JsonCommands.JsonOptions)))).ToLowerInvariant();
        string? version = typeof(PlugForgeOperations).Assembly.GetName().Version?.ToString();
        string? signer = null;
        try
        {
            if (Environment.ProcessPath is { } exe)
                signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(exe)).Thumbprint;
        }
        catch (CryptographicException) { /* unsigned build */ }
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
            auditEntries = entries,
            auditIntact = auditOk,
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
        var (ok, count, bad) = AuditLog.Verify(path);
        return ok
            ? OperationResult.Ok($"Audit log intact: {count} entries.", new { path, entries = count })
            : OperationResult.Fail(WdiError.Io, $"Audit log chain broken at entry {bad} of {count} (tampering or corruption).", new { path, entries = count, brokenAt = bad });
    }
}
