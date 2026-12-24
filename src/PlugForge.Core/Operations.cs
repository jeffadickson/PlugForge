using System.Globalization;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using PlugForge.Core.Pki;

namespace PlugForge.Core;

public enum InstallMode
{
    /// <summary>Install a driver (Zadig's "Install Driver"): any device, connected or not.</summary>
    Install,
    /// <summary>Replace the driver of a connected device that already has one (Zadig's "Replace Driver").</summary>
    Replace,
    /// <summary>Reinstall the driver the device already uses (Zadig's "Reinstall Driver").</summary>
    Reinstall,
}

/// <summary>Every parameter any driver command can take. Used by the CLI, the MCP server and the JSON runner.</summary>
public sealed record DriverRequest
{
    public string? DeviceId { get; init; }
    /// <summary>Selects one of several identical devices by serial number (or port-derived id), see <c>list</c>.</summary>
    public string? Serial { get; init; }
    /// <summary>Selects one of several identical devices by bus location (e.g. Port_#0001.Hub_#0004), see <c>list</c>.</summary>
    public string? Location { get; init; }
    /// <summary>Acknowledge that Windows binds drivers per hardware id: apply to every connected device that shares it.</summary>
    public bool AllMatching { get; init; }
    /// <summary>Folder to export the removed driver packages and device certificate to before <c>restore</c> deletes them (undo).</summary>
    public string? Backup { get; init; }
    public ushort? Vid { get; init; }
    public ushort? Pid { get; init; }
    public byte? Mi { get; init; }
    public string? Name { get; init; }
    public string? Manufacturer { get; init; }
    public string Inf { get; init; } = DriverWorkflow.DefaultInfName;
    /// <summary>winusb, libusb0, libusbk, cdc, user (or 0-4). Ignored for reinstall, which keeps the current driver.</summary>
    public string? Driver { get; init; }
    public bool Wcid { get; init; }
    public string? Guid { get; init; }
    public bool NoCat { get; init; }
    public bool NoSign { get; init; }
    public string? CertSubject { get; init; }
    public string? DriverPack { get; init; }
    public string? ExternalInf { get; init; }
    /// <summary>Output directory: for prepare/extract the package target, for installs an optional kept build directory.</summary>
    public string? Out { get; init; }
    public bool Filter { get; init; }
    public int TimeoutMs { get; init; } = 120_000;
    public bool KeepFiles { get; init; }
    /// <summary>Zadig preset file (zadig_preset.cfg): supplies VID/PID/MI/name/GUID the request leaves unset.</summary>
    public string? Preset { get; init; }
    /// <summary>Full hardware id for the INF (e.g. <c>VID_1209&PID_0001&REV_0100</c>); default VID_xxxx&PID_xxxx[&MI_xx].</summary>
    public string? HardwareId { get; init; }
    public bool DryRun { get; init; }
}

/// <summary>Uniform result of an operation (what the JSON runner prints, and what the CLI renders).</summary>
public sealed record OperationResult(bool Success, WdiError Error, string Message, object? Data = null)
{
    public int ErrorCode => (int)Error;
    public static OperationResult Ok(string message, object? data = null) => new(true, WdiError.Success, message, data);
    public static OperationResult Fail(WdiError error, string message, object? data = null) => new(false, error, message, data);

    /// <summary>A failure that reached the front-end edge is reported as is.</summary>
    public static implicit operator OperationResult(WdiFailure f) => Fail(f.Error, f.Message);

    /// <summary>
    /// The data as machine-readable JSON output should carry it: no rendering-only duplicates (a tree's ASCII text next to its structure)
    /// and inline JSON exports unwrapped to the bare device array, exactly like <c>list</c>.
    /// </summary>
    public object? JsonData => JsonShape(Data);

    /// <summary>Number of items when the data is (or wraps) a list: devices, tree roots, packages. Null otherwise.</summary>
    public int? Count => JsonData switch
    {
        System.Text.Json.Nodes.JsonArray a => a.Count,
        System.Text.Json.Nodes.JsonObject ob when ob["tree"] is System.Text.Json.Nodes.JsonArray t => t.Count,
        _ => null,
    };

    internal static object? JsonShape(object? data)
    {
        if (data is null) return null;
        System.Text.Json.Nodes.JsonNode? node = System.Text.Json.JsonSerializer.SerializeToNode(data, JsonCommands.JsonOptions);
        if (node is System.Text.Json.Nodes.JsonObject o)
        {
            if (o.ContainsKey("tree")) o.Remove("text");
            if (o["format"]?.GetValue<string>() == "json" && o["devices"] is System.Text.Json.Nodes.JsonArray devices) return devices.DeepClone();
        }
        return node;
    }
}

public sealed record DeviceView(
    string VidPid, string Vid, string Pid, bool IsComposite, int? Mi, string Description, string? Driver,
    string? DriverVersion, string? DeviceId, string? HardwareId, string? Vendor, bool Driverless,
    bool Disabled = false, string? Wcid = null, string? DriverInf = null, string? Serial = null, string? Location = null, string? LocationPath = null)
{
    public static DeviceView From(UsbDevice d) => new(
        d.VidPid, d.Vid.ToString("X4", CultureInfo.InvariantCulture), d.Pid.ToString("X4", CultureInfo.InvariantCulture),
        d.IsComposite, d.IsComposite ? d.Mi : null, d.Description, d.Driver,
        d.DriverVersion == 0 ? null : d.DriverVersionString, d.DeviceId, d.HardwareId,
        VendorDatabase.GetVendorName(d.Vid), d.IsDriverless, d.IsDisabled, WcidOf(d.CompatibleId), d.DriverInfPath, d.Serial, d.Location, d.LocationPath);

    /// <summary>Zadig's WCID test: the compatible id starts with <c>USB\MS_COMP_</c>; the rest names the driver (e.g. WINUSB).</summary>
    public static string? WcidOf(string? compatibleId) =>
        compatibleId is not null && compatibleId.StartsWith(WcidPrefix, StringComparison.OrdinalIgnoreCase)
            ? compatibleId[WcidPrefix.Length..] : null;

    private const string WcidPrefix = @"USB\MS_COMP_";
}

/// <summary>The single implementation of each Zadig function.</summary>
[SupportedOSPlatform("windows")]
public static partial class PlugForgeOperations
{
    /// <summary><c>list</c>: connected USB devices.</summary>
    public static OperationResult List(bool all, bool hubs, ILogger? logger = null) =>
        DeviceEnumerator.List(new ListOptions { ListAll = all, ListHubs = hubs, TrimWhitespace = true }, logger)
            .Match(devices => OperationResult.Ok($"{devices.Count} device(s)", devices.Select(DeviceView.From).ToList()), f => f);

    /// <summary><c>vendor</c>: usb.ids vendor name.</summary>
    public static OperationResult Vendor(ushort vid) =>
        OperationResult.Ok(VendorDatabase.GetVendorName(vid) ?? "(Undefined Vendor)",
            new { vid = vid.ToString("X4", CultureInfo.InvariantCulture), found = VendorDatabase.GetVendorName(vid) is not null, name = VendorDatabase.GetVendorName(vid) });

    /// <summary><c>policy</c>: the guardrail policy in force and where it came from.</summary>
    public static OperationResult ShowPolicy()
    {
        GuardrailPolicy policy = GuardrailPolicy.Current;      // evaluate first: it sets SourceDescription
        string source = GuardrailPolicy.SourceDescription;
        // "effective" holds values that are computed (not stored in the policy): what actually applies on this machine right now.
        var effective = new { mcpApprovalRequired = policy.McpApprovalRequired, mcpApprovalSource = policy.McpRequireApproval is null ? "default (required when elevated or the runner is installed)" : "policy" };
        var data = new { source, auditLog = AuditLog.PrimaryPath, effective, policy };
        return policy.LoadFailure is { } why
            ? OperationResult.Fail(why.Error, why.Message, data)          // the data shows the locked policy that applies until it is fixed
            : OperationResult.Ok("guardrail policy from " + source, data);
    }

    /// <summary><c>info</c>: environment.</summary>
    public static OperationResult Info() => OperationResult.Ok("environment", new
    {
        os = System.Runtime.InteropServices.RuntimeInformation.OSDescription,
        architecture = System.Runtime.InteropServices.RuntimeInformation.OSArchitecture.ToString(),
        elevated = SystemInfo.IsElevated(),
        testSigning = SystemInfo.IsTestSigningEnabled(),
        secureBoot = SystemInfo.IsSecureBootEnabled(),
        hvci = SystemInfo.IsHvciEnabled(),
        sMode = SystemInfo.IsSMode(),
        vendors = VendorDatabase.Count,
    });

    /// <summary><c>prepare</c> / <c>extract</c>: write the driver package without installing.</summary>
    public static OperationResult Prepare(DriverRequest r, ILogger? logger = null) => Attempt.Operation(() =>
    {
        if (string.IsNullOrWhiteSpace(r.Out))
            return OperationResult.Fail(WdiError.InvalidParam, "An output directory is required");
        if (!Build(r, mode: null, logger).TryGetValue(out Plan? plan, out WdiFailure? invalid)) return invalid;
        var (device, _, options) = plan;
        GuardrailPolicy policy = GuardrailPolicy.Current;
        // Writing files is a change too: a read-only policy refuses it (a dry run only reports).
        if (policy.ReadOnly && !r.DryRun)
        {
            AuditLog.Note("prepare", "denied", new { device = device.VidPid, reason = policy.ReadOnlyReason, r.Out }, logger);
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + policy.ReadOnlyReason);
        }
        // Signing installs a self-signed root/publisher certificate machine-wide, so it is policy controlled.
        bool wouldSign = !options.DisableCat && !options.DisableSigning && SystemInfo.IsElevated();
        if (wouldSign && !policy.AllowSelfSigning)
        {
            AuditLog.Note("prepare", "denied", new { device = device.VidPid, reason = "self-signing not allowed" }, logger);
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: self-signing is not allowed; pass noSign/--no-sign");
        }
        if (r.DryRun)
            return OperationResult.Ok($"[dry run] would write the {options.DriverType} driver package for {device.Description} ({device.VidPid}) to {Path.GetFullPath(r.Out)}" +
                                      $"{(wouldSign ? ", with a self-signed catalog (certificate added to machine stores)" : "")}",
                new { dryRun = true, directory = Path.GetFullPath(r.Out), inf = r.Inf, driver = options.DriverType.ToString(), signing = wouldSign });
        if (wouldSign && AuditStart("prepare-sign", new { device = device.VidPid, r.Out, r.DriverPack, r.CertSubject, r.HardwareId, r.Guid }, logger).TryGetError(out WdiFailure? noAudit))
            return noAudit;
        return (wouldSign || SystemInfo.IsElevated()
                ? PrepareStaged(device, r.Out, r.Inf, options, logger)
                : DriverPackager.Prepare(device, r.Out, r.Inf, options, logger))
            .Match(pr => OperationResult.Ok($"Driver package for {device.Description} ({device.VidPid}) written to {pr.OutputDirectory}", pr), f => f);
    });

    /// <summary>Builds and signs in an administrator-only directory, then hands the finished package to the requested folder.</summary>
    private static Result<PrepareResult, WdiFailure> PrepareStaged(UsbDevice device, string outDir, string infName, PrepareOptions options, ILogger? logger)
    {
        if (!Security.CreateAdminStagingDirectory().TryGetValue(out string? stage, out WdiFailure? noStage)) return noStage;
        try
        {
            if (!DriverPackager.Prepare(device, stage, infName, options, logger).TryGetValue(out PrepareResult? staged, out WdiFailure? notPrepared)) return notPrepared;
            string outFull = Path.GetFullPath(outDir);
            if (Security.SafeCopyDirectory(stage, outFull).TryGetError(out WdiFailure? notCopied))
                return staged.CertThumbprint is { } trusted
                    ? notCopied with { Message = $"{notCopied.Message}; certificate {trusted} was already trusted for this package - remove it with: plugforge cert-cleanup --thumbprint {trusted} --yes" }
                    : notCopied;
            return staged with
            {
                OutputDirectory = outFull,
                InfPath = Path.Combine(outFull, Path.GetFileName(staged.InfPath)),
                CatPath = staged.CatPath is null ? null : Path.Combine(outFull, Path.GetFileName(staged.CatPath)),
            };
        }
        finally { Attempt.RemoveTemporaryDirectory(stage, logger); }
    }

    /// <summary><c>install</c> / <c>replace</c> / <c>reinstall</c>.</summary>
    public static OperationResult Install(DriverRequest r, InstallMode mode, ILogger? logger = null)
    {
        ILogger log = logger ?? NullLogger.Instance;
        return Attempt.Operation(() => InstallCore(r, mode, log));
    }

    private static OperationResult InstallCore(DriverRequest r, InstallMode mode, ILogger logger)
    {
        if (!Build(r, mode, logger).TryGetValue(out Plan? plan, out WdiFailure? invalid)) return invalid;
        var (device, connected, options) = plan;
        string verb = mode.ToString().ToLowerInvariant();
        string summary = $"{verb} {options.DriverType} for \"{device.Description}\" ({device.VidPid}; current driver: {device.Driver ?? "none"}; " +
                         $"{(connected ? "connected" : "not connected - will be staged")})";
        // Windows binds a driver by hardware id: every connected device with the same id gets it.
        int sharing = 0;
        if (connected && device.HardwareId is not null)
        {
            // Not knowing who shares the id is not the same as nobody sharing it.
            if (!AllDevices(logger).TryGetValue(out IReadOnlyList<UsbDevice>? present, out WdiFailure? notListed)) return notListed;
            sharing = present.Count(d => string.Equals(d.HardwareId, device.HardwareId, StringComparison.OrdinalIgnoreCase));
        }
        if (r.Serial is not null) summary += $" [serial {r.Serial}]";
        if (r.Location is not null) summary += $" [location {r.Location}]";
        if (r.AllMatching) summary += $" [--all-matching: {sharing} connected device(s) currently share this hardware id]";
        if (sharing > 1)
        {
            // Windows binds a driver by hardware id, so a "targeted" install would silently hit the other boards too.
            if (!r.AllMatching)
                return OperationResult.Fail(WdiError.InvalidParam,
                    $"{sharing} connected devices share hardware id {device.HardwareId}; Windows applies a driver to all of them. " +
                    "Re-run with --all-matching (JSON \"allMatching\": true) to install on every matching device.", new { summary, sharing });
            summary += $" NOTE: applies to all {sharing} connected devices sharing hardware id {device.HardwareId}.";
        }
        logger.LogDebug("request: {Summary}; options={@Options}", summary, options);

        // Guardrails: evaluated before anything is written, for dry runs too so previews tell the truth.
        GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluateInstall(
            device, options.DriverType, connected,
            selfSign: !options.DisableCat && !options.DisableSigning,
            usesDriverPack: options.DriverPackDirectory is not null);
        if (!decision.Allowed)
        {
            logger.LogDebug("policy denied: {Reason}", decision.Reason);
            AuditLog.Note(verb, "denied", new { summary, reason = decision.Reason }, logger);
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + decision.Reason, new { summary });
        }

        if (r.DryRun)
            return OperationResult.Ok("[dry run] " + summary, new { dryRun = true, summary, device = DeviceView.From(device) });

        // Not elevated, but the no-UAC runner is installed: let it do the work (policy is re-checked on that side).
        if (!SystemInfo.IsElevated() && ElevatedRunner.IsInstalled)
            return ElevatedRunner.Delegate(verb, r, logger);

        if (AuditStart(verb, new
        {
            summary,
            deviceId = device.DeviceId,
            signing = !options.DisableCat && !options.DisableSigning,
            r.Out,
            r.DriverPack,
            r.ExternalInf,
            r.Guid,
            r.HardwareId,
            r.CertSubject,
            r.Filter,
            r.Wcid,
        }, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;

        var io = new InstallOptions
        {
            InstallFilterDriver = r.Filter,
            PendingInstallTimeoutMs = r.TimeoutMs,
            DriverPackDirectory = options.DriverPackDirectory,
        };
        if (!DriverWorkflow.PrepareAndInstall(device, options, io, r.Out, r.KeepFiles, r.Inf, logger).TryGetValue(out WorkflowResult? wr, out WdiFailure? notPrepared))
        {
            AuditLog.Note(verb, "failed", new { summary, error = notPrepared.Error.ToString(), notPrepared.Message }, logger);
            return notPrepared;
        }
        InstallResult ir = wr.Install!;
        IReadOnlyList<string> warnings = wr.Prepare?.Warnings ?? [];

        // After a successful install of a connected device, check which driver Windows actually bound: a vendor INF that
        // matches better can win, and a kernel driver can be refused by code integrity.
        (bool? verified, string? boundDriver) = (null, null);
        string? warning = SystemInfo.KernelDriverWarning(options.DriverType);
        string message = ir.Message;
        if (ir.Success && connected && device.DeviceId is not null && !r.Filter && options.DriverType != DriverType.User)
        {
            uint problem = 0;
            if (VerifyBinding(device.DeviceId, options.DriverType, logger).TryGetValue(out Binding? binding, out WdiFailure? notVerified))
                (verified, boundDriver, problem) = binding;
            else
                message += $" WARNING: could not check which driver Windows bound ({notVerified.Message}).";
            if (problem == 52)
                message += " WARNING: Windows reports problem code 52 (driver signature): kernel code integrity (Secure Boot / HVCI / S mode) refused the self-signed catalog; use WinUSB or a properly signed driver.";
            else if (problem != 0)
                message += $" WARNING: the device shows problem code {problem} in Device Manager.";
            if (verified == false)
                message += $" WARNING: Windows bound '{boundDriver ?? "no driver"}' instead of {options.DriverType}; a better-matching vendor package may have won - try `restore` or check Device Manager.";
        }
        if (warning is not null) message += " NOTE: " + warning;
        foreach (string w in warnings) message += " WARNING: " + w;

        var data = new
        {
            summary,
            rebootRequired = ir.RebootRequired,
            package = wr.PackageKept ? wr.PackageDirectory : null,
            catalogSigned = wr.Prepare?.CatalogSigned,
            certificateThumbprint = wr.Prepare?.CertThumbprint,
            verified,
            boundDriver,
            warning,
            warnings,
            setupLog = ir.SetupLog,
        };
        AuditLog.Note(verb, ir.Success ? "succeeded" : "failed",
            new { summary, error = ir.Error.ToString(), ir.Message, ir.RebootRequired, certificate = wr.Prepare?.CertThumbprint, verified, boundDriver }, logger);
        logger.LogDebug("result: {Error} {Message}", ir.Error, message);
        return ir.Success
            ? OperationResult.Ok(message, data)
            : OperationResult.Fail(ir.Error, message, data);
    }

    /// <summary>The driver Windows bound to a device; <paramref name="Verified"/> is null when there is nothing to compare it with.</summary>
    internal sealed record Binding(bool? Verified, string? Bound, uint Problem);

    /// <summary>Polls briefly for the device to finish re-enumeration, then reports whether the expected service is bound.</summary>
    internal static Result<Binding, WdiFailure> VerifyBinding(string deviceId, DriverType type, ILogger logger)
    {
        string? expected = type switch
        {
            DriverType.WinUsb => "WinUSB",
            DriverType.LibUsb0 => "libusb0",
            DriverType.LibUsbK => "libusbK",
            DriverType.Cdc => "usbser",
            _ => null,
        };
        if (expected is null) return new Binding(null, null, 0);
        Result<Binding, WdiFailure> last = new Binding(null, null, 0);
        for (int i = 0; i < 10; i++)
        {
            last = AllDevices(logger).Map(devices =>
            {
                UsbDevice? d = devices.FirstOrDefault(x => string.Equals(x.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
                uint problem = d?.ProblemCode ?? 0;
                return new Binding(problem == 0 && string.Equals(d?.Driver, expected, StringComparison.OrdinalIgnoreCase), d?.Driver, problem);
            });
            if (last.TryGetOk(out Binding? b) && b.Verified == true) return b;
            Thread.Sleep(500);
        }
        return last;
    }

    /// <summary><c>trust-cert</c>: add a certificate file to the machine Trusted Publisher store.</summary>
    public static OperationResult TrustCertificate(string file, bool confirm)
    {
        if (!File.Exists(file)) return OperationResult.Fail(WdiError.NotFound, $"File not found: {file}");
        GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluateTrustCertificate();
        if (!decision.Allowed)
        {
            AuditLog.Note("trust-cert", "denied", new { file, reason = decision.Reason });
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + decision.Reason);
        }
        if (!SystemInfo.IsElevated()) return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required.");
        if (!confirm) return OperationResult.Fail(WdiError.UserCancel, "This changes machine-wide trust; confirmation is required.");
        if (AuditStart("trust-cert", new { file }, null).TryGetError(out WdiFailure? noAudit)) return noAudit;
        bool failed = Attempt.Get(() => File.ReadAllBytes(file)).Bind(SelfSigner.InstallTrustedPublisher).TryGetError(out WdiFailure? notTrusted);
        AuditLog.Note("trust-cert", failed ? "failed" : "succeeded", new { file, reason = notTrusted?.Message });
        return failed ? OperationResult.Fail(WdiError.Access, notTrusted!.Message) : OperationResult.Ok("Certificate installed in the Trusted Publisher store.");
    }


    /// <summary>
    /// A <c>hardwareId</c> override may refine the id written to the INF (e.g. add REV_xxxx) but must stay the SAME device the request resolved:
    /// otherwise the blocked / allowed / protected checks (which run on the resolved device) would be bypassed by writing an INF for some other
    /// device's id. The id's VID:PID is also checked against the policy's device lists.
    /// </summary>
    internal static Result<WdiFailure> EnforceHardwareIdMatchesDevice(DriverRequest r, UsbDevice device)
    {
        if (string.IsNullOrWhiteSpace(r.HardwareId)) return Result.Ok<WdiFailure>();
        var m = System.Text.RegularExpressions.Regex.Match(r.HardwareId!, @"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var miMatch = System.Text.RegularExpressions.Regex.Match(r.HardwareId!, "&MI_([0-9A-Fa-f]{2})", System.Text.RegularExpressions.RegexOptions.IgnoreCase);   // REV_xxxx may sit between PID and MI
        if (!m.Success) return new WdiFailure(WdiError.InvalidParam, $"hardwareId '{r.HardwareId}' has no VID_xxxx&PID_xxxx");
        int vid = Convert.ToInt32(m.Groups[1].Value, 16), pid = Convert.ToInt32(m.Groups[2].Value, 16);
        int? mi = miMatch.Success ? Convert.ToInt32(miMatch.Groups[1].Value, 16) : null;
        bool sameDevice = vid == device.Vid && pid == device.Pid && (mi is null ? !device.IsComposite : device.IsComposite && device.Mi == mi);
        if (!sameDevice)
            return new WdiFailure(WdiError.PolicyDenied,
                $"hardwareId '{r.HardwareId}' is not the target device {device.VidPid}{(device.IsComposite ? $"/MI_{device.Mi:X2}" : "")}: it can only refine the target's own id (e.g. add REV_xxxx), not name another device");
        GuardrailPolicy.Decision d = GuardrailPolicy.Current.EvaluateUsbId(vid, pid);
        return Result.FromCondition(d.Allowed, new WdiFailure(WdiError.PolicyDenied, "Denied by guardrail policy: " + d.Reason));
    }
    // ---- shared request -> device/options ---------------------------------------------------------------------------
    /// <summary>
    /// Validates every free-form value of a request BEFORE any file is touched (INF injection, certificate-subject abuse,
    /// path abuse). The first value that is not acceptable is the failure.
    /// </summary>
    internal static Result<WdiFailure> ValidateRequest(DriverRequest r)
    {
        static Result<WdiFailure> Text(string? value, Func<string, Result<string, WdiFailure>> check) =>
            string.IsNullOrWhiteSpace(value) ? Result.Ok<WdiFailure>() : check(value).Bind(_ => Result.Ok<WdiFailure>());
        static Result<WdiFailure> Given(string? value, Func<string, Result<WdiFailure>> check) =>
            string.IsNullOrWhiteSpace(value) ? Result.Ok<WdiFailure>() : check(value);

        return Security.RequireInfName(r.Inf).Bind(_ => Text(r.Guid, Security.RequireGuid))
            .Bind(() => Text(r.HardwareId, Security.RequireHardwareId))
            .Bind(() => Text(r.CertSubject, Security.RequireCertSubject))
            .Bind(() => Given(r.Out, Security.ValidateOutputDirectory))
            .Bind(() => Given(r.DriverPack, p => Security.ValidateInputPath(p, "driver pack")))
            .Bind(() => Given(r.Preset, p => Security.ValidateInputPath(p, "preset")))
            .Bind(() => Given(r.ExternalInf, p => GuardrailPolicy.Current.AllowExternalInf
                ? Security.ValidateInputPath(p, "external inf")
                : new WdiFailure(WdiError.PolicyDenied, "External INF templates are not allowed by policy (set allowExternalInf)")))
            .Bind(() => Result.FromCondition(r.Name is not { Length: > 200 } && r.Manufacturer is not { Length: > 200 },
                new WdiFailure(WdiError.InvalidParam, "Device name and manufacturer are limited to 200 characters")));
    }

    /// <summary>Human-readable form of the device selection in a request, for error messages ("device 9999:9999 serial 'X' ...").</summary>
    internal static string FilterText(DriverRequest r) =>
        "no connected device matches" + (r.Vid is null ? "" : $" {r.Vid:X4}:{r.Pid:X4}") + (r.Mi is null ? "" : $" MI {r.Mi:X2}")
        + (r.Serial is null ? "" : $" serial '{r.Serial}'") + (r.Location is null ? "" : $" location '{r.Location}'")
        + (r.DeviceId is null ? "" : $" instance '{r.DeviceId}'");

    /// <summary>A validated request: the device it means, and how its driver package will be built.</summary>
    private sealed record Plan(UsbDevice Device, bool Connected, PrepareOptions Options);

    private static Result<Plan, WdiFailure> Build(DriverRequest r, InstallMode? mode, ILogger? logger)
    {
        if (ValidateRequest(r).TryGetError(out WdiFailure? invalid)) return invalid;
        if (!string.IsNullOrWhiteSpace(r.Preset))
        {
            if (!IniFiles.LoadPreset(r.Preset).TryGetValue(out Preset? preset, out WdiFailure? badPreset)) return badPreset;
            r = r with
            {
                Vid = r.Vid ?? preset.Vid,
                Pid = r.Pid ?? preset.Pid,
                Mi = r.Mi ?? preset.Mi,
                Name = r.Name ?? preset.Description,
                Guid = r.Guid ?? preset.Guid,
            };
        }
        if (!DeviceResolver.Resolve(r.DeviceId, r.Vid, r.Pid, r.Mi, r.Name, logger, r.Serial, r.Location).TryGetValue(out DeviceResolver.Resolution? res, out WdiFailure? noDevice)) return noDevice;
        UsbDevice device = res.Device;
        if (EnforceHardwareIdMatchesDevice(r, device).TryGetError(out WdiFailure? otherDevice)) return otherDevice;

        DriverType type;
        if (mode == InstallMode.Reinstall)
        {
            if (!res.Connected || device.Driver is null)
                return new WdiFailure(WdiError.NoDevice, "Reinstall needs a connected device that already has a driver; " + FilterText(r) + " (see `list --all`)");
            if (TypeFromService(device.Driver) is not { } current)
                return new WdiFailure(WdiError.NotSupported,
                    $"The current driver '{device.Driver}' is not one PlugForge can install (WinUSB, libusb0, libusbK, usbser); use `replace` with an explicit driver");
            type = current;
        }
        else if (!ParseDriver(r.Driver ?? "winusb").TryGetValue(out type, out WdiFailure? unknownDriver))
        {
            return unknownDriver;
        }

        if (mode == InstallMode.Replace && (!res.Connected || device.Driver is null))
            return new WdiFailure(WdiError.NoDevice, "Replace needs a connected device that already has a driver; " + FilterText(r) + " - use `install` for driverless or absent devices (see `list --all`)");

        // Same pack validation as a real run, so a dry run never reports success for something that would fail.
        if (DriverPackager.ValidatePack(type, r.DriverPack).TryGetError(out WdiFailure? badPack)) return badPack;

        if (r.Filter && (type != DriverType.LibUsb0 || string.IsNullOrWhiteSpace(r.DriverPack)))
            return new WdiFailure(WdiError.InvalidParam, "--filter (libusb-win32 filter driver mode) requires -t libusb0 and --driver-pack");

        var options = new PrepareOptions
        {
            DriverType = type,
            VendorName = r.Manufacturer,
            DeviceGuid = r.Guid,
            UseWcidDriver = r.Wcid,
            DisableCat = r.NoCat,
            DisableSigning = r.NoSign,
            CertSubject = r.CertSubject,
            DriverPackDirectory = r.DriverPack,
            ExternalInf = r.ExternalInf,
            HardwareId = r.HardwareId,
        };
        return new Plan(device, res.Connected, options);
    }

    public static DriverType? TypeFromService(string service) => service.ToLowerInvariant() switch
    {
        "winusb" => DriverType.WinUsb,
        "libusb0" => DriverType.LibUsb0,
        "libusbk" => DriverType.LibUsbK,
        "usbser" => DriverType.Cdc,
        _ => null,
    };

    public static Result<DriverType, WdiFailure> ParseDriver(string text) => text.Trim().ToLowerInvariant() switch
    {
        "winusb" or "0" => DriverType.WinUsb,
        "libusb0" or "libusb-win32" or "libusb" or "1" => DriverType.LibUsb0,
        "libusbk" or "2" => DriverType.LibUsbK,
        "cdc" or "usbser" or "3" => DriverType.Cdc,
        "user" or "custom" or "4" => DriverType.User,
        _ => new WdiFailure(WdiError.InvalidParam, $"Unknown driver '{text}' (use winusb, libusb0, libusbk, cdc, user)"),
    };
}
