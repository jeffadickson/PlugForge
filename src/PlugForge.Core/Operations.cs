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
    public static OperationResult List(bool all, bool hubs, ILogger? logger = null)
    {
        try
        {
            var devices = DeviceEnumerator.List(new ListOptions { ListAll = all, ListHubs = hubs, TrimWhitespace = true }, logger)
                .Select(DeviceView.From).ToList();
            return OperationResult.Ok($"{devices.Count} device(s)", devices);
        }
        catch (WdiException ex) when (ex.Error == WdiError.NoDevice)
        {
            return OperationResult.Ok("0 device(s)", Array.Empty<DeviceView>());
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }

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
        return OperationResult.Ok("guardrail policy from " + source, new { source, auditLog = AuditLog.PrimaryPath, effective, policy });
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
    public static OperationResult Prepare(DriverRequest r, ILogger? logger = null)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(r.Out))
                return OperationResult.Fail(WdiError.InvalidParam, "An output directory is required");
            var (device, _, options) = Build(r, mode: null, logger);
            GuardrailPolicy policy = GuardrailPolicy.Current;
            // Writing files is a change too: a read-only policy refuses it (a dry run only reports).
            if (policy.ReadOnly && !r.DryRun)
            {
                AuditLog.Write("prepare", "denied", new { device = device.VidPid, reason = "policy is read-only", r.Out }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: policy is read-only");
            }
            // Signing installs a self-signed root/publisher certificate machine-wide, so it is policy controlled.
            bool wouldSign = !options.DisableCat && !options.DisableSigning && SystemInfo.IsElevated();
            if (wouldSign && !policy.AllowSelfSigning)
            {
                AuditLog.Write("prepare", "denied", new { device = device.VidPid, reason = "self-signing not allowed" }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: self-signing is not allowed; pass noSign/--no-sign");
            }
            if (r.DryRun)
                return OperationResult.Ok($"[dry run] would write the {options.DriverType} driver package for {device.Description} ({device.VidPid}) to {Path.GetFullPath(r.Out)}" +
                                          $"{(wouldSign ? ", with a self-signed catalog (certificate added to machine stores)" : "")}",
                    new { dryRun = true, directory = Path.GetFullPath(r.Out), inf = r.Inf, driver = options.DriverType.ToString(), signing = wouldSign });
            if (wouldSign && AuditStart("prepare-sign", new { device = device.VidPid, r.Out, r.DriverPack, r.CertSubject, r.HardwareId, r.Guid }, logger) is { } auditFail)
                return auditFail;
            PrepareResult pr;
            if (wouldSign || SystemInfo.IsElevated())
            {
                // Build and sign in an administrator-only directory, then hand the finished package to the requested folder.
                string stage = Security.CreateAdminStagingDirectory();
                try
                {
                    PrepareResult staged = DriverPackager.Prepare(device, stage, r.Inf, options, logger);
                    DriverWorkflow.CopyDirectory(stage, Path.GetFullPath(r.Out));
                    string outFull = Path.GetFullPath(r.Out);
                    pr = staged with
                    {
                        OutputDirectory = outFull,
                        InfPath = Path.Combine(outFull, Path.GetFileName(staged.InfPath)),
                        CatPath = staged.CatPath is null ? null : Path.Combine(outFull, Path.GetFileName(staged.CatPath)),
                    };
                }
                finally
                {
                    try { Directory.Delete(stage, recursive: true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                }
            }
            else
            {
                pr = DriverPackager.Prepare(device, r.Out, r.Inf, options, logger);
            }
            return OperationResult.Ok($"Driver package for {device.Description} ({device.VidPid}) written to {pr.OutputDirectory}", pr);
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }

    /// <summary><c>install</c> / <c>replace</c> / <c>reinstall</c>.</summary>
    public static OperationResult Install(DriverRequest r, InstallMode mode, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        try
        {
            var (device, connected, options) = Build(r, mode, logger);
            string verb = mode.ToString().ToLowerInvariant();
            string summary = $"{verb} {options.DriverType} for \"{device.Description}\" ({device.VidPid}; current driver: {device.Driver ?? "none"}; " +
                             $"{(connected ? "connected" : "not connected - will be staged")})";
            // Windows binds a driver by hardware id: every connected device with the same id gets it.
            int sharing = connected && device.HardwareId is not null
                ? SafeList(logger).Count(d => string.Equals(d.HardwareId, device.HardwareId, StringComparison.OrdinalIgnoreCase))
                : 0;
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
                AuditLog.Write(verb, "denied", new { summary, reason = decision.Reason }, logger);
                return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + decision.Reason, new { summary });
            }

            if (r.DryRun)
                return OperationResult.Ok("[dry run] " + summary, new { dryRun = true, summary, device = DeviceView.From(device) });

            // Not elevated, but the no-UAC runner is installed: let it do the work (policy is re-checked on that side).
            if (!SystemInfo.IsElevated() && ElevatedRunner.IsInstalled)
                return ElevatedRunner.Delegate(verb, r, logger);

            if (AuditStart(verb, new
            {
                summary, deviceId = device.DeviceId, signing = !options.DisableCat && !options.DisableSigning,
                r.Out, r.DriverPack, r.ExternalInf, r.Guid, r.HardwareId, r.CertSubject, r.Filter, r.Wcid,
            }, logger) is { } auditFail) return auditFail;

            var io = new InstallOptions
            {
                InstallFilterDriver = r.Filter,
                PendingInstallTimeoutMs = r.TimeoutMs,
                DriverPackDirectory = options.DriverPackDirectory,
            };
            WorkflowResult wr = DriverWorkflow.PrepareAndInstall(device, options, io, r.Out, r.KeepFiles, r.Inf, logger);
            InstallResult ir = wr.Install!;

            // After a successful install of a connected device, check which driver Windows actually bound: a vendor INF that
            // matches better can win, and a kernel driver can be refused by code integrity.
            (bool? verified, string? boundDriver) = (null, null);
            string? warning = SystemInfo.KernelDriverWarning(options.DriverType);
            string message = ir.Message;
            if (ir.Success && connected && device.DeviceId is not null && !r.Filter && options.DriverType != DriverType.User)
            {
                uint problem;
                (verified, boundDriver, problem) = VerifyBinding(device.DeviceId, options.DriverType, logger);
                if (problem == 52)
                    message += " WARNING: Windows reports problem code 52 (driver signature): kernel code integrity (Secure Boot / HVCI / S mode) refused the self-signed catalog; use WinUSB or a properly signed driver.";
                else if (problem != 0)
                    message += $" WARNING: the device shows problem code {problem} in Device Manager.";
                if (verified == false)
                    message += $" WARNING: Windows bound '{boundDriver ?? "no driver"}' instead of {options.DriverType}; a better-matching vendor package may have won - try `restore` or check Device Manager.";
            }
            if (warning is not null) message += " NOTE: " + warning;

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
                setupLog = ir.SetupLog,
            };
            AuditLog.Write(verb, ir.Success ? "succeeded" : "failed",
                new { summary, error = ir.Error.ToString(), ir.Message, ir.RebootRequired, certificate = wr.Prepare?.CertThumbprint, verified, boundDriver }, logger);
            logger.LogDebug("result: {Error} {Message}", ir.Error, message);
            return ir.Success
                ? OperationResult.Ok(message, data)
                : OperationResult.Fail(ir.Error, message, data);
        }
        catch (WdiException ex) { return OperationResult.Fail(ex.Error, ex.Message); }
    }

    /// <summary>Polls briefly for the device to finish re-enumeration, then reports whether the expected service is bound.</summary>
    internal static (bool? Verified, string? Bound, uint Problem) VerifyBinding(string deviceId, DriverType type, ILogger logger)
    {
        string? expected = type switch
        {
            DriverType.WinUsb => "WinUSB", DriverType.LibUsb0 => "libusb0", DriverType.LibUsbK => "libusbK", DriverType.Cdc => "usbser", _ => null,
        };
        if (expected is null) return (null, null, 0);
        string? bound = null;
        uint problem = 0;
        for (int i = 0; i < 10; i++)
        {
            UsbDevice? d = SafeList(logger).FirstOrDefault(x => string.Equals(x.DeviceId, deviceId, StringComparison.OrdinalIgnoreCase));
            bound = d?.Driver;
            problem = d?.ProblemCode ?? 0;
            if (string.Equals(bound, expected, StringComparison.OrdinalIgnoreCase) && problem == 0) return (true, bound, 0);
            Thread.Sleep(500);
        }
        return (false, bound, problem);
    }

    /// <summary><c>trust-cert</c>: add a certificate file to the machine Trusted Publisher store.</summary>
    public static OperationResult TrustCertificate(string file, bool confirm)
    {
        if (!File.Exists(file)) return OperationResult.Fail(WdiError.NotFound, $"File not found: {file}");
        GuardrailPolicy.Decision decision = GuardrailPolicy.Current.EvaluateTrustCertificate();
        if (!decision.Allowed)
        {
            AuditLog.Write("trust-cert", "denied", new { file, reason = decision.Reason });
            return OperationResult.Fail(WdiError.PolicyDenied, "Denied by guardrail policy: " + decision.Reason);
        }
        if (!SystemInfo.IsElevated()) return OperationResult.Fail(WdiError.NeedsAdmin, "Administrator privileges are required.");
        if (!confirm) return OperationResult.Fail(WdiError.UserCancel, "This changes machine-wide trust; confirmation is required.");
        try
        {
            SelfSigner.InstallTrustedPublisher(File.ReadAllBytes(file));
            AuditLog.Write("trust-cert", "succeeded", new { file });
            return OperationResult.Ok("Certificate installed in the Trusted Publisher store.");
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or UnauthorizedAccessException or IOException)
        {
            return OperationResult.Fail(WdiError.Access, ex.Message);
        }
    }


    /// <summary>
    /// A <c>hardwareId</c> override may refine the id written to the INF (e.g. add REV_xxxx) but must stay the SAME device the request resolved:
    /// otherwise the blocked / allowed / protected checks (which run on the resolved device) would be bypassed by writing an INF for some other
    /// device's id. The id's VID:PID is also checked against the policy's device lists.
    /// </summary>
    internal static void EnforceHardwareIdMatchesDevice(DriverRequest r, UsbDevice device)
    {
        if (string.IsNullOrWhiteSpace(r.HardwareId)) return;
        var m = System.Text.RegularExpressions.Regex.Match(r.HardwareId!, @"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        var miMatch = System.Text.RegularExpressions.Regex.Match(r.HardwareId!, "&MI_([0-9A-Fa-f]{2})", System.Text.RegularExpressions.RegexOptions.IgnoreCase);   // REV_xxxx may sit between PID and MI
        if (!m.Success) throw new WdiException(WdiError.InvalidParam, $"hardwareId '{r.HardwareId}' has no VID_xxxx&PID_xxxx");
        int vid = Convert.ToInt32(m.Groups[1].Value, 16), pid = Convert.ToInt32(m.Groups[2].Value, 16);
        int? mi = miMatch.Success ? Convert.ToInt32(miMatch.Groups[1].Value, 16) : null;
        bool sameDevice = vid == device.Vid && pid == device.Pid && (mi is null ? !device.IsComposite : device.IsComposite && device.Mi == mi);
        if (!sameDevice)
            throw new WdiException(WdiError.PolicyDenied,
                $"hardwareId '{r.HardwareId}' is not the target device {device.VidPid}{(device.IsComposite ? $"/MI_{device.Mi:X2}" : "")}: it can only refine the target's own id (e.g. add REV_xxxx), not name another device");
        GuardrailPolicy.Decision d = GuardrailPolicy.Current.EvaluateUsbId(vid, pid);
        if (!d.Allowed) throw new WdiException(WdiError.PolicyDenied, "Denied by guardrail policy: " + d.Reason);
    }
    // ---- shared request -> device/options ---------------------------------------------------------------------------
    /// <summary>
    /// Validates every free-form value of a request BEFORE any file is touched (INF injection, certificate-subject abuse,
    /// path abuse). Throws <see cref="WdiException"/>.
    /// </summary>
    internal static void ValidateRequest(DriverRequest r)
    {
        Security.RequireInfName(r.Inf);
        if (!string.IsNullOrWhiteSpace(r.Guid)) Security.RequireGuid(r.Guid!);
        if (!string.IsNullOrWhiteSpace(r.HardwareId)) Security.RequireHardwareId(r.HardwareId!);
        if (!string.IsNullOrWhiteSpace(r.CertSubject)) Security.RequireCertSubject(r.CertSubject!);
        if (!string.IsNullOrWhiteSpace(r.Out)) Security.ValidateOutputDirectory(r.Out!);
        if (!string.IsNullOrWhiteSpace(r.DriverPack)) Security.ValidateInputPath(r.DriverPack!, "driver pack");
        if (!string.IsNullOrWhiteSpace(r.Preset)) Security.ValidateInputPath(r.Preset!, "preset");
        if (!string.IsNullOrWhiteSpace(r.ExternalInf))
        {
            if (!GuardrailPolicy.Current.AllowExternalInf)
                throw new WdiException(WdiError.PolicyDenied, "External INF templates are not allowed by policy (set allowExternalInf)");
            Security.ValidateInputPath(r.ExternalInf!, "external inf");
        }
        if (r.Name is { Length: > 200 } || r.Manufacturer is { Length: > 200 })
            throw new WdiException(WdiError.InvalidParam, "Device name and manufacturer are limited to 200 characters");
    }

    /// <summary>Human-readable form of the device selection in a request, for error messages ("device 9999:9999 serial 'X' ...").</summary>
    internal static string FilterText(DriverRequest r) =>
        "no connected device matches" + (r.Vid is null ? "" : $" {r.Vid:X4}:{r.Pid:X4}") + (r.Mi is null ? "" : $" MI {r.Mi:X2}")
        + (r.Serial is null ? "" : $" serial '{r.Serial}'") + (r.Location is null ? "" : $" location '{r.Location}'")
        + (r.DeviceId is null ? "" : $" instance '{r.DeviceId}'");

    private static (UsbDevice Device, bool Connected, PrepareOptions Options) Build(DriverRequest r, InstallMode? mode, ILogger? logger)
    {
        ValidateRequest(r);
        if (!string.IsNullOrWhiteSpace(r.Preset))
        {
            Preset preset = IniFiles.LoadPreset(r.Preset!);
            r = r with
            {
                Vid = r.Vid ?? preset.Vid,
                Pid = r.Pid ?? preset.Pid,
                Mi = r.Mi ?? preset.Mi,
                Name = r.Name ?? preset.Description,
                Guid = r.Guid ?? preset.Guid,
            };
        }
        DeviceResolver.Resolution res = DeviceResolver.Resolve(r.DeviceId, r.Vid, r.Pid, r.Mi, r.Name, logger, r.Serial, r.Location);
        UsbDevice device = res.Device;
        EnforceHardwareIdMatchesDevice(r, device);

        DriverType type;
        if (mode == InstallMode.Reinstall)
        {
            if (!res.Connected || device.Driver is null)
                throw new WdiException(WdiError.NoDevice, "Reinstall needs a connected device that already has a driver; " + FilterText(r) + " (see `list --all`)");
            type = TypeFromService(device.Driver)
                ?? throw new WdiException(WdiError.NotSupported,
                    $"The current driver '{device.Driver}' is not one PlugForge can install (WinUSB, libusb0, libusbK, usbser); use `replace` with an explicit driver");
        }
        else
        {
            type = ParseDriver(r.Driver ?? "winusb");
        }

        if (mode == InstallMode.Replace && (!res.Connected || device.Driver is null))
            throw new WdiException(WdiError.NoDevice, "Replace needs a connected device that already has a driver; " + FilterText(r) + " - use `install` for driverless or absent devices (see `list --all`)");

        // Same pack validation as a real run, so a dry run never reports success for something that would fail.
        if (type is DriverType.LibUsb0 or DriverType.LibUsbK) DriverPackager.ValidatePack(type, r.DriverPack);

        if (r.Filter && (type != DriverType.LibUsb0 || string.IsNullOrWhiteSpace(r.DriverPack)))
            throw new WdiException(WdiError.InvalidParam, "--filter (libusb-win32 filter driver mode) requires -t libusb0 and --driver-pack");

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
        return (device, res.Connected, options);
    }

    public static DriverType? TypeFromService(string service) => service.ToLowerInvariant() switch
    {
        "winusb" => DriverType.WinUsb,
        "libusb0" => DriverType.LibUsb0,
        "libusbk" => DriverType.LibUsbK,
        "usbser" => DriverType.Cdc,
        _ => null,
    };

    public static DriverType ParseDriver(string text) => text.Trim().ToLowerInvariant() switch
    {
        "winusb" or "0" => DriverType.WinUsb,
        "libusb0" or "libusb-win32" or "libusb" or "1" => DriverType.LibUsb0,
        "libusbk" or "2" => DriverType.LibUsbK,
        "cdc" or "usbser" or "3" => DriverType.Cdc,
        "user" or "custom" or "4" => DriverType.User,
        _ => throw new WdiException(WdiError.InvalidParam, $"Unknown driver '{text}' (use winusb, libusb0, libusbk, cdc, user)"),
    };

    public static ushort ParseId(string text, string what)
    {
        string t = text.Trim();
        if (t.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) t = t[2..];
        if (ushort.TryParse(t, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ushort v)) return v;
        throw new WdiException(WdiError.InvalidParam, $"'{text}' is not a valid hexadecimal {what}");
    }
}
