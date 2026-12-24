using System.CommandLine;
using System.CommandLine.Help;
using System.CommandLine.Invocation;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using PlugForge.Cli;
using PlugForge.Core;
using PlugForge.Mcp;

// Every Zadig function is one command: list, vendor, info, policy, extract/prepare, inf, install, replace, reinstall, restore,
// enable/disable/restart/remove-device, drivers, driver-remove, tree, export, pack-verify, cert-list, cert-cleanup, harden,
// audit-verify, trust-cert, check-updates, update, run (JSON commands), elevated (no-UAC runner), tui, mcp, completion, exit-codes.
//
// Output contract: results go to stdout (text, or one JSON envelope with --json), diagnostics and logs go to stderr.
// Exit codes: 0 = success, otherwise |WdiError| (see `plugforge exit-codes`); 2 is also used for command-line usage errors.

Console.OutputEncoding = System.Text.Encoding.UTF8;

// --json is added per command (not globally) so it is only advertised where it means something.
var json = new Option<bool>("--json") { Description = "Machine readable JSON output (one envelope on stdout; logs stay on stderr)" };
var logLevel = new Option<LogLevel>("--log-level", "-l")
{
    Description = "Log verbosity on stderr (Trace, Debug, Information, Warning, Error, None)",
    DefaultValueFactory = _ => LogLevel.Warning,
    Recursive = true,
};
var logFile = new Option<string?>("--log-file") { Description = "Also write a full Debug log to this file (or set PLUGFORGE_LOG_FILE)", Recursive = true };
var policyFile = new Option<string?>("--policy") { Description = @"Guardrail policy file (default: PLUGFORGE_POLICY or %ProgramData%\PlugForge\policy.json)", Recursive = true };
var iniFile = new Option<string?>("--ini") { Description = "zadig.ini with defaults (default driver, list_all, include_hubs, default_dir); also PLUGFORGE_INI or ./zadig.ini", Recursive = true };

var root = new RootCommand("plugforge - USB driver installer for WinUSB, libusb-win32, libusbK and USB serial (a .NET port of Zadig / libwdi)")
{
    logLevel,
    logFile,
    policyFile,
    iniFile,
};

var noJson = new HashSet<Command>();     // commands that must not get --json

// ---- list ---------------------------------------------------------------------------------------------------------
var listAll = new Option<bool>("--all", "-a") { Description = "List all devices, including the ones that already have a driver" };
var listHubs = new Option<bool>("--hubs") { Description = "Include hubs and composite parents" };
var list = new Command("list", "List USB devices (driverless only, unless --all)") { listAll, listHubs };
list.SetAction(pr => Cli.Execute(pr, json, () =>
    PlugForgeOperations.List(pr.GetValue(listAll) || Cli.Ini.ListAll, pr.GetValue(listHubs) || Cli.Ini.IncludeHubs, Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(list);

// ---- vendor -------------------------------------------------------------------------------------------------------
var vendorArg = new Argument<string>("vid") { Description = "Vendor id in hex (e.g. 045E)" };
var vendor = new Command("vendor", "Look up a USB vendor name from its VID (an unknown VID is not an error: found=false)") { vendorArg };
vendor.SetAction(pr => Cli.Execute(pr, json, () => UsbIds.ParseId(pr.GetValue(vendorArg)!, "VID").Match(PlugForgeOperations.Vendor, f => f)));
root.Subcommands.Add(vendor);

// ---- info / policy ------------------------------------------------------------------------------------------------
var info = new Command("info", "Show environment details (OS, elevation, test-signing, Secure Boot / HVCI, bundled vendor table)");
info.SetAction(pr => Cli.Execute(pr, json, PlugForgeOperations.Info));
root.Subcommands.Add(info);

var policy = new Command("policy", "Show the guardrail policy in force (what installs are refused, and why) and where it was loaded from");
policy.SetAction(pr => Cli.Execute(pr, json, PlugForgeOperations.ShowPolicy));
root.Subcommands.Add(policy);

// ---- shared device/driver options ---------------------------------------------------------------------------------
var c = new
{
    Device = new Option<string?>("--device", "-D") { Description = "Device instance id (see `list --json`); alternative to --vid/--pid" },
    Vid = new Option<string?>("--vid", "-v") { Description = "Vendor id (hex, e.g. 045E)" },
    Pid = new Option<string?>("--pid", "-p") { Description = "Product id (hex, e.g. 0289)" },
    Mi = new Option<string?>("--iid", "-i", "--mi") { Description = "Composite interface number (MI)" },
    Serial = new Option<string?>("--serial", "-s") { Description = "Pick one of several identical devices by serial number / port id (shown by `list`)" },
    Location = new Option<string?>("--location") { Description = "Pick one of several identical devices by bus location, e.g. Port_#0001.Hub_#0004 (shown by `list`)" },
    AllMatching = new Option<bool>("--all-matching") { Description = "Acknowledge that Windows binds drivers per hardware id: apply to / restore ALL connected devices that share it" },
    Name = new Option<string?>("--name", "-n") { Description = "Device name (default: the connected device's description)" },
    Manufacturer = new Option<string?>("--manufacturer", "-m") { Description = "Manufacturer written to the inf (default: usb.ids vendor)" },
    Inf = new Option<string>("--inf", "-f") { Description = "inf file name", DefaultValueFactory = _ => DriverWorkflow.DefaultInfName },
    Type = new Option<string>("--type", "-t", "--driver") { Description = "Driver: winusb (default), libusb0, libusbk, cdc, user (or 0-4)", DefaultValueFactory = _ => "winusb" },
    Wcid = new Option<bool>("--wcid", "-w") { Description = "Use a generic WCID driver instead of a device specific one" },
    Guid = new Option<string?>("--guid") { Description = "Device interface GUID, with braces (default: generated)" },
    NoCat = new Option<bool>("--no-cat") { Description = "Do not create a catalog (.cat) file" },
    NoSign = new Option<bool>("--no-sign") { Description = "Create the catalog but do not self-sign it / install a certificate" },
    CertSubject = new Option<string?>("--cert-subject") { Description = "Subject for the self-signed certificate (must end in '(PlugForge autogenerated)')" },
    Pack = new Option<string?>("--driver-pack", "-P") { Description = @"Directory with libusb0/libusbK binaries (x86\, amd64\, arm64\ subfolders); for `user`, the files to copy" },
    ExternalInf = new Option<string?>("--external", "-e") { Description = "Use this inf file as the template instead of the built-in one (needs allowExternalInf in the policy)" },
    Preset = new Option<string?>("--preset") { Description = "Zadig preset file (zadig_preset.cfg) supplying VID/PID/MI/name/GUID" },
    HardwareId = new Option<string?>("--hardware-id") { Description = "Full hardware id for the INF, e.g. VID_1209&PID_0001&REV_0100" },
};
var outDir = new Option<string?>("--out", "-o") { Description = "Output directory (required for extract/inf; for installs a kept build directory)" };
var filter = new Option<bool>("--filter") { Description = "libusb-win32 filter driver mode (requires -t libusb0 and --driver-pack)" };
var timeout = new Option<int>("--timeout", "-T") { Description = "Milliseconds to wait for pending installations", DefaultValueFactory = _ => 120_000 };
var keep = new Option<bool>("--keep-files") { Description = "Keep the generated package directory" };
var dryRun = new Option<bool>("--dry-run") { Description = "Show what would be done, change nothing" };

Option[] Identity() => [c.Device, c.Vid, c.Pid, c.Mi, c.Serial, c.Location, c.AllMatching];
Option[] Naming() => [c.Name, c.Manufacturer, c.Inf];
Option[] DriverChoice() => [c.Type, c.Wcid, c.Guid, c.Pack, c.Preset, c.HardwareId];
Option[] Signing() => [c.NoCat, c.NoSign, c.CertSubject, c.ExternalInf];

void AddOptions(Command cmd, IEnumerable<Option> options)
{
    foreach (Option o in options) cmd.Options.Add(o);
}

bool Has(ParseResult pr, params string[] names) => pr.Tokens.Any(t => names.Contains(t.Value));

/// Builds the request and hands it to the operation; an id that does not parse is the operation's failure.
OperationResult With(ParseResult pr, bool withType, Func<DriverRequest, OperationResult> operation) => ToRequest(pr, withType).Match(operation, f => f);

Result<DriverRequest, WdiFailure> ToRequest(ParseResult pr, bool withType) => UsbIds.ParseDevice(pr.GetValue(c.Vid), pr.GetValue(c.Pid), pr.GetValue(c.Mi)).Map(ids => new DriverRequest
{
    DeviceId = pr.GetValue(c.Device),
    Vid = ids.Vid,
    Pid = ids.Pid,
    Mi = ids.Mi,
    Serial = pr.GetValue(c.Serial),
    Location = pr.GetValue(c.Location),
    AllMatching = pr.GetValue(c.AllMatching),
    Name = pr.GetValue(c.Name),
    Manufacturer = pr.GetValue(c.Manufacturer),
    Inf = pr.GetValue(c.Inf) ?? DriverWorkflow.DefaultInfName,
    Driver = withType ? (Has(pr, "--type", "-t", "--driver") ? pr.GetValue(c.Type) : Cli.Ini.DefaultDriverName ?? pr.GetValue(c.Type)) : null,
    Wcid = pr.GetValue(c.Wcid),
    Guid = pr.GetValue(c.Guid),
    NoCat = pr.GetValue(c.NoCat),
    NoSign = pr.GetValue(c.NoSign),
    CertSubject = pr.GetValue(c.CertSubject),
    DriverPack = pr.GetValue(c.Pack),
    ExternalInf = pr.GetValue(c.ExternalInf),
    Preset = pr.GetValue(c.Preset),
    HardwareId = pr.GetValue(c.HardwareId),
    Out = pr.GetValue(outDir),
    Filter = Has(pr, "--filter"),
    TimeoutMs = Has(pr, "--timeout", "-T") ? pr.GetValue(timeout) : 120_000,
    KeepFiles = Has(pr, "--keep-files"),
    DryRun = Has(pr, "--dry-run"),
});

// ---- extract / prepare / inf --------------------------------------------------------------------------------------
Command MakeExtract(string name, string description)
{
    var cmd = new Command(name, description);
    AddOptions(cmd, [.. Identity(), .. Naming(), .. DriverChoice(), .. Signing(), outDir, dryRun]);
    cmd.SetAction(pr => Cli.Execute(pr, json, () => With(pr, true, r => PlugForgeOperations.Prepare(r with { Out = r.Out ?? Cli.Ini.DefaultDir }, Cli.CreateLogger(pr.GetValue(logLevel))))));
    return cmd;
}
root.Subcommands.Add(MakeExtract("extract", "Extract the driver files (inf, catalog, binaries) to a directory without installing (Zadig's \"Extract Files\")"));
root.Subcommands.Add(MakeExtract("prepare", "Alias of extract"));

var inf = new Command("inf", "INF wizard: write an INF for any hardware id (no catalog, no installation; works for devices that are not connected)");
AddOptions(inf, [.. Identity(), .. Naming(), .. DriverChoice(), outDir, dryRun]);
inf.SetAction(pr => Cli.Execute(pr, json, () => With(pr, true, r => PlugForgeOperations.Inf(r, Cli.CreateLogger(pr.GetValue(logLevel))))));
root.Subcommands.Add(inf);

// ---- install / replace / reinstall --------------------------------------------------------------------------------
Command MakeInstall(string name, string description, InstallMode mode, bool withType)
{
    var cmd = new Command(name, description);
    Option[] driverOptions = withType ? DriverChoice() : [c.Guid, c.Pack, c.Preset];
    AddOptions(cmd, [.. Identity(), .. Naming(), .. driverOptions, .. Signing(), outDir, filter, timeout, keep, dryRun]);
    cmd.SetAction(pr => Cli.Execute(pr, json, () =>
        With(pr, withType, r => PlugForgeOperations.Install(r, mode, Cli.CreateLogger(pr.GetValue(logLevel))))));
    return cmd;
}
root.Subcommands.Add(MakeInstall("install", "Install a driver for a device (connected or not). Requires an elevated prompt, or `elevated setup` once.", InstallMode.Install, true));
root.Subcommands.Add(MakeInstall("replace", "Replace the driver of a connected device that already has one (Zadig's \"Replace Driver\"). Requires an elevated prompt, or `elevated setup` once.", InstallMode.Replace, true));
root.Subcommands.Add(MakeInstall("reinstall", "Reinstall the driver a connected device already uses (Zadig's \"Reinstall Driver\"). Requires an elevated prompt, or `elevated setup` once.", InstallMode.Reinstall, false));

// ---- device management (pnputil / USBDeview-style) ----------------------------------------------------------------
Command MakeDeviceCommand(string name, string description, Func<DriverRequest, bool, ILogger, OperationResult> body)
{
    var cmd = new Command(name, description);
    AddOptions(cmd, [.. Identity(), dryRun]);
    cmd.SetAction(pr => Cli.Execute(pr, json, () => With(pr, false, r => body(r, r.DryRun, Cli.CreateLogger(pr.GetValue(logLevel))))));
    return cmd;
}
var backupOpt = new Option<string?>("--backup") { Description = "Export the removed driver packages and device certificate to this folder first (undo)" };
var restoreCmd = new Command("restore", "Restore a device's default driver (removes the PlugForge/libusb packages bound or published for it and its certificate, then rescans). Requires an elevated prompt, or `elevated setup` once.");
AddOptions(restoreCmd, [.. Identity(), dryRun, backupOpt]);
restoreCmd.SetAction(pr => Cli.Execute(pr, json, () => With(pr, false, r => PlugForgeOperations.Restore(r with { Backup = pr.GetValue(backupOpt) }, r.DryRun, Cli.CreateLogger(pr.GetValue(logLevel))))));
root.Subcommands.Add(restoreCmd);
root.Subcommands.Add(MakeDeviceCommand("enable", "Enable a device", (r, dry, log) => PlugForgeOperations.DeviceControl("enable", r, dry, log)));
root.Subcommands.Add(MakeDeviceCommand("disable", "Disable a device", (r, dry, log) => PlugForgeOperations.DeviceControl("disable", r, dry, log)));
root.Subcommands.Add(MakeDeviceCommand("restart", "Restart a device", (r, dry, log) => PlugForgeOperations.DeviceControl("restart", r, dry, log)));
root.Subcommands.Add(MakeDeviceCommand("remove-device", "Remove (uninstall) a device node (blocked by the default policy)", (r, dry, log) => PlugForgeOperations.DeviceControl("remove", r, dry, log)));

// ---- driver store -------------------------------------------------------------------------------------------------
var drvClass = new Option<string?>("--class") { Description = "Only packages of this device class (e.g. USB, USBDevice)" };
var drvProvider = new Option<string?>("--provider") { Description = "Only packages whose provider contains this text" };
var drvOwn = new Option<bool>("--own") { Description = "Only packages created by PlugForge / libwdi" };
var drivers = new Command("drivers", "List driver-store packages (oemNN.inf) and the devices using them") { drvClass, drvProvider, drvOwn };
drivers.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.Drivers(pr.GetValue(drvClass), pr.GetValue(drvProvider), pr.GetValue(drvOwn), Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(drivers);

var rmName = new Argument<string>("name") { Description = "Published package name, e.g. oem42.inf" };
var rmUninstall = new Option<bool>("--uninstall") { Description = "Also uninstall it from devices using it" };
var rmForce = new Option<bool>("--force") { Description = "Delete even if devices use it" };
var driverRemove = new Command("driver-remove", "Delete a driver-store package (only PlugForge/libwdi packages unless the policy allows). Requires an elevated prompt.") { rmName, rmUninstall, rmForce, dryRun };
driverRemove.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.RemoveDriverPackage(pr.GetValue(rmName)!, pr.GetValue(rmUninstall), pr.GetValue(rmForce),
    Has(pr, "--dry-run"), Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(driverRemove);

// ---- tree / export ------------------------------------------------------------------------------------------------
var tree = new Command("tree", "Show the USB hub/device tree (like USB Device Tree Viewer)");
tree.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.Tree(Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(tree);

var exFormat = new Option<string>("--format", "-F") { Description = "csv or json", DefaultValueFactory = _ => "json" };
var exOut = new Option<string?>("--out", "-o") { Description = "Write to this .csv/.json file instead of stdout" };
var exAll = new Option<bool>("--all", "-a") { Description = "Include devices that already have a driver (default: driverless only, like `list`)" };
var export = new Command("export", "Export the device list as csv or json (same columns/fields in both)") { exFormat, exOut, exAll };
export.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.Export(pr.GetValue(exFormat)!, pr.GetValue(exOut), pr.GetValue(exAll) || Cli.Ini.ListAll, Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(export);

// ---- packs / certificates / audit / hardening ---------------------------------------------------------------------
var packDir = new Argument<string>("dir") { Description = @"Driver pack directory (x86\, amd64\, arm64\ subfolders)" };
var packVerify = new Command("pack-verify", "Check a libusb0/libusbK driver pack for this architecture and print SHA-256 hashes to compare with the release") { packDir };
packVerify.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.VerifyPack(pr.GetValue(packDir)!)));
root.Subcommands.Add(packVerify);

var piArchive = new Argument<string>("archive") { Description = "Downloaded libusb-win32 / libusbK binary release (.zip or .7z)" };
var piHash = new Option<string>("--sha256") { Description = "SHA-256 of the archive as published by the vendor (mandatory; nothing is extracted unless it matches)", Required = true };
var piOut = new Option<string>("--out") { Description = "Empty or new folder to receive the driver pack (use it with --driver-pack)", Required = true };
var packImport = new Command("pack-import", "Import a downloaded libusb0/libusbK .zip or .7z release as a driver pack after verifying its SHA-256 (offline; no network access)") { piArchive, piHash, piOut };
packImport.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.ImportPack(pr.GetValue(piArchive)!, pr.GetValue(piHash)!, pr.GetValue(piOut)!, Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(packImport);

var certList = new Command("cert-list", "List the self-signed certificates PlugForge/libwdi installed in the machine Root / Trusted Publisher stores");
certList.SetAction(pr => Cli.Execute(pr, json, PlugForgeOperations.CertList));
root.Subcommands.Add(certList);

var yes = new Option<bool>("--yes", "-y") { Description = "Confirm the machine-wide change" };
var ccThumb = new Option<string?>("--thumbprint") { Description = "Remove only this certificate (see cert-list)" };
var ccAll = new Option<bool>("--all") { Description = "Remove every PlugForge/libwdi self-signed certificate" };
var ccDry = new Option<bool>("--dry-run") { Description = "Preview only (the default unless --yes is given)" };
var certCleanup = new Command("cert-cleanup", "Remove PlugForge/libwdi self-signed certificates from the machine stores (--thumbprint X | --all). Without --yes it only previews. Requires an elevated prompt.") { ccThumb, ccAll, yes, ccDry };
certCleanup.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.CertCleanup(pr.GetValue(ccThumb), pr.GetValue(ccAll), pr.GetValue(yes) && !pr.GetValue(ccDry), Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(certCleanup);

var rbDir = new Argument<string>("directory") { Description = "The folder written by `restore --backup DIR` (contains oemNN folders and a certificates folder)" };
var rbDry = new Option<bool>("--dry-run") { Description = "Preview only (the default unless --yes is given)" };
var restoreBackup = new Command("restore-backup", "Undo a `restore --backup`: re-add the saved certificates (Root + TrustedPublisher) and driver packages. Without --yes it only previews. Requires an elevated prompt.") { rbDir, yes, rbDry };
restoreBackup.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.RestoreBackup(pr.GetValue(rbDir)!, pr.GetValue(yes) && !pr.GetValue(rbDry), Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(restoreBackup);

var auditFile = new Argument<string?>("file") { Description = "Audit log to check (default: the machine audit log)", Arity = ArgumentArity.ZeroOrOne };
var auditVerify = new Command("audit-verify", "Verify the audit log's hash chain (detects edited, removed or reordered entries)") { auditFile };
auditVerify.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.AuditVerify(pr.GetValue(auditFile))));
root.Subcommands.Add(auditVerify);

var status = new Command("status", "Fleet compliance snapshot (trusted policy, hardened data folder, intact audit chain, runner, certificates); exit 0 = compliant, 21 = not compliant");
var stVersion = new Option<string?>("--expect-version") { Description = "Fail unless the installed version equals this" };
var stPolicy = new Option<string?>("--expect-policy-sha256") { Description = "Fail unless the SHA-256 of the effective policy equals this (see `status --json`)" };
var stSigner = new Option<string?>("--expect-signer") { Description = "Fail unless plugforge.exe is Authenticode-signed by this certificate thumbprint" };
status.Options.Add(stVersion);
status.Options.Add(stPolicy);
status.Options.Add(stSigner);
var stCertDays = new Option<int?>("--min-cert-days") { Description = "Fail when a PlugForge/libwdi certificate expires within this many days (certificates are untimestamped)" };
status.Options.Add(stCertDays);
status.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.Status(pr.GetValue(stVersion), pr.GetValue(stPolicy), pr.GetValue(stSigner), pr.GetValue(stCertDays))));
root.Subcommands.Add(status);

var harden = new Command("harden", @"Lock down %ProgramData%\PlugForge: policy read-only and audit log append-only for non-administrators. Requires --yes and an elevated prompt.") { yes, dryRun };
harden.SetAction(pr => Cli.Execute(pr, json, () =>
    Has(pr, "--dry-run")
        ? OperationResult.Ok(@"[dry run] would make %ProgramData%\PlugForge administrator-owned (users: read policy, append-only audit.jsonl)")
        : pr.GetValue(yes)
            ? ElevatedRunner.Harden(Cli.CreateLogger(pr.GetValue(logLevel)))
            : OperationResult.Fail(WdiError.UserCancel, @"harden changes ACLs under %ProgramData%\PlugForge; re-run with --yes (or --dry-run to preview)")));
root.Subcommands.Add(harden);

// ---- trust-cert ---------------------------------------------------------------------------------------------------
var certFile = new Argument<string>("file") { Description = "Certificate file (.cer / .crt) to add to the Trusted Publisher store" };
var cert = new Command("trust-cert", "Install a certificate into the machine Trusted Publisher store (requires admin and --yes; --dry-run shows what would be trusted)") { certFile, yes, dryRun };
cert.SetAction(pr => Cli.Execute(pr, json, () =>
{
    string file = pr.GetValue(certFile)!;
    if (!Has(pr, "--dry-run")) return PlugForgeOperations.TrustCertificate(file, pr.GetValue(yes));
    if (!File.Exists(file)) return OperationResult.Fail(WdiError.NotFound, $"File not found: {file}");
    return Attempt.Get(() =>
    {
        using X509Certificate2 x = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(file));
        return OperationResult.Ok($"[dry run] would trust '{x.Subject}' (thumbprint {x.Thumbprint}, expires {x.NotAfter:yyyy-MM-dd}) as a Trusted Publisher machine-wide",
            new { dryRun = true, subject = x.Subject, thumbprint = x.Thumbprint, notAfter = x.NotAfter });
    }).Match(r => r, f => f.Cause is System.Security.Cryptography.CryptographicException
        ? OperationResult.Fail(WdiError.InvalidParam, "Not a valid certificate file: " + f.Message)
        : f);
}));
root.Subcommands.Add(cert);

// ---- updates ------------------------------------------------------------------------------------------------------
var updates = new Command("check-updates", "Check upstream Zadig (pbatard/libwdi releases) for a newer version");
updates.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.CheckUpdates(Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(updates);

var update = new Command("update", "Look for a newer PlugForge and, with --yes, install it (only for a copy installed with the PlugForge installer; needs an elevated prompt)") { yes, dryRun };
update.SetAction(pr => Cli.Execute(pr, json, () => PlugForgeOperations.Update(install: pr.GetValue(yes) && !Has(pr, "--dry-run"), Cli.CreateLogger(pr.GetValue(logLevel)))));
root.Subcommands.Add(update);

// ---- run (JSON commands) ------------------------------------------------------------------------------------------
var runFile = new Argument<string?>("file") { Description = "JSON command file, or - for stdin", Arity = ArgumentArity.ZeroOrOne };
var runText = new Option<string?>("--command", "-c") { Description = "Inline JSON instead of a file" };
var run = new Command("run",
    "Run commands described as JSON (one command object, an array, or {\"commands\":[...],\"stopOnError\":true}); output is always JSON. " +
    "Example: {\"command\":\"replace\",\"vid\":\"0403\",\"pid\":\"6010\",\"driver\":\"winusb\"}. Try {\"command\":\"help\"}.")
{
    runFile, runText,
};
run.SetAction(pr => Cli.PrintEnvelope(Cli.ReadCommands(pr.GetValue(runText), pr.GetValue(runFile))
    .Map(text => JsonCommands.Run(text, requireConfirm: false, Cli.CreateLogger(pr.GetValue(logLevel))))));
noJson.Add(run);
root.Subcommands.Add(run);

// ---- elevated (no-UAC runner) -------------------------------------------------------------------------------------
var elevated = new Command("elevated",
    "Run changes without a UAC prompt: `setup` once from an administrator prompt, then install/replace/reinstall/`run` work unattended");
var elSetup = new Command("setup", "Register the on-demand 'highest privileges' scheduled task for the current user (run once, elevated; copies the app to Program Files if needed)");
var elSystem = new Option<bool>("--system") { Description = "Run the task as SYSTEM for the users given with --allow-user (managed machines: Intune/SCCM run setup as SYSTEM)" };
var elAllow = new Option<string[]>("--allow-user") { Description = @"User (DOMAIN\name) allowed to use the SYSTEM runner; repeatable", AllowMultipleArgumentsPerToken = true };
elSetup.Options.Add(elSystem);
elSetup.Options.Add(elAllow);
var elBroad = new Option<bool>("--allow-broad-group") { Description = "Permit --allow-user to name a broad group (Everyone, Users, Domain Users...). Almost never what you want." };
elSetup.Options.Add(elBroad);
elSetup.SetAction(pr => Cli.Execute(pr, json, () => ElevatedRunner.Setup(logger: Cli.CreateLogger(pr.GetValue(logLevel)), system: pr.GetValue(elSystem), allowUsers: pr.GetValue(elAllow), allowBroadGroup: pr.GetValue(elBroad))));
var elRemove = new Command("remove", "Remove the scheduled task and its request directory (run elevated)");
elRemove.SetAction(pr => Cli.Execute(pr, json, () => ElevatedRunner.Remove(Cli.CreateLogger(pr.GetValue(logLevel)))));
var elStatus = new Command("status", "Show whether the no-UAC runner is installed");
elStatus.SetAction(pr => Cli.Execute(pr, json, () => ElevatedRunner.QueryInstalled().Match(installed => OperationResult.Ok(
    installed ? "installed" : "not installed", new { installed, task = ElevatedRunner.TaskName, elevated = SystemInfo.IsElevated() }), f => f)));
var elFile = new Argument<string?>("file") { Description = "JSON command file, or - for stdin", Arity = ArgumentArity.ZeroOrOne };
var elText = new Option<string?>("--command", "-c") { Description = "Inline JSON instead of a file" };
var elRun = new Command("run", "Send JSON commands to the elevated runner and print the result (same JSON as `run`; output is always JSON)") { elFile, elText };
elRun.SetAction(pr => Cli.PrintEnvelope(Cli.ReadCommands(pr.GetValue(elText), pr.GetValue(elFile)).Bind(text =>
{
    ILogger logger = Cli.CreateLogger(pr.GetValue(logLevel));
    return SystemInfo.IsElevated() ? Result.Ok<string, WdiFailure>(JsonCommands.Run(text, requireConfirm: false, logger)) : ElevatedRunner.Run(text, logger: logger);
})));
noJson.Add(elRun);
var elServe = new Command("serve", "(internal) process queued requests; started by the scheduled task") { Hidden = true };
elServe.SetAction(pr => ElevatedRunner.Serve(Cli.CreateLogger(pr.GetValue(logLevel))).Match(_ => 0, f => Cli.Fail(false, f)));
noJson.Add(elServe);
foreach (Command sub in new[] { elSetup, elRemove, elStatus, elRun, elServe }) elevated.Subcommands.Add(sub);
root.Subcommands.Add(elevated);

// ---- exit-codes / completion --------------------------------------------------------------------------------------
var exitCodes = new Command("exit-codes", "Print the exit codes (0 = success, otherwise the absolute libwdi error code)");
exitCodes.SetAction(pr => Cli.Execute(pr, json, () => OperationResult.Ok("exit codes", new { codes = Cli.ExitCodeTable() })));
root.Subcommands.Add(exitCodes);

var shell = new Argument<string>("shell") { Description = "Shell to generate completion for" };
shell.AcceptOnlyFromAmong("powershell");
var completion = new Command("completion", "Print a shell completion script: plugforge completion powershell | Out-String | Invoke-Expression") { shell };
completion.SetAction(pr => { Console.WriteLine(Cli.PowerShellCompletion); return 0; });
noJson.Add(completion);
root.Subcommands.Add(completion);

var completeWords = new Argument<string[]>("words") { Description = "w:<partial word> followed by the words typed so far", Arity = ArgumentArity.ZeroOrMore };
var complete = new Command("__complete", "(internal) completion candidates, one per line") { Hidden = true };
complete.Arguments.Add(completeWords);
complete.SetAction(pr =>
{
    string[] words = pr.GetValue(completeWords) ?? [];
    string partial = words.Length > 0 && words[0].StartsWith("w:", StringComparison.Ordinal) ? words[0][2..] : "";
    foreach (string candidate in Cli.Complete(root, words.Skip(1).ToList(), partial)) Console.WriteLine(candidate);
    return 0;
});
noJson.Add(complete);
root.Subcommands.Add(complete);

// ---- tui / mcp ----------------------------------------------------------------------------------------------------
var tuiAll = new Option<bool>("--all", "-a") { Description = "Start with all devices listed" };
var tui = new Command("tui", "Interactive terminal UI (built on Lacquer): pick a device, then install / replace / reinstall / extract (needs an interactive terminal; no --json)") { tuiAll };
tui.SetAction(async (pr, ct) => await PlugForge.Tui.TuiApp.RunAsync(Cli.CreateLogger(pr.GetValue(logLevel)), pr.GetValue(tuiAll), ct));
noJson.Add(tui);
root.Subcommands.Add(tui);

var mcp = new Command("mcp", "Run as a Model Context Protocol server over stdio (stdout = protocol, stderr = logs; no --json)");
mcp.SetAction(async (pr, ct) =>
{
    try
    {
        await McpHost.RunStdioAsync(args, pr.GetValue(logLevel), ct);
        return 0;
    }
    catch (OperationCanceledException) { return 0; }      // Ctrl+C is how this server is stopped, not a failure
});
noJson.Add(mcp);
root.Subcommands.Add(mcp);

// ---- --json on every command that has structured output -----------------------------------------------------------
void AddJson(Command cmd)
{
    if (cmd.Subcommands.Count == 0 && !noJson.Contains(cmd) && !cmd.Hidden) cmd.Options.Add(json);
    foreach (Command sub in cmd.Subcommands) AddJson(sub);
}
AddJson(root);

// ---- help footer: exit codes --------------------------------------------------------------------------------------
if (root.Options.OfType<HelpOption>().FirstOrDefault() is { Action: HelpAction defaultHelp } helpOption)
    helpOption.Action = new FooterHelpAction(defaultHelp, root);

// ---- run ----------------------------------------------------------------------------------------------------------
if (args.Length == 0) args = ["--help"];
bool wantsJson = Cli.WantsJson(args);
ParseResult parsed = root.Parse(args);

// Usage errors: one line (+ a suggestion) on stderr, exit 2 - never the full usage dump on stdout.
bool askedForHelp = args.Any(a => a is "--help" or "-h" or "-?" or "/?");   // `cmd --help` must work even when a required argument is missing
if (parsed.Errors.Count > 0 && !askedForHelp)
{
    // Prefer the most useful error: a mistyped command beats "required command was not provided".
    string message = (parsed.Errors.FirstOrDefault(e => e.Message.Contains("Unrecognized", StringComparison.OrdinalIgnoreCase)) ?? parsed.Errors[0]).Message;
    Match m = Regex.Match(message, "'([^']+)'");
    if (m.Success && message.Contains("Unrecognized", StringComparison.OrdinalIgnoreCase))
    {
        var names = root.Subcommands.Where(s => !s.Hidden).Select(s => s.Name)
            .Concat(parsed.CommandResult.Command.Subcommands.Where(s => !s.Hidden).Select(s => s.Name));
        string? best = names.Select(n => (Name: n, Distance: Distance(n, m.Groups[1].Value))).Where(x => x.Distance <= 2).OrderBy(x => x.Distance).Select(x => x.Name).FirstOrDefault();
        if (best is not null) message += $" Did you mean '{best}'?";
    }
    string hint = $"Try 'plugforge {string.Join(' ', parsed.CommandResult.Command == root ? [] : [parsed.CommandResult.Command.Name])} --help'".Replace("  ", " ");
    return wantsJson
        ? Cli.Fail(true, WdiError.InvalidParam, message + " " + hint)
        : Cli.Fail(false, WdiError.InvalidParam, message + Environment.NewLine + hint);
}

try
{
    // Global setup: debug log file, zadig.ini defaults and the guardrail policy (it fails closed if its file is unusable).
    Cli.LogFile = parsed.GetValue(logFile);
    if (!IniFiles.LoadIni(parsed.GetValue(iniFile)).TryGetValue(out ZadigIni? ini, out WdiFailure? noIni)) return Cli.Fail(wantsJson, noIni);
    Cli.Ini = ini;
    if (parsed.GetValue(policyFile) is { } pf)
    {
        if (!GuardrailPolicy.Load(pf).TryGetValue(out GuardrailPolicy? given, out WdiFailure? noPolicy)) return Cli.Fail(wantsJson, noPolicy);
        GuardrailPolicy.Current = given;
    }
    return await parsed.InvokeAsync(new InvocationConfiguration { EnableDefaultExceptionHandler = false });
}
catch (Exception ex) when (ex is not OutOfMemoryException)
{
    return Cli.Fail(wantsJson, WdiFailure.From(ex));      // the last line of defence: a bug is reported as one line, never as a crash
}

static int Distance(string a, string b)
{
    var d = new int[a.Length + 1, b.Length + 1];
    for (int i = 0; i <= a.Length; i++) d[i, 0] = i;
    for (int j = 0; j <= b.Length; j++) d[0, j] = j;
    for (int i = 1; i <= a.Length; i++)
        for (int j = 1; j <= b.Length; j++)
            d[i, j] = Math.Min(Math.Min(d[i - 1, j] + 1, d[i, j - 1] + 1), d[i - 1, j - 1] + (char.ToLowerInvariant(a[i - 1]) == char.ToLowerInvariant(b[j - 1]) ? 0 : 1));
    return d[a.Length, b.Length];
}

/// <summary>Prints the default help, then (for the top-level help) where to find the exit codes.</summary>
internal sealed class FooterHelpAction(HelpAction inner, Command root) : SynchronousCommandLineAction
{
    public override int Invoke(ParseResult parseResult)
    {
        int code = inner.Invoke(parseResult);
        if (parseResult.CommandResult.Command == root)
        {
            Console.Out.WriteLine();
            Console.Out.WriteLine("Output: results on stdout (--json for one JSON envelope), logs and errors on stderr.");
            Console.Out.WriteLine("Exit codes: 0 = success, otherwise the absolute libwdi error code (2 usage, 15 needs admin, 20 policy denied).");
            Console.Out.WriteLine("Run 'plugforge exit-codes' for the full table; 'plugforge completion powershell' for tab completion.");
        }
        return code;
    }
}
