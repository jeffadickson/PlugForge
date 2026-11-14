using System.Runtime.Versioning;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;

namespace PlugForge.Core;

/// <summary>
/// Executes commands described as JSON, so scripts and agents can drive every Zadig function without a shell.
/// Accepted inputs: a single command object, an array of them, or <c>{"commands":[...],"stopOnError":true}</c>.
/// A command is <c>{"command":"replace","vid":"0403","pid":"6010","driver":"winusb","confirm":true}</c>
/// (arguments may also sit under an <c>"args"</c> object). Argument names are matched case-insensitively and ignore
/// <c>-</c>/<c>_</c>, so <c>noCat</c>, <c>no-cat</c> and <c>no_cat</c> are the same, and the CLI flag names work too.
/// Unknown arguments are rejected (a typo never silently changes what runs). Run <c>{"command":"help"}</c> for the catalogue.
/// </summary>
[SupportedOSPlatform("windows")]
public static class JsonCommands
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        // Keep &, +, < > readable in output (the encoder default escapes them as & etc.).
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Commands that change the system and therefore need <c>"confirm": true</c> when <c>requireConfirm</c> is set.</summary>
    private static readonly HashSet<string> Mutating =
        ["install", "replace", "reinstall", "trust-cert", "restore", "driver-remove", "enable", "disable", "restart", "remove-device", "harden", "cert-cleanup", "restore-backup", "pack-import"];

    /// <summary>Commands an agent (requireConfirm mode) can never run; they widen trust and need a human at a prompt.</summary>
    private static readonly HashSet<string> HumanOnly = ["trust-cert", "harden", "cert-cleanup", "restore-backup", "pack-import"];

    /// <summary>Arguments an agent can never pass.</summary>
    /// <summary>Set by the elevated runner: a same-user process must not reach the human-only commands through the SYSTEM/admin task either.</summary>
    public static readonly AsyncLocal<bool> RefuseHumanOnly = new();

    /// <summary>Set by the MCP host: asks the human before a system-changing command runs. Returns null when approved, otherwise the refusal text.</summary>
    public static readonly AsyncLocal<Func<string, string?>?> Approver = new();

    private static readonly string[] HumanOnlyArguments = ["external", "certSubject", "driverPack", "preset"];

    private static readonly string[] DriverKeys =
    [
        "device", "vid", "pid", "mi", "serial", "location", "name", "manufacturer", "inf", "driver", "wcid", "guid", "noCat", "noSign", "certSubject",
        "driverPack", "external", "out", "filter", "timeoutMs", "keepFiles", "preset", "hardwareId", "allMatching", "backup",
    ];

    private static readonly string[] DeviceKeys = ["device", "vid", "pid", "mi", "serial", "location", "allMatching", "backup"];

    private static readonly Dictionary<string, string[]> Allowed = new()
    {
        ["list"] = ["all", "hubs"],
        ["vendor"] = ["vid"],
        ["info"] = [],
        ["policy"] = [],
        ["tree"] = [],
        ["check-updates"] = [],
        ["help"] = [],
        ["harden"] = [],
        ["cert-list"] = [],
        ["cert-cleanup"] = ["thumbprint", "all"],
        ["restore-backup"] = ["directory"],
        ["pack-verify"] = ["dir"],
        ["pack-import"] = ["archive", "sha256", "out"],
        ["audit-verify"] = ["file"],
        ["status"] = ["expectVersion", "expectPolicySha256", "expectSigner", "minCertDays"],
        ["drivers"] = ["class", "provider", "own"],
        ["driver-remove"] = ["name", "uninstall", "force"],
        ["export"] = ["format", "out", "all"],
        ["trust-cert"] = ["file"],
        ["restore"] = DeviceKeys,
        ["enable"] = DeviceKeys,
        ["disable"] = DeviceKeys,
        ["restart"] = DeviceKeys,
        ["remove-device"] = DeviceKeys,
        ["prepare"] = DriverKeys,
        ["extract"] = DriverKeys,
        ["inf"] = DriverKeys,
        ["install"] = DriverKeys,
        ["replace"] = DriverKeys,
        ["reinstall"] = DriverKeys,
    };

    private static readonly Dictionary<string, string> Aliases = new(StringComparer.Ordinal)
    {
        ["iid"] = "mi", ["type"] = "driver", ["deviceid"] = "device", ["instanceid"] = "device", ["driverpack"] = "driverPack",
        ["externalinf"] = "external", ["timeout"] = "timeoutMs", ["hardwareid"] = "hardwareId",
    };

    public static readonly IReadOnlyList<(string Name, string Description, string Args)> Catalogue =
    [
        ("list", "List USB devices (driverless only unless all=true)", "all?, hubs?"),
        ("vendor", "Look up a vendor name", "vid"),
        ("info", "Environment: OS, elevation, test signing, Secure Boot / HVCI", ""),
        ("prepare", "Write the driver package (inf, cat, binaries) without installing. Alias: extract", "out, device|vid+pid[+mi][+serial], driver?, name?, manufacturer?, inf?, wcid?, guid?, noCat?, noSign?, driverPack?, preset?, dryRun?"),
        ("install", "Install a driver (any device, connected or not)", "device|vid+pid[+mi][+serial], driver?, name?, manufacturer?, wcid?, guid?, noCat?, noSign?, driverPack?, filter?, timeoutMs?, out?, keepFiles?, preset?, dryRun?, confirm"),
        ("replace", "Replace the driver of a connected device that already has one", "same as install"),
        ("reinstall", "Reinstall the driver the device already uses", "device|vid+pid[+mi][+serial], name?, noCat?, noSign?, driverPack?, dryRun?, confirm"),
        ("trust-cert", "Add a certificate file to the machine Trusted Publisher store (humans only)", "file, confirm"),
        ("drivers", "List driver-store packages and the devices using them", "class?, provider?, own?"),
        ("driver-remove", "Delete a driver-store package (pnputil /delete-driver); only PlugForge/libwdi/libusb packages unless policy allows", "name (oemNN.inf), uninstall?, force?, dryRun?, confirm"),
        ("restore", "Restore a device's default driver (removes the packages bound/published for it, rescans)", "device|vid+pid[+mi][+serial], dryRun?, confirm"),
        ("enable", "Enable a device", "device|vid+pid[+mi][+serial], dryRun?, confirm"),
        ("disable", "Disable a device", "device|vid+pid[+mi][+serial], dryRun?, confirm"),
        ("restart", "Restart a device", "device|vid+pid[+mi][+serial], dryRun?, confirm"),
        ("remove-device", "Remove (uninstall) a device node; off by default in the policy", "device|vid+pid[+mi][+serial], dryRun?, confirm"),
        ("tree", "USB hub/device tree", ""),
        ("export", "Export the device list (driverless only unless all=true)", "format (csv|json), out?, all?"),
        ("inf", "INF wizard: generate an INF for any hardware id (no cat, no install)", "out, vid+pid[+mi], hardwareId?, name?, manufacturer?, driver?, guid?, wcid?, preset?, dryRun?"),
        ("pack-verify", "Verify a libusb0/libusbK driver pack layout and print file hashes", "dir"),
        ("pack-import", "Import a downloaded libusb0/libusbK .zip or .7z release into a driver-pack folder after verifying its SHA-256 (humans only)", "archive, sha256, out"),
        ("cert-list", "List the self-signed certificates PlugForge/libwdi trusted machine-wide", ""),
        ("cert-cleanup", "Remove PlugForge/libwdi self-signed certificates from the machine stores (humans only)", "thumbprint? | all?, confirm"),
        ("restore-backup", "Undo a restore --backup: re-add the saved certificates and driver packages (humans only)", "directory, confirm"),
        ("harden", "Lock down %ProgramData%\\PlugForge (policy read-only, append-only audit log) (humans only)", "confirm"),
        ("audit-verify", "Verify the audit log hash chain", "file?"),
        ("status", "Fleet compliance snapshot: trusted policy, hardened data folder, intact audit chain, runner and certificates (fails when non-compliant)", ""),
        ("check-updates", "Check upstream Zadig for a newer release", ""),
        ("policy", "Show the guardrail policy in force and where it came from", ""),
        ("help", "List the commands", ""),
    ];

    /// <summary>Parses and runs <paramref name="json"/>; the returned text is JSON.</summary>
    public static string Run(string json, bool requireConfirm, ILogger? logger = null)
    {
        JsonNode? root;
        try { root = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }); }
        catch (JsonException ex)
        {
            return Serialize(Failure("", WdiError.InvalidParam, "Invalid JSON: " + ex.Message));
        }

        bool stopOnError = false;
        JsonArray? commands = null;
        switch (root)
        {
            case JsonArray arr: commands = arr; break;
            case JsonObject obj when obj["commands"] is JsonArray list:
                commands = list;
                stopOnError = obj["stopOnError"]?.GetValue<bool>() ?? false;
                break;
            case JsonObject single:
                return Serialize(ExecuteOne(single, requireConfirm, logger));
            default:
                return Serialize(Failure("", WdiError.InvalidParam, "Expected a command object, an array of commands, or {\"commands\":[...]}"));
        }

        // Blast-radius limit: an agent may not slip many system changes into one batch.
        int mutations = commands.Count(n => n is JsonObject o
            && Mutating.Contains((o["command"]?.GetValue<string>() ?? "").Trim().ToLowerInvariant())
            && !(o["dryRun"]?.GetValue<bool>() ?? false));
        int limit = GuardrailPolicy.Current.MaxMutationsPerBatch;
        if (mutations > limit)
        {
            AuditLog.Write("batch", "denied", new { mutations, limit }, logger);
            return Serialize(Failure("batch", WdiError.PolicyDenied,
                $"Denied by guardrail policy: {mutations} system-changing commands in one batch (limit {limit}). Send them separately."));
        }

        var results = new List<object>();
        bool allOk = true;
        foreach (JsonNode? node in commands)
        {
            object result = node is JsonObject o
                ? ExecuteOne(o, requireConfirm, logger)
                : Failure("", WdiError.InvalidParam, "Each command must be a JSON object");
            results.Add(result);
            bool ok = result is CommandOutcome { Success: true };
            allOk &= ok;
            if (!ok && stopOnError) break;
        }
        // Same envelope as a single command: success, errorCode (first failure's), plus the per-command results.
        int code = results.OfType<CommandOutcome>().FirstOrDefault(c => !c.Success)?.ErrorCode ?? 0;
        return Serialize(new { success = allOk, errorCode = code, results });
    }

    /// <summary>One command's result. <c>Error</c> is null on success (no redundant "Success" string).</summary>
    public sealed record CommandOutcome(string Command, bool Success, string? Error, int ErrorCode, string Message, object? Data, int? Count = null);

    private static CommandOutcome Failure(string command, WdiError error, string message) =>
        new(command, false, error.ToString(), (int)error, message, null);

    private static string Truncate(string s) => s.Length <= 300 ? s : s[..300] + "...";

    private static readonly string[] SummaryKeys =
        ["device", "deviceId", "vid", "pid", "mi", "serial", "location", "hardwareId", "preset", "driver", "name", "manufacturer", "guid", "action", "noSign", "filter", "wcid", "keepFiles", "out", "backup", "uninstall", "force", "thumbprint", "all"];

    /// <summary>
    /// What the human is shown before a change runs: a fixed set of fields in a fixed order (so padding in the agent's JSON cannot push the
    /// important parts out of sight), each value sanitised and short, and the NAMES of any other arguments listed rather than hidden.
    /// </summary>
    internal static string ApprovalSummary(string command, JsonObject args)
    {
        var parts = new List<string>();
        foreach (string key in SummaryKeys)
            if (args.TryGetPropertyValue(key, out JsonNode? v) && v is not null)
                parts.Add($"{key}={Security.PromptText(v.ToString(), 60)}");
        string[] others = args.Select(kv => kv.Key).Where(k => !SummaryKeys.Contains(k, StringComparer.OrdinalIgnoreCase)
            && !k.Equals("command", StringComparison.OrdinalIgnoreCase) && !k.Equals("confirm", StringComparison.OrdinalIgnoreCase) && !k.Equals("dryRun", StringComparison.OrdinalIgnoreCase))
            .Select(k => Security.PromptText(k, 30)).Take(10).ToArray();
        return $"{Security.PromptText(command, 30)} " + string.Join(", ", parts) + (others.Length > 0 ? $" (also sets: {string.Join(", ", others)})" : "");
    }

    private static string Serialize(object value) => JsonSerializer.Serialize(value, JsonOptions);

    /// <summary>
    /// Runs one command. <paramref name="agentMode"/> (set for MCP) requires <c>confirm</c>/<c>dryRun</c> on every system
    /// change and refuses the commands and arguments that widen trust (certificates, external INF templates, hardening).
    /// </summary>
    public static CommandOutcome ExecuteOne(JsonObject request, bool agentMode, ILogger? logger = null)
    {
        string name;
        try { name = (request["command"] is { } c ? Str(request, "command") : null)?.Trim().ToLowerInvariant() ?? ""; }
        catch (FormatException) { return Failure("", WdiError.InvalidParam, "\"command\" must be a string"); }
        if (name == "updates") name = "check-updates";
        if (name == "trustcert") name = "trust-cert";

        try
        {
            if (name.Length == 0) return Failure(name, WdiError.InvalidParam, "Missing \"command\"");
            if (!Allowed.ContainsKey(name))
                return Failure(name, WdiError.InvalidParam, $"Unknown command '{name}'. Run {{\"command\":\"help\"}}.");

            JsonObject args = Normalize(request, name);

            if (agentMode || RefuseHumanOnly.Value)
            {
                if (HumanOnly.Contains(name))
                    return Failure(name, WdiError.PolicyDenied, $"'{name}' widens machine trust and is not available to agents; run it from a terminal");
                if (agentMode) foreach (string key in HumanOnlyArguments)
                    if (args.ContainsKey(key))
                        return Failure(name, WdiError.PolicyDenied, $"Argument '{key}' is not available to agents");
            }

            if (Mutating.Contains(name) && agentMode && !(Bool(args, "confirm") || Bool(args, "dryRun")))
            {
                return new CommandOutcome(name, true, null, 0,
                    "Not executed: this command changes the system. Re-send with \"confirm\": true after the user approves (or use \"dryRun\": true to preview).",
                    new { executed = false });
            }

            if (agentMode && Mutating.Contains(name) && !Bool(args, "dryRun") && Approver.Value is { } askHuman && askHuman(ApprovalSummary(name, args)) is { } refusal)
                return new CommandOutcome(name, false, WdiError.UserCancel.ToString(), (int)WdiError.UserCancel, refusal, null);
            if (agentMode && Mutating.Contains(name) && !Bool(args, "dryRun") && Approver.Value is null && GuardrailPolicy.Current.McpApprovalRequired)
                return Failure(name, WdiError.PolicyDenied, "Not executed: the guardrail policy requires human approval (mcpRequireApproval), but no approval prompt is available here");

            OperationResult r = name switch
            {
                "list" => PlugForgeOperations.List(Bool(args, "all"), Bool(args, "hubs"), logger),
                "vendor" => PlugForgeOperations.Vendor(PlugForgeOperations.ParseId(Str(args, "vid") ?? throw Missing("vid"), "VID")),
                "info" => PlugForgeOperations.Info(),
                "policy" => PlugForgeOperations.ShowPolicy(),
                "drivers" => PlugForgeOperations.Drivers(Str(args, "class"), Str(args, "provider"), Bool(args, "own"), logger),
                "driver-remove" => PlugForgeOperations.RemoveDriverPackage(Str(args, "name") ?? throw Missing("name"), Bool(args, "uninstall"), Bool(args, "force"), Bool(args, "dryRun"), logger),
                "restore" => PlugForgeOperations.Restore(ToRequest(args), Bool(args, "dryRun"), logger),
                "enable" or "disable" or "restart" => PlugForgeOperations.DeviceControl(name, ToRequest(args), Bool(args, "dryRun"), logger),
                "remove-device" => PlugForgeOperations.DeviceControl("remove", ToRequest(args), Bool(args, "dryRun"), logger),
                "tree" => PlugForgeOperations.Tree(logger),
                "export" => PlugForgeOperations.Export(Str(args, "format") ?? "json", Str(args, "out"), Bool(args, "all"), logger),
                "inf" => PlugForgeOperations.Inf(ToRequest(args), logger),
                "check-updates" => PlugForgeOperations.CheckUpdates(logger),
                "prepare" or "extract" => PlugForgeOperations.Prepare(ToRequest(args), logger),
                "install" => PlugForgeOperations.Install(ToRequest(args), InstallMode.Install, logger),
                "replace" => PlugForgeOperations.Install(ToRequest(args), InstallMode.Replace, logger),
                "reinstall" => PlugForgeOperations.Install(ToRequest(args), InstallMode.Reinstall, logger),
                "trust-cert" => PlugForgeOperations.TrustCertificate(Str(args, "file") ?? throw Missing("file"), Bool(args, "confirm")),
                "pack-verify" => PlugForgeOperations.VerifyPack(Str(args, "dir") ?? throw Missing("dir")),
                "pack-import" => PlugForgeOperations.ImportPack(Str(args, "archive") ?? throw Missing("archive"), Str(args, "sha256") ?? throw Missing("sha256"), Str(args, "out") ?? throw Missing("out"), logger),
                "cert-list" => PlugForgeOperations.CertList(),
                "cert-cleanup" => PlugForgeOperations.CertCleanup(Str(args, "thumbprint"), Bool(args, "all"), Bool(args, "confirm"), logger),
                "restore-backup" => PlugForgeOperations.RestoreBackup(Str(args, "directory") ?? throw Missing("directory"), Bool(args, "confirm"), logger),
                "harden" => Bool(args, "confirm") ? ElevatedRunner.Harden(logger) : OperationResult.Fail(WdiError.UserCancel, "harden changes ACLs under %ProgramData%; pass confirm"),
                "audit-verify" => PlugForgeOperations.AuditVerify(Str(args, "file")),
                "status" => PlugForgeOperations.Status(Str(args, "expectVersion"), Str(args, "expectPolicySha256"), Str(args, "expectSigner"), int.TryParse(Str(args, "minCertDays"), out int minDays) ? minDays : null),
                "help" => OperationResult.Ok("commands", Catalogue.Select(c => new { command = c.Name, description = c.Description, arguments = c.Args })),
                _ => OperationResult.Fail(WdiError.InvalidParam, $"Unknown command '{name}'."),
            };
            return new CommandOutcome(name, r.Success, r.Success ? null : r.Error.ToString(), r.ErrorCode, r.Message, r.JsonData, r.Count);
        }
        catch (WdiException ex) { return Failure(name, ex.Error, ex.Message); }
        catch (Exception ex) when (ex is InvalidOperationException or FormatException or JsonException or ArgumentException or NotSupportedException)
        {
            return Failure(name, WdiError.InvalidParam, ex.Message);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return Failure(name, WdiError.Access, ex.Message);
        }
    }

    // ---- argument handling --------------------------------------------------------------------------------------------
    private static string Canon(string key) => key.Replace("-", "").Replace("_", "").ToLowerInvariant();

    /// <summary>
    /// Returns the arguments with canonical names. Unknown names are an error (with the valid list), so a typo such as
    /// <c>drivr</c> can never be silently ignored.
    /// </summary>
    private static JsonObject Normalize(JsonObject request, string command)
    {
        string[] valid = [.. Allowed[command], "confirm", "dryRun"];
        var canonical = valid.ToDictionary(Canon, v => v, StringComparer.Ordinal);

        JsonObject source = request["args"] as JsonObject ?? request;
        var result = new JsonObject();

        // With an "args" object, the only other top-level keys are command/args/confirm/dryRun.
        if (!ReferenceEquals(source, request))
        {
            foreach (var kv in request)
            {
                string c = Canon(kv.Key);
                if (c is "command" or "args") continue;
                if (c is "confirm" or "dryrun") { result[c == "confirm" ? "confirm" : "dryRun"] = kv.Value?.DeepClone(); continue; }
                throw new WdiException(WdiError.InvalidParam, $"Unknown property '{kv.Key}' next to \"args\"; put arguments inside \"args\"");
            }
        }

        foreach (var kv in source)
        {
            string c = Canon(kv.Key);
            if (c == "command" && ReferenceEquals(source, request)) continue;
            if (Aliases.TryGetValue(c, out string? aliasTarget)) c = Canon(aliasTarget);
            if (!canonical.TryGetValue(c, out string? name))
                throw new WdiException(WdiError.InvalidParam,
                    $"Unknown argument '{kv.Key}' for '{command}'. Valid: {string.Join(", ", valid)}");
            result[name] = kv.Value?.DeepClone();
        }
        return result;
    }

    private static WdiException Missing(string arg) => new(WdiError.InvalidParam, $"Missing required argument \"{arg}\"");

    public static DriverRequest ToRequest(JsonObject a) => new()
    {
        DeviceId = Str(a, "device"),
        Vid = Str(a, "vid") is { } v ? PlugForgeOperations.ParseId(v, "VID") : null,
        Pid = Str(a, "pid") is { } p ? PlugForgeOperations.ParseId(p, "PID") : null,
        Mi = Str(a, "mi") is { } m ? (byte)PlugForgeOperations.ParseId(m, "MI") : null,
        Serial = Str(a, "serial"),
        Location = Str(a, "location"),
        AllMatching = Bool(a, "allMatching"),
        Backup = Str(a, "backup"),
        Name = Str(a, "name"),
        Manufacturer = Str(a, "manufacturer"),
        Inf = Str(a, "inf") ?? DriverWorkflow.DefaultInfName,
        Driver = Str(a, "driver"),
        Wcid = Bool(a, "wcid"),
        Guid = Str(a, "guid"),
        NoCat = Bool(a, "noCat"),
        NoSign = Bool(a, "noSign"),
        CertSubject = Str(a, "certSubject"),
        DriverPack = Str(a, "driverPack"),
        ExternalInf = Str(a, "external"),
        Out = Str(a, "out"),
        Filter = Bool(a, "filter"),
        TimeoutMs = a["timeoutMs"] is { } t ? t.GetValue<int>() : 120_000,
        KeepFiles = Bool(a, "keepFiles"),
        DryRun = Bool(a, "dryRun"),
        Preset = Str(a, "preset"),
        HardwareId = Str(a, "hardwareId"),
    };

    // Scalars may be given as numbers or strings (a hex VID is often quoted).
    private static string? Str(JsonObject o, string key) => o[key] switch
    {
        null => null,
        JsonValue v when v.TryGetValue(out string? s) => s,
        JsonValue v => v.ToString(),
        _ => throw new FormatException($"\"{key}\" must be a string"),
    };

    private static bool Bool(JsonObject o, string key) => o[key] switch
    {
        null => false,
        JsonValue v when v.TryGetValue(out bool b) => b,
        JsonValue v when v.TryGetValue(out string? s) => bool.TryParse(s, out bool b2) && b2,
        _ => throw new FormatException($"\"{key}\" must be true or false"),
    };
}
