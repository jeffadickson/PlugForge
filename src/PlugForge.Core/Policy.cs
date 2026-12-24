using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PlugForge.Core;

/// <summary>
/// Guardrails applied to every system-changing operation, whichever front end (CLI, JSON runner, MCP, GUI) asked for it.
/// The defaults refuse the changes most likely to lock a user out of their machine (input devices, hubs, disks).
/// The policy is read from a file the operator controls; commands themselves can never relax it.
/// </summary>
public sealed record GuardrailPolicy
{
    /// <summary>Windows services whose devices must not have their driver replaced (lock-out / data-loss risk).</summary>
    public string[] ProtectedServices { get; init; } =
    [
        "HidUsb", "kbdhid", "mouhid", "hidclass",                       // keyboards, mice, HID
        "usbhub", "usbhub3", "USB3HUB", "usbccgp", "usbxhci", "usbehci", "usbuhci", "usbohci",
        "USBSTOR", "UASPStor", "disk", "storahci", "stornvme",          // storage
        "BthUsb", "BTHPORT",                                            // bluetooth (often the only input device)
    ];

    /// <summary>Drivers that may be installed. Empty = all of winusb, libusb0, libusbk, cdc.</summary>
    public string[] AllowedDrivers { get; init; } = [];

    /// <summary>"VVVV:PPPP" entries ("VVVV:*" for a whole vendor) that must never be touched.</summary>
    public string[] BlockedDevices { get; init; } = [];

    /// <summary>If non-empty, ONLY these "VVVV:PPPP" ("VVVV:*") devices may be changed.</summary>
    public string[] AllowedDevices { get; init; } = [];

    /// <summary>Allow creating a self-signed certificate and trusting it machine-wide (Root + TrustedPublisher).</summary>
    public bool AllowSelfSigning { get; init; } = true;

    /// <summary>Allow the <c>trust-cert</c> command (import an arbitrary certificate as a trusted publisher).</summary>
    public bool AllowTrustCertificate { get; init; }

    /// <summary>Allow user-supplied driver packs (libusb0 / libusbK binaries, custom drivers).</summary>
    public bool AllowDriverPacks { get; init; } = true;

    /// <summary>
    /// SHA-256 hashes (hex) of the driver-pack binaries (.sys/.dll/.exe) that may be installed. When non-empty EVERY binary copied from
    /// a pack must match one, so an agent or a tampered pack can never get arbitrary files signed and copied to System32.
    /// Verified on the staged copy, not the source, so the file cannot change between the check and the signing.
    /// </summary>
    public string[] PinnedPackHashes { get; init; } = [];

    /// <summary>Refuse every system change; only list / vendor / info / prepare run.</summary>
    public bool ReadOnly { get; init; }

    /// <summary>Allow an external INF template (a hostile INF would run with the machine-trusted certificate). Default false.</summary>
    public bool AllowExternalInf { get; init; }

    /// <summary>
    /// When non-empty, driver packages may only be written under these folders (an allow-list on top of the built-in protected-roots
    /// deny-list). Recommended for the SYSTEM runner, e.g. <c>["C:\Users"]</c>.
    /// </summary>
    public string[] AllowedOutputRoots { get; init; } = [];

    /// <summary>Lifetime of the self-signed signing certificate in days (default 5 years; managed fleets may set 30).</summary>
    public int CertificateValidityDays { get; init; } = 1825;

    /// <summary>Allow deleting driver packages from the driver store (also used by restore-default).</summary>
    public bool AllowDriverPackageRemoval { get; init; } = true;

    /// <summary>
    /// Allow removing ANY published driver package. Default false: only packages from PlugForge / libwdi / libusbK / libusb-win32
    /// (see <see cref="DriverStore.OwnProviders"/>) may be deleted, so vendor drivers cannot be wiped by mistake or by an agent.
    /// </summary>
    public bool AllowRemoveAnyDriverPackage { get; init; }

    /// <summary>Allow enable / disable / restart of devices.</summary>
    public bool AllowDeviceControl { get; init; } = true;

    /// <summary>Allow removing (uninstalling) device nodes.</summary>
    public bool AllowDeviceRemoval { get; init; }

    /// <summary>Allow the update checks (anonymous requests to GitHub).</summary>
    public bool AllowNetwork { get; init; } = true;

    /// <summary>Allow <c>update --yes</c> to replace PlugForge with a newer release. Turn it off where versions are rolled out centrally.</summary>
    public bool AllowSelfUpdate { get; init; } = true;

    /// <summary>Allow running an executable from a driver pack (libusb-win32 install-filter.exe, run elevated) whose SHA-256 is not listed in pinnedPackHashes. Default false.</summary>
    public bool AllowUnpinnedPackExecutables { get; init; }

    /// <summary>MCP: a system-changing tool call is only executed after the human approves it in the client (MCP elicitation); a client that cannot ask is refused. Without this the model-supplied <c>confirm</c> flag is enough when the client has no approval prompt.</summary>
    public bool? McpRequireApproval { get; init; }

    /// <summary>The effective setting: unset means required whenever the server could do real damage (it runs elevated, or the no-UAC runner is installed).</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool McpApprovalRequired => McpRequireApproval ?? (SystemInfo.IsElevated() || ElevatedRunner.QueryInstalled().Recover(true));   // cannot tell = ask the human

    /// <summary>Maximum number of system-changing commands in one JSON batch (limits blast radius of an agent).</summary>
    public int MaxMutationsPerBatch { get; init; } = 1;

    public static readonly GuardrailPolicy Default = new();

    public sealed record Decision(bool Allowed, string Reason)
    {
        public static Decision Allow { get; } = new(true, "allowed");
        public static Decision Deny(string reason) => new(false, reason);
    }

    // ---- loading ------------------------------------------------------------------------------------------------------
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PlugForge", "policy.json");

    private static GuardrailPolicy? _current;
    private static readonly object Gate = new();
    private static GuardrailPolicy? _lastLoaded;
    private static bool _machineActive;
    private static bool _machineChecked;

    /// <summary>The active policy: <c>PLUGFORGE_POLICY</c> file, else <c>%ProgramData%\PlugForge\policy.json</c>, else defaults.</summary>
    public static GuardrailPolicy Current
    {
        get
        {
            lock (Gate)
            {
                if (_current is not null) return _current;
                GuardrailPolicy loaded = LoadEffective();
                // A policy file that could not be loaded is not remembered: a long-running front end picks up the repaired file.
                if (loaded.LoadFailure is null || _machineActive) _current = loaded;
                return loaded;
            }
        }
        set
        {
            lock (Gate)
            {
                // A machine policy cannot be replaced by a local override (command line, environment, API caller).
                // The machine policy is consulted FIRST, even when the first access is a set (e.g. --policy before any read).
                if (!_machineChecked)
                {
                    _machineChecked = true;
                    GuardrailPolicy? machine = LoadMachinePolicy();
                    if (machine is not null) { _current = machine; _machineActive = true; }
                }
                if (_machineActive) return;
                _current = value;
                if (!ReferenceEquals(value, _lastLoaded)) SourceDescription = "(set explicitly)";
            }
        }
    }

    /// <summary>
    /// When true (the no-UAC runner), ONLY <see cref="DefaultPath"/> is consulted, and only if it is admin-protected;
    /// environment variables and command-line overrides, which a same-user process controls, are ignored.
    /// </summary>
    public static bool TrustedOnly { get; set; }

    /// <summary>Where the active policy came from (for <c>plugforge policy</c>).</summary>
    public static string SourceDescription { get; private set; } = "(built-in defaults)";

    /// <summary>
    /// Why the configured policy could not be used, or null when it was. The policy in force is then a locked one: the failure is a value that
    /// every refusal quotes, and nothing is allowed on the strength of defaults the operator did not choose.
    /// </summary>
    [JsonIgnore]
    public WdiFailure? LoadFailure { get; private init; }

    /// <summary>What to tell someone whose change is refused because the policy is read-only.</summary>
    [JsonIgnore]
    public string ReadOnlyReason => LoadFailure?.Message ?? "policy is read-only";

    /// <summary>The refusal text for a rule that is switched off: the rule itself, unless it is only off because the policy could not be loaded.</summary>
    public string Because(string rule) => LoadFailure?.Message ?? rule;

    /// <summary>A policy that refuses every change; used when the configured policy cannot be read, parsed or trusted.</summary>
    internal static GuardrailPolicy Locked(WdiFailure why) => Default with
    {
        ReadOnly = true,
        LoadFailure = why,
        AllowNetwork = false,
        AllowDriverPacks = false,
        AllowSelfSigning = false,
        AllowDeviceControl = false,
        AllowDriverPackageRemoval = false,
        McpRequireApproval = true,
    };

    private static WdiFailure Refuse(string why) => new(WdiError.PolicyDenied, why);

    /// <summary>Machine policy location (Group Policy / Intune / reg.exe): <c>HKLM\SOFTWARE\Policies\PlugForge</c>, value <c>PolicyJson</c> (REG_SZ).</summary>
    public const string MachinePolicyKey = @"SOFTWARE\Policies\PlugForge";

    /// <summary>
    /// The machine-wide policy, or null if none is configured. It outranks the policy file, <c>PLUGFORGE_POLICY</c> and <c>--policy</c>:
    /// an organisation sets it once and local users or agents cannot weaken it. A key that non-administrators could write, or a
    /// value that does not parse, yields a locked (read-only) policy.
    /// </summary>
    public static GuardrailPolicy? LoadMachinePolicy()
    {
        if (!OperatingSystem.IsWindows()) return null;
        try
        {
            using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(MachinePolicyKey, Microsoft.Win32.RegistryKeyPermissionCheck.ReadSubTree,
                System.Security.AccessControl.RegistryRights.ReadKey | System.Security.AccessControl.RegistryRights.ReadPermissions);
            if (key is null) return null;

            // Group Policy can set the whole policy as JSON (PolicyJson), individual settings (the discrete values below, one ADMX
            // control each), or both: discrete values override the JSON.
            string[] discrete =
            [
                "ReadOnly", "AllowSelfSigning", "AllowTrustCertificate", "AllowDriverPacks", "AllowExternalInf", "AllowDeviceControl",
                "AllowDeviceRemoval", "AllowDriverPackageRemoval", "AllowRemoveAnyDriverPackage", "AllowNetwork", "McpRequireApproval", "AllowUnpinnedPackExecutables", "MaxMutationsPerBatch",
                "CertificateValidityDays", "AllowedDrivers", "BlockedDevices", "AllowedDevices", "PinnedPackHashes", "AllowedOutputRoots",
                "ProtectedServices",
            ];
            string? json = key.GetValue("PolicyJson") as string;
            bool hasJson = !string.IsNullOrWhiteSpace(json);
            if (!hasJson && !discrete.Any(n => key.GetValue(n) is not null)) return null;

            if (!RegistryKeyIsAdminOnly(key))
            {
                SourceDescription = $@"HKLM\{MachinePolicyKey} (UNTRUSTED: writable by non-administrators - all changes refused)";
                return Locked(Refuse($@"the machine policy HKLM\{MachinePolicyKey} is writable by non-administrators, so it cannot be trusted"));
            }
            try
            {
                GuardrailPolicy p = hasJson ? JsonSerializer.Deserialize<GuardrailPolicy>(json!, Options) ?? Default : Default;
                bool? B(string n) => key.GetValue(n) is int i ? i != 0 : null;
                int? N(string n) => key.GetValue(n) is int i ? i : null;
                string[]? L(string n) => key.GetValue(n) is string s && s.Trim().Length > 0
                    ? s.Split([';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries) : null;
                p = p with
                {
                    ReadOnly = B("ReadOnly") ?? p.ReadOnly,
                    AllowSelfSigning = B("AllowSelfSigning") ?? p.AllowSelfSigning,
                    AllowTrustCertificate = B("AllowTrustCertificate") ?? p.AllowTrustCertificate,
                    AllowDriverPacks = B("AllowDriverPacks") ?? p.AllowDriverPacks,
                    AllowExternalInf = B("AllowExternalInf") ?? p.AllowExternalInf,
                    AllowDeviceControl = B("AllowDeviceControl") ?? p.AllowDeviceControl,
                    AllowDeviceRemoval = B("AllowDeviceRemoval") ?? p.AllowDeviceRemoval,
                    AllowDriverPackageRemoval = B("AllowDriverPackageRemoval") ?? p.AllowDriverPackageRemoval,
                    AllowRemoveAnyDriverPackage = B("AllowRemoveAnyDriverPackage") ?? p.AllowRemoveAnyDriverPackage,
                    AllowNetwork = B("AllowNetwork") ?? p.AllowNetwork,
                    McpRequireApproval = B("McpRequireApproval") ?? p.McpRequireApproval,
                    AllowUnpinnedPackExecutables = B("AllowUnpinnedPackExecutables") ?? p.AllowUnpinnedPackExecutables,
                    MaxMutationsPerBatch = N("MaxMutationsPerBatch") ?? p.MaxMutationsPerBatch,
                    CertificateValidityDays = N("CertificateValidityDays") ?? p.CertificateValidityDays,
                    AllowedDrivers = L("AllowedDrivers") ?? p.AllowedDrivers,
                    BlockedDevices = L("BlockedDevices") ?? p.BlockedDevices,
                    AllowedDevices = L("AllowedDevices") ?? p.AllowedDevices,
                    PinnedPackHashes = L("PinnedPackHashes") ?? p.PinnedPackHashes,
                    AllowedOutputRoots = L("AllowedOutputRoots") ?? p.AllowedOutputRoots,
                    ProtectedServices = L("ProtectedServices") ?? p.ProtectedServices,
                };
                SourceDescription = $@"HKLM\{MachinePolicyKey} (machine policy)";
                return p;
            }
            catch (JsonException ex)
            {
                SourceDescription = $@"HKLM\{MachinePolicyKey} (INVALID JSON - all changes refused)";
                return Locked(Refuse($@"the machine policy HKLM\{MachinePolicyKey} is invalid ({ex.Message}); refusing to run with an unknown policy"));
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // The key exists but cannot be read: refuse everything rather than silently dropping the organisation policy.
            SourceDescription = $@"HKLM\{MachinePolicyKey} (UNREADABLE - all changes refused)";
            return Locked(Refuse($@"the machine policy HKLM\{MachinePolicyKey} cannot be read ({ex.Message}); refusing to run with an unknown policy"));
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool RegistryKeyIsAdminOnly(Microsoft.Win32.RegistryKey key)
    {
        const System.Security.AccessControl.RegistryRights write =
            System.Security.AccessControl.RegistryRights.SetValue | System.Security.AccessControl.RegistryRights.CreateSubKey |
            System.Security.AccessControl.RegistryRights.Delete | System.Security.AccessControl.RegistryRights.ChangePermissions |
            System.Security.AccessControl.RegistryRights.TakeOwnership | System.Security.AccessControl.RegistryRights.WriteKey;
        var admins = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        foreach (System.Security.AccessControl.RegistryAccessRule rule in key.GetAccessControl().GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
        {
            if (rule.AccessControlType != System.Security.AccessControl.AccessControlType.Allow || (rule.RegistryRights & write) == 0) continue;
            var sid = (System.Security.Principal.SecurityIdentifier)rule.IdentityReference;
            if (sid == admins || sid == system || sid.Value.StartsWith("S-1-5-80-", StringComparison.Ordinal)) continue;   // TrustedInstaller
            if (sid.Value == "S-1-3-0") continue;                                                                          // CREATOR OWNER
            return false;
        }
        return true;
    }

    private static GuardrailPolicy LoadEffective()
    {
        GuardrailPolicy? machine = LoadMachinePolicy();
        _machineChecked = true;
        if (machine is not null) { _machineActive = true; return machine; }

        string? env = TrustedOnly ? null : Environment.GetEnvironmentVariable("PLUGFORGE_POLICY");
        if (!string.IsNullOrWhiteSpace(env))
        {
            return LoadOrLock(env);
        }

        string file = DefaultPath;
        if (!File.Exists(file))
        {
            SourceDescription = "(built-in defaults)";
            return Default;
        }

        // An elevated process must not obey a policy file that unprivileged users can edit.
        bool mustBeTrusted = TrustedOnly || (OperatingSystem.IsWindows() && SystemInfo.IsElevated());
        if (mustBeTrusted && !Security.IsTrustedFile(file))
        {
            SourceDescription = $"{file} (UNTRUSTED: writable by non-administrators - all changes refused; run `plugforge harden`)";
            return Locked(Refuse($"policy file '{file}' is writable by non-administrators, so it cannot be trusted (run `plugforge harden`)"));
        }
        return LoadOrLock(file);
    }

    private static GuardrailPolicy LoadOrLock(string file)
    {
        if (Load(file).TryGetValue(out GuardrailPolicy? policy, out WdiFailure? why)) return policy;
        SourceDescription = $"{file} (INVALID - all changes refused)";
        return Locked(why);
    }

    /// <summary>Loads a policy file. A file that exists but is unreadable or invalid is a failure, never a silent default.</summary>
    public static Result<GuardrailPolicy, WdiFailure> Load(string? path)
    {
        string file = string.IsNullOrWhiteSpace(path) ? DefaultPath : path;
        if (!File.Exists(file))
        {
            if (!string.IsNullOrWhiteSpace(path))
                return new WdiFailure(WdiError.PolicyDenied, $"Policy file '{file}' does not exist");
            return Default;
        }
        if (!Attempt.Get(() => JsonSerializer.Deserialize<GuardrailPolicy>(File.ReadAllText(file), Options) ?? Default)
                .TryGetValue(out GuardrailPolicy? loaded, out WdiFailure? unusable))
        {
            string problem = unusable.Cause is JsonException ? "is invalid" : "cannot be read";
            return Refuse($"Policy file '{file}' {problem} ({unusable.Message}); refusing to run with an unknown policy") with { Cause = unusable.Cause };
        }
        lock (Gate) { _lastLoaded = loaded; if (!string.IsNullOrWhiteSpace(path)) SourceDescription = file; }
        return loaded;
    }

    // ---- evaluation ---------------------------------------------------------------------------------------------------
    /// <summary>Checks a driver install / replace / reinstall against the policy.</summary>
    public Decision EvaluateInstall(UsbDevice device, DriverType driver, bool connected, bool selfSign, bool usesDriverPack)
    {
        if (ReadOnly) return Decision.Deny(ReadOnlyReason);

        string vidPid = string.Create(CultureInfo.InvariantCulture, $"{device.Vid:X4}:{device.Pid:X4}");
        string vendorWild = string.Create(CultureInfo.InvariantCulture, $"{device.Vid:X4}:*");

        if (BlockedDevices.Any(b => Matches(b, vidPid, vendorWild)))
            return Decision.Deny($"device {vidPid} is on the policy's blocked list");
        if (AllowedDevices.Length > 0 && !AllowedDevices.Any(a => Matches(a, vidPid, vendorWild)))
            return Decision.Deny($"device {vidPid} is not on the policy's allowed list");

        if (device.Description.EndsWith("(Composite Parent)", StringComparison.Ordinal))
            return Decision.Deny($"{device.VidPid} \"{device.Description}\" at {device.LocationPath ?? device.Location ?? "?"} is the composite PARENT, which is protected; pick one of its interfaces with --mi N (see `list --all`)");
        if (connected && device.Driver is { } service
            && ProtectedServices.Contains(service, StringComparer.OrdinalIgnoreCase))
            return Decision.Deny($"'{device.Description}' uses the protected driver '{service}' (replacing it could lock you out or lose data)");


        string name = driver switch
        {
            DriverType.WinUsb => "winusb", DriverType.LibUsb0 => "libusb0", DriverType.LibUsbK => "libusbk",
            DriverType.Cdc => "cdc", _ => "user",
        };
        if (AllowedDrivers.Length > 0 ? !AllowedDrivers.Contains(name, StringComparer.OrdinalIgnoreCase)
                                       : driver == DriverType.User)
            return Decision.Deny($"driver '{name}' is not allowed by policy");

        if (usesDriverPack && !AllowDriverPacks)
            return Decision.Deny("driver packs are not allowed by policy");
        if (selfSign && !AllowSelfSigning)
            return Decision.Deny("self-signing (machine-wide certificate trust) is not allowed by policy; use noSign or enable allowSelfSigning");

        return Decision.Allow;
    }

    /// <summary>Enable / disable / restart / remove of a device node.</summary>
    public Decision EvaluateDeviceControl(UsbDevice device, string action)
    {
        if (ReadOnly) return Decision.Deny(ReadOnlyReason);
        if (!AllowDeviceControl) return Decision.Deny("device control is not allowed by policy");
        if (action == "remove" && !AllowDeviceRemoval) return Decision.Deny("removing devices is not allowed by policy (set allowDeviceRemoval)");

        string vidPid = string.Create(CultureInfo.InvariantCulture, $"{device.Vid:X4}:{device.Pid:X4}");
        string vendorWild = string.Create(CultureInfo.InvariantCulture, $"{device.Vid:X4}:*");
        if (BlockedDevices.Any(b => Matches(b, vidPid, vendorWild))) return Decision.Deny($"device {vidPid} is on the policy's blocked list");
        if (AllowedDevices.Length > 0 && !AllowedDevices.Any(a => Matches(a, vidPid, vendorWild)))
            return Decision.Deny($"device {vidPid} is not on the policy's allowed list");
        if (device.Description.EndsWith("(Composite Parent)", StringComparison.Ordinal))
            return Decision.Deny($"{device.VidPid} \"{device.Description}\" at {device.LocationPath ?? device.Location ?? "?"} is the composite PARENT, which is protected; pick one of its interfaces with --mi N (see `list --all`)");
        if (device.Driver is { } service && ProtectedServices.Contains(service, StringComparer.OrdinalIgnoreCase))
            return Decision.Deny($"'{device.Description}' uses the protected driver '{service}' (could lock you out or lose data)");
        return Decision.Allow;
    }

    /// <summary>Deleting a published driver package.</summary>
    public Decision EvaluatePackageRemoval(DriverPackage package)
    {
        if (ReadOnly) return Decision.Deny(ReadOnlyReason);
        if (!AllowDriverPackageRemoval) return Decision.Deny("driver package removal is not allowed by policy");
        if (!AllowRemoveAnyDriverPackage && !DriverStore.IsOwnPackage(package))
            return Decision.Deny($"{package.PublishedName} is from provider '{package.Provider ?? "unknown"}', not a PlugForge/libwdi/libusb package " +
                                 "(set allowRemoveAnyDriverPackage to permit)");
        return Decision.Allow;
    }

    /// <summary>Replacing PlugForge itself with a newer release.</summary>
    public Decision EvaluateSelfUpdate() =>
        ReadOnly ? Decision.Deny(ReadOnlyReason)
        : !AllowSelfUpdate ? Decision.Deny("updating PlugForge from here is not allowed by policy (allowSelfUpdate is false)")
        : Decision.Allow;

    public Decision EvaluateTrustCertificate() =>
        ReadOnly ? Decision.Deny(ReadOnlyReason)
        : !AllowTrustCertificate ? Decision.Deny("importing trusted-publisher certificates is not allowed by policy (set allowTrustCertificate)")
        : Decision.Allow;

    /// <summary>Checks a bare VID:PID (e.g. taken from a saved INF) against the blocked / allowed device lists.</summary>
    public Decision EvaluateUsbId(int vid, int pid)
    {
        if (ReadOnly) return Decision.Deny(ReadOnlyReason);
        string vidPid = string.Create(CultureInfo.InvariantCulture, $"{vid:X4}:{pid:X4}");
        string vendorWild = string.Create(CultureInfo.InvariantCulture, $"{vid:X4}:*");
        if (BlockedDevices.Any(b => Matches(b, vidPid, vendorWild))) return Decision.Deny($"device {vidPid} is on the policy's blocked list");
        if (AllowedDevices.Length > 0 && !AllowedDevices.Any(a => Matches(a, vidPid, vendorWild)))
            return Decision.Deny($"device {vidPid} is not on the policy's allowed list");
        return Decision.Allow;
    }

    private static bool Matches(string pattern, string vidPid, string vendorWild) =>
        string.Equals(pattern.Trim(), vidPid, StringComparison.OrdinalIgnoreCase)
        || string.Equals(pattern.Trim(), vendorWild, StringComparison.OrdinalIgnoreCase);
}
