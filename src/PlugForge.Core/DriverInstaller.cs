using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using static PlugForge.Core.Native.NativeMethods;

namespace PlugForge.Core;

/// <summary>
/// Port of libwdi's installer (<c>installer.c</c> + <c>wdi_install_driver</c>). libwdi spawned a separate elevated
/// helper executable and talked to it over a pipe; here the calling process must itself be elevated, so the helper
/// and its pipe protocol disappear.
/// </summary>
[SupportedOSPlatform("windows")]
public static class DriverInstaller
{
    // Win32 / SetupAPI error codes (values from libwdi's installer.h / the Windows SDK).
    private const int ErrorFileNotFound = 2;
    private const int ErrorPathNotFound = 3;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInvalidData = 13;
    private const int ErrorInvalidParameter = 87;
    private const int ErrorOpenFailed = 110;
    private const int ErrorAlreadyExists = 183;
    private const int ErrorNoMoreItems = 259;
    private const int ErrorServiceDisabled = 1058;
    private const int ErrorRequiresInteractiveWindowStation = 1459;
    private const int ErrorTimeout = 1460;
    private const int ErrorSuccessRebootRequired = 3010;
    private const int ErrorCertificateAuthorityNotTrusted = 0x109;
    private const uint ErrorGeneralSyntax = 0xE0000003;
    private const uint ErrorWrongInfStyle = 0xE0000100;
    private const uint ErrorNoDriverSelected = 0xE0000203;
    private const uint ErrorNoSuchDevinst = 0xE000020B;
    private const uint ErrorBadServiceInstallSect = 0xE0000217;
    private const uint ErrorNoCatalogForOemInf = 0xE000022F;
    private const uint ErrorInWow64 = 0xE0000235;
    private const uint ErrorDriverNonNative = 0xE0000234;   // Windows SDK setupapi.h
    private const uint TrustENoSignature = 0x800B0100;
    private const uint CertEUntrustedRoot = 0x800B0109;
    private const uint ErrorNoAuthenticodeCatalog = 0xE000023F;
    private const uint ErrorAuthenticodePublisherNotTrusted = 0xE0000243;
    private const uint ErrorDeviceInstallerNotReady = 0xE0000246;
    private const uint ErrorDriverStoreAddFailed = 0xE0000247;
    private const uint ErrorFileHashNotInCatalog = 0xE000024B;
    private const uint ErrorInvalidCatalogData = 0xE0000304;
    private const uint WuEWuDisabled = 0x8024002E;
    private const uint WuSAlreadyInstalled = 0x00240006;
    private const uint WaitTimeout = 0x102;

    /// <summary>
    /// Installs the driver package in <paramref name="packageDirectory"/> for <paramref name="device"/>.
    /// Requires an elevated process. Every outcome, good or bad, is the returned <see cref="InstallResult"/>, which also carries the setup log lines.
    /// </summary>
    public static InstallResult Install(UsbDevice device, string packageDirectory, string infName,
        InstallOptions? options = null, ILogger? logger = null)
    {
        var log = new List<string>();
        return Attempt.Get(() => InstallCore(device, packageDirectory, infName, options ?? new InstallOptions(), log, logger ?? NullLogger.Instance))
            .Match(r => r, f => FailedInstall(f, log));
    }

    private static InstallResult FailedInstall(WdiFailure f, IReadOnlyList<string> log) => new(f.Error, f.Message, false, log);

    private static InstallResult InstallCore(UsbDevice device, string packageDirectory, string infName, InstallOptions options, List<string> log, ILogger logger)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10))
            return Fail(WdiError.NotSupported, "This version of Windows is no longer supported");
        if (System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture != System.Runtime.InteropServices.RuntimeInformation.OSArchitecture)
            return Fail(WdiError.Wow64, $"This is a {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture} process on {System.Runtime.InteropServices.RuntimeInformation.OSArchitecture} Windows (emulated): SetupAPI driver installation needs a native process. Use the native build.");
        if (string.IsNullOrEmpty(infName))
            return Fail(WdiError.InvalidParam, "One of the required parameter is NULL");

        string infPath = Path.GetFullPath(Path.Combine(packageDirectory, Path.GetFileName(infName)));
        if (!options.InstallFilterDriver && !File.Exists(infPath))
            return Fail(WdiError.NotFound, $"The system can not find the file or path specified ({infPath}).");

        if (!SystemInfo.IsElevated())
            return Fail(WdiError.NeedsAdmin, "This process needs to be run with administrative privileges.");

        // Detect if another installation is in process
        if (Attempt.Get("could not check for another pending installation", () => CMP_WaitNoPendingInstallEvents((uint)Math.Max(0, options.PendingInstallTimeoutMs)))
                .OrFallback(0u, logger) == WaitTimeout)
            return Fail(WdiError.PendingInstallation, "Timeout expired while waiting for another pending installation - aborting");

        using var tail = new SetupLogTail(line => { lock (log) log.Add(line); logger.LogDebug("setupapi: {Line}", line); }, logger);

        if (options.InstallFilterDriver)
            return InstallFilter(device, options, log, logger);

        // Try to bind to a present device first.
        if (!string.IsNullOrEmpty(device.HardwareId))
        {
            logger.LogInformation("Installing driver for {HardwareId} - please wait...", device.HardwareId);
            bool ok = UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, device.HardwareId, infPath, INSTALLFLAG_FORCE, out bool reboot);
            if (ok)
            {
                logger.LogInformation("driver update completed");
                Reenumerate();
                return Done(WdiError.Success, "Driver installed.", reboot);
            }

            uint err = (uint)Marshal.GetLastWin32Error();
            (WdiError mapped, string message) = MapError(err, infPath);
            if (mapped != WdiError.Success)
                return Done(mapped, message, false);
            logger.LogInformation("{Message}", message);
        }

        // Device not present (or already satisfied): stage the inf for the next time it is plugged in.
        logger.LogInformation("Copying inf file (for the next time device is plugged) - please wait...");
        var dest = new char[260];
        if (SetupCopyOEMInfW(infPath, null, SPOST_PATH, 0, dest, (uint)dest.Length, out _, IntPtr.Zero))
        {
            string destName = new string(dest).TrimEnd('\0');
            logger.LogInformation("copied inf to {Dest}", destName);
            Reenumerate();
            return Done(WdiError.Success, $"Driver staged as {destName}.", false);
        }

        uint copyErr = (uint)Marshal.GetLastWin32Error();
        (WdiError copyMapped, string copyMessage) = MapError(copyErr, infPath);
        if (copyMapped == WdiError.Success)
            Note(FlagRemovedDevices(device.HardwareId, logger).Match(_ => Result.Ok<WdiFailure>(), f => f));
        return Done(copyMapped, copyMessage, false);

        // The driver is in place; a device that could not be nudged picks it up when it is plugged in again. Said in the returned log.
        void Reenumerate() => Note(ReenumerateDevice(device.DeviceId, logger));

        void Note(Result<WdiFailure> step)
        {
            lock (log) step.Tolerate(logger, log);
        }

        InstallResult Fail(WdiError e, string m)
        {
            logger.LogError("{Message}", m);
            return new InstallResult(e, m, false, log);
        }

        InstallResult Done(WdiError e, string m, bool reboot)
        {
            // Give the setupapi log reader a moment to flush the last lines.
            Thread.Sleep(300);
            tail.Stop();
            return new InstallResult(e, m, reboot, log.ToArray());
        }
    }

    /// <summary>Maps SetupAPI / Win32 errors to a <see cref="WdiError"/> (libwdi's <c>process_error</c>).</summary>
    public static (WdiError Error, string Message) MapError(uint r, string path)
    {
        switch (r)
        {
            case ErrorNoMoreItems:
                return (WdiError.Exists, "A more recent driver was found (force option required).");
            case ErrorNoSuchDevinst:
                return (WdiError.Success, "Device was not detected (Copying driver files for next time device is plugged in).");
            case ErrorInvalidParameter:
                return (WdiError.InvalidParam, $"Invalid path or hardware ID ({path}).");
            case ErrorFileNotFound or ErrorPathNotFound or ErrorOpenFailed:
                return (WdiError.NotFound, $"The system can not find the file or path specified ({path}).");
            case ErrorFileHashNotInCatalog:
                return (WdiError.NotFound, "Unable to locate the file hashes in the CAT file.");
            case ErrorAccessDenied:
                return (WdiError.NeedsAdmin, "This process needs to be run with administrative privileges.");
            case ErrorDriverNonNative:
                return (WdiError.NotSupported, "A driver component being installed does not match this platform's architecture.");
            case TrustENoSignature:
                return (WdiError.Unsigned, "The driver package has no valid signature (missing or unsigned catalog). Check Secure Boot / driver-signing policy, or enable self-signing.");
            case CertEUntrustedRoot:
                return (WdiError.NotSupported, "The catalog's signing certificate chains to a root that is not trusted. The self-signed certificate was not installed in the machine Root store.");
            case ErrorInWow64:
                return (WdiError.Wow64, "Attempted to use a 32 bit installer on a 64 bit machine.");
            case ErrorInvalidData or ErrorWrongInfStyle or ErrorGeneralSyntax:
                return (WdiError.InfSyntax, "The syntax of the INF file is invalid.");
            case ErrorBadServiceInstallSect:
                return (WdiError.InfSyntax, "A section of the INF file has a problem.");
            case ErrorInvalidCatalogData:
                return (WdiError.CatMissing, "Unable to locate the CAT file");
            case ErrorNoAuthenticodeCatalog or ErrorDriverStoreAddFailed:
                return (WdiError.UserCancel, "Invalid CAT file signature or operation cancelled by user.");
            case ErrorAuthenticodePublisherNotTrusted or ErrorCertificateAuthorityNotTrusted:
                return (WdiError.NotSupported, "This version of Windows is refusing to trust the installed certificate.");
            case ErrorNoDriverSelected:
                return (WdiError.NotSupported, "The driver is not compatible with this version of Windows.");
            case ErrorAlreadyExists:
                return (WdiError.Exists, "This driver already exists.");
            case ErrorNoCatalogForOemInf:
                return (WdiError.Unsigned,
                    "Your system policy has been modified from Windows defaults, and is set to reject unsigned drivers. " +
                    "You must revert the driver installation policy to default if you want to install this driver.");
            case ErrorServiceDisabled or WuEWuDisabled:
                return (WdiError.Other, "The \"Windows Update\" service is disabled. Please enable that service.");
            case WuSAlreadyInstalled:
                return (WdiError.Success, "This driver is already installed.");
            case ErrorSuccessRebootRequired:
                return (WdiError.Success, "The driver was installed successfully, but a reboot is required.");
            case ErrorDeviceInstallerNotReady:
                return (WdiError.PendingInstallation, "Another system installer is running. Please wait for that installer to complete.");
            case ErrorTimeout:
                return (WdiError.Timeout, "The driver installation timed out");
            case ErrorRequiresInteractiveWindowStation:
                return (WdiError.Other, "The driver installation requires an interactive window.");
            default:
                return (WdiError.Other, $"Unhandled error 0x{r:X} ({r}): {ErrorString(unchecked((int)r))}");
        }
    }

    /// <summary>Re-enumerates a device node to force the final driver installation.</summary>
    internal static Result<WdiFailure> ReenumerateDevice(string? deviceId, ILogger logger)
    {
        logger.LogInformation("re-enumerating driver node {DeviceId}...", deviceId ?? "<root>");
        uint status = CM_Locate_DevNodeW(out uint devInst, deviceId, 0);
        if (status != CR_SUCCESS)
            return new WdiFailure(WdiError.NotFound, $"could not re-enumerate '{deviceId ?? "<root>"}': the device was not found (CR code 0x{status:X})");
        status = CM_Reenumerate_DevNode(devInst, CM_REENUMERATE_RETRY_INSTALLATION);
        if (status != CR_SUCCESS)
            return new WdiFailure(WdiError.Other, $"could not re-enumerate '{deviceId ?? "<root>"}' (CR code 0x{status:X})");
        logger.LogInformation("re-enumeration succeeded...");
        return Result.Ok<WdiFailure>();
    }

    /// <summary>Flags phantom/removed devices for reinstallation (<c>check_removed</c>).</summary>
    internal static Result<int, WdiFailure> FlagRemovedDevices(string? hardwareId, ILogger logger)
    {
        if (string.IsNullOrEmpty(hardwareId)) return 0;
        IntPtr devInfo = SetupDiGetClassDevsW(IntPtr.Zero, "USB", IntPtr.Zero, DIGCF_ALLCLASSES);
        if (devInfo == InvalidHandleValue)
            return new WdiFailure(WdiError.Resource, "unplugged devices were not flagged for reinstallation: " + ErrorString(Marshal.GetLastWin32Error()));
        int flagged = 0, notFlagged = 0;
        try
        {
            for (uint i = 0; ; i++)
            {
                SP_DEVINFO_DATA data = SP_DEVINFO_DATA.Create();
                if (!SetupDiEnumDeviceInfo(devInfo, i, ref data)) break;
                if (!DeviceEnumerator.TryGetString(devInfo, ref data, SPDRP_HARDWAREID, out string? hw) || hw != hardwareId) continue;
                if (CM_Get_DevNode_Status(out _, out _, data.DevInst, 0) != CR_NO_SUCH_DEVNODE) continue;

                var cfg = new byte[4];
                if (!SetupDiGetDeviceRegistryPropertyW(devInfo, ref data, SPDRP_CONFIGFLAGS, out _, cfg, 4, out _))
                {
                    logger.LogWarning("could not read SPDRP_CONFIGFLAGS for phantom device {HardwareId}", hw);
                    notFlagged++;
                    continue;
                }
                uint flags = BitConverter.ToUInt32(cfg) | CONFIGFLAG_REINSTALL;
                if (!SetupDiSetDeviceRegistryPropertyW(devInfo, ref data, SPDRP_CONFIGFLAGS, BitConverter.GetBytes(flags), 4))
                {
                    logger.LogWarning("could not write SPDRP_CONFIGFLAGS for phantom device {HardwareId}", hw);
                    notFlagged++;
                    continue;
                }
                flagged++;
            }
        }
        finally { SetupDiDestroyDeviceInfoList(devInfo); }
        if (flagged > 0) logger.LogInformation("flagged {Count} removed devices for reinstallation", flagged);
        return Result.FromCondition(notFlagged == 0, flagged, new WdiFailure(WdiError.Access, $"{notFlagged} unplugged device(s) could not be flagged for reinstallation"));
    }

    /// <summary>libusb-win32 filter driver install/uninstall through the pack's <c>install-filter.exe</c>.</summary>
    private static InstallResult InstallFilter(UsbDevice device, InstallOptions options, List<string> log, ILogger logger)
    {
        string arch = SystemInfo.NativeArchFolder();
        string dir = Path.Combine(options.DriverPackDirectory ?? "", arch is "amd64" or "arm64" ? arch : "x86");
        string exe = Path.Combine(dir, "install-filter.exe");
        if (options.DriverPackDirectory is null || !File.Exists(exe))
            return new InstallResult(WdiError.NotFound, $"install-filter.exe was not found ({exe})", false, log);

        // This program runs with the caller's (usually administrator) rights and comes from a folder the caller chose, so: copy it to a place
        // nobody else can write (when elevated), hash THE COPY, require that hash to be pinned by the policy, and run the copy.
        string? stage = null;
        try
        {
            if (SystemInfo.IsElevated())
            {
                if (!Security.CreateAdminStagingDirectory().TryGetValue(out stage, out WdiFailure? noStage)) return FailedInstall(noStage, log);
                string copy = Path.Combine(stage, "install-filter.exe");
                File.Copy(exe, copy);
                exe = copy;
                dir = stage;
            }
            string hash;
            using (FileStream hs = File.OpenRead(exe)) hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(hs)).ToLowerInvariant();
            bool pinned = GuardrailPolicy.Current.PinnedPackHashes.Any(p => string.Equals(p.Trim(), hash, StringComparison.OrdinalIgnoreCase));
            if (!pinned && !GuardrailPolicy.Current.AllowUnpinnedPackExecutables)
            {
                log.Add($"install-filter.exe SHA-256 {hash} is not pinned");
                return new InstallResult(WdiError.PolicyDenied,
                    $"Denied by guardrail policy: the pack's install-filter.exe (SHA-256 {hash}) is not listed in pinnedPackHashes; it would run with administrator rights (or set allowUnpinnedPackExecutables)", false, log);
            }
            return RunFilterProgram(device, exe, dir, log, logger);
        }
        finally
        {
            if (stage is not null) Attempt.RemoveTemporaryDirectory(stage, logger);
        }
    }

    private static InstallResult RunFilterProgram(UsbDevice device, string exe, string dir, List<string> log, ILogger logger)
    {
        string verb = string.Equals(device.UpperFilter, "libusb0", StringComparison.OrdinalIgnoreCase) ? "uninstall" : "install";
        if (!ProcessRunner.Run(exe, [verb, "-d=" + device.HardwareId], dir).TryGetValue(out ProcessOutput? p, out WdiFailure? notRun)) return FailedInstall(notRun, log);
        foreach (string line in p.Output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            log.Add(line);
            logger.LogInformation("{Line}", line);
        }
        return p.ExitCode == 0
            ? new InstallResult(WdiError.Success, $"Filter driver {verb} completed.", false, log)
            : new InstallResult(WdiError.Other, $"install-filter.exe exited with code {p.ExitCode}", false, log);
    }

    /// <summary>
    /// Follows <c>%WINDIR%\inf\setupapi.dev.log</c> from its current end while an installation runs, like libwdi's
    /// syslog reader thread, so failures can be diagnosed from the returned log lines.
    /// </summary>
    private sealed class SetupLogTail : IDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _task;
        private readonly ILogger _logger;

        public SetupLogTail(Action<string> onLine, ILogger logger)
        {
            _logger = logger;
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "inf", "setupapi.dev.log");
            var file = new FileInfo(path);
            long start = file.Exists ? file.Length : 0;
            _task = Task.Run(() => Run(path, start, onLine, logger, _cts.Token));
        }

        private static async Task Run(string path, long offset, Action<string> onLine, ILogger logger, CancellationToken ct)
        {
            var pending = new StringBuilder();
            bool reported = false;
            while (!ct.IsCancellationRequested)
            {
                Result<WdiFailure> read = Attempt.Do("setup log lines may be missing from the result", () =>
                {
                    if (!File.Exists(path)) return;        // Windows creates it with the first installation
                    using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (fs.Length > offset)
                    {
                        fs.Seek(offset, SeekOrigin.Begin);
                        var buf = new byte[fs.Length - offset];
                        int count = fs.Read(buf, 0, buf.Length);
                        offset += count;
                        pending.Append(Encoding.Default.GetString(buf, 0, count));
                        string text = pending.ToString();
                        int cut = text.LastIndexOf('\n');
                        if (cut >= 0)
                        {
                            foreach (string line in text[..cut].Split('\n'))
                            {
                                string l = line.TrimEnd('\r');
                                if (l.Length > 0 && l != "<ins>") onLine(l);
                            }
                            pending.Clear().Append(text[(cut + 1)..]);
                        }
                    }
                });
                read.Tolerate(logger, reported ? LogLevel.Trace : LogLevel.Warning);     // retried five times a second: say it once
                reported |= read.IsError;

                await Task.Delay(200, ct).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }

        public void Stop() => _cts.Cancel();

        public void Dispose()
        {
            _cts.Cancel();
            Attempt.Do("the setup log reader stopped early", () => _task.Wait(2000)).Tolerate(_logger);
            _cts.Dispose();
        }
    }
}
