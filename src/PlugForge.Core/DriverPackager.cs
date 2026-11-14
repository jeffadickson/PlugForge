using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using PlugForge.Core.Pki;

namespace PlugForge.Core;

/// <summary>
/// Port of libwdi's <c>wdi_prepare_driver</c>: creates the driver package (inf, optional catalog, driver binaries)
/// for a given device in an output directory.
/// </summary>
[SupportedOSPlatform("windows")]
public static class DriverPackager
{
    private static readonly string[] ArchFolders = ["x86", "amd64", "arm64"];

    public static PrepareResult Prepare(UsbDevice device, string outputDirectory, string infName,
        PrepareOptions? options = null, ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(device);
        options ??= new PrepareOptions();
        logger ??= NullLogger.Instance;
        var warnings = new List<string>();

        if (!OperatingSystem.IsWindowsVersionAtLeast(10))
            throw new WdiException(WdiError.NotSupported, "This version of Windows is no longer supported (Windows 10 or later required)");

        string infFileName = Path.GetFileName(infName);
        if (!infFileName.EndsWith(".inf", StringComparison.OrdinalIgnoreCase))
            throw new WdiException(WdiError.InvalidParam, "Inf name provided must have a '.inf' extension");
        if (options.DriverType is < DriverType.WinUsb or > DriverType.User)
            throw new WdiException(WdiError.InvalidParam, "Unknown driver type");

        string outDir = Path.GetFullPath(outputDirectory);
        try { Directory.CreateDirectory(outDir); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new WdiException(WdiError.Access, $"Unable to create directory '{outDir}' ({ex.Message})", ex);
        }

        DriverType type = options.DriverType;

        // Custom drivers: libwdi can't autogenerate an inf, it just extracts the user files.
        if (type == DriverType.User)
        {
            logger.LogInformation("Custom driver - extracting binaries only (no inf/cat creation)");
            if (options.DriverPackDirectory is null || !Directory.Exists(options.DriverPackDirectory))
                throw new WdiException(WdiError.NotFound, "A driver pack directory with the user files is required for a custom driver");
            CopyTree(options.DriverPackDirectory, outDir);
            return new PrepareResult(outDir, "", null, false, type, "", "", ListFiles(outDir), warnings);
        }

        if (string.IsNullOrEmpty(device.Description))
            throw new WdiException(WdiError.InvalidParam, "No device description was given for the device - aborting");

        // libusb-win32 / libusbK binaries come from the user's driver pack.
        bool lk = false;
        string? packDir = options.DriverPackDirectory;
        if (type is DriverType.LibUsb0 or DriverType.LibUsbK)
        {
            ValidatePack(type, packDir);
            CopyTree(packDir!, outDir);
            VerifyPinnedPack(outDir);
            // If the K DLLs are available, add them to the libusb-win32 inf.
            if (type == DriverType.LibUsb0 && ArchFolders.Any(a => File.Exists(Path.Combine(packDir!, a, "libusbK.dll"))))
            {
                logger.LogInformation("K driver available - adding the libusbK DLLs to the libusb-win32 inf");
                lk = true;
            }
        }

        string infPath = Path.Combine(outDir, infFileName);
        string catName = Path.ChangeExtension(infFileName, ".cat");
        string catPath = Path.Combine(outDir, catName);

        // Hardware id and interface GUID
        string hardwareId;
        bool useGuid;
        if (options.UseWcidDriver)
        {
            if (!InfGenerator.MsCompatibleIds.TryGetValue(type, out hardwareId!))
                throw new WdiException(WdiError.InvalidParam, "WCID is not available for this driver type");
            useGuid = false;
        }
        else
        {
            hardwareId = !string.IsNullOrWhiteSpace(options.HardwareId)
                ? Security.RequireHardwareId(options.HardwareId!)
                : UsbIds.FormatHardwareId(device.Vid, device.Pid, device.IsComposite, device.Mi);
            useGuid = true;
        }

        string interfaceGuid;
        if (options.UseWcidDriver) interfaceGuid = "UNUSED";
        else if (!string.IsNullOrWhiteSpace(options.DeviceGuid)) interfaceGuid = Security.RequireGuid(options.DeviceGuid!);
        else if (AndroidDevices.IsAndroidDevice(device.Vid, device.Pid))
        {
            logger.LogInformation("Using Android Device Interface GUID");
            interfaceGuid = AndroidDevices.InterfaceGuid;
        }
        else interfaceGuid = Guid.NewGuid().ToString("B");

        string manufacturer = options.VendorName
            ?? VendorDatabase.GetVendorName(device.Vid)
            ?? "(Undefined Vendor)";

        (DateTime date, Version version) = GetDriverVersion(type, packDir);

        Dictionary<string, string> entities = InfGenerator.BuildEntities(
            infFileName, catName, EscapeInfString(device.Description), hardwareId, interfaceGuid,
            EscapeInfString(manufacturer), date, version, useGuid, lk);

        // Tokenize + write the inf
        string template = options.ExternalInf is not null
            ? File.ReadAllText(options.ExternalInf)
            : InfGenerator.LoadTemplate(InfGenerator.InfTemplates[type]);
        InfGenerator.WriteInf(infPath, InfGenerator.Expand(template, entities));
        logger.LogInformation("Successfully created '{Inf}'", infPath);

        // Catalog (requires elevation: it installs a certificate in machine stores)
        string? resultCat = null;
        bool signed = false;
        string? certThumbprint = null;
        if (!SystemInfo.IsElevated())
        {
            logger.LogInformation("No .cat file generated (missing elevated privileges)");
            warnings.Add("No .cat file was generated because the process is not elevated.");
        }
        else if (options.DisableCat)
        {
            logger.LogInformation(".cat generation disabled by user");
        }
        else
        {
            logger.LogInformation("Creating and self-signing a .cat file...");
            bool testSigning = SystemInfo.IsTestSigningEnabled();
            logger.LogInformation("Test signing is: {State}", testSigning ? "Enabled" : "Disabled");

            List<string> catList = InfGenerator.ParseCatList(InfGenerator.Expand(
                InfGenerator.LoadTemplate(InfGenerator.CatTemplates[type]), entities));
            catList.Add(infFileName);

            string hwId = "USB\\" + hardwareId;
            string certSubject = options.CertSubject ?? $"CN={hwId} (PlugForge autogenerated)";

            try
            {
                CatalogBuilder.Create(catPath, hwId, outDir, catList, logger);
                resultCat = catPath;
            }
            catch (WdiException ex)
            {
                // Failures are fatal on Windows 10+ unless test signing is enabled.
                if (!testSigning) throw new WdiException(WdiError.CatMissing, "Could not create cat file: " + ex.Message, ex);
                logger.LogWarning("Could not create cat file: {Message}", ex.Message);
                warnings.Add("Could not create cat file: " + ex.Message);
            }

            if (resultCat is not null && !options.DisableSigning)
            {
                try
                {
                    certThumbprint = SelfSigner.SelfSignFile(catPath, certSubject, installInStores: true, logger);
                    signed = true;
                }
                catch (Exception ex) when (ex is WdiException or System.Security.Cryptography.CryptographicException or UnauthorizedAccessException)
                {
                    if (!testSigning) throw new WdiException(WdiError.Unsigned, "Could not sign cat file: " + ex.Message, ex);
                    logger.LogWarning("Could not sign cat file: {Message}", ex.Message);
                    warnings.Add("Could not sign cat file: " + ex.Message);
                }
            }
        }

        return new PrepareResult(outDir, infPath, resultCat, signed, type, hardwareId, interfaceGuid, ListFiles(outDir), warnings) { CertThumbprint = certThumbprint };
    }

    /// <summary>INF [Strings] values are double-quoted: a literal quote is written as two quotes.</summary>
    internal static string EscapeInfString(string value) => Security.SanitizeInfText(value);

    /// <summary>
    /// DriverVer date/version: WinUSB comes from the in-box winusb.sys, libusb0/libusbK from the driver pack,
    /// CDC uses 1.0.0.0 (as in libwdi's usbser.inf).
    /// </summary>
    internal static (DateTime Date, Version Version) GetDriverVersion(DriverType type, string? packDir)
    {
        string? file = type switch
        {
            DriverType.WinUsb => Path.Combine(Environment.SystemDirectory, "drivers", "winusb.sys"),
            DriverType.LibUsb0 => FindPackFile(packDir, "libusb0.sys"),
            DriverType.LibUsbK => FindPackFile(packDir, "libusbK.sys"),
            _ => null,
        };

        if (file is not null && File.Exists(file))
        {
            FileVersionInfo info = FileVersionInfo.GetVersionInfo(file);
            var version = new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
            return (File.GetLastWriteTime(file).Date, version);
        }
        return (DateTime.Now.Date, new Version(1, 0, 0, 0));
    }

    private static string? FindPackFile(string? packDir, string name)
    {
        if (packDir is null) return null;
        foreach (string arch in new[] { SystemInfo.NativeArchFolder(), "amd64", "x86", "arm64" })
        {
            string candidate = Path.Combine(packDir, arch, name);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    /// <summary>Files each architecture folder of a driver pack must contain (what the generated INF's SourceDisksFiles lists).</summary>
    public static IReadOnlyList<string> RequiredPackFiles(DriverType type, string arch) => (type, arch) switch
    {
        (DriverType.LibUsb0, "x86") => ["libusb0.sys", "libusb0_x86.dll"],
        (DriverType.LibUsb0, "amd64") => ["libusb0.sys", "libusb0.dll", "libusb0_x86.dll"],
        (DriverType.LibUsb0, "arm64") => ["libusb0.sys", "libusb0.dll"],
        (DriverType.LibUsbK, "x86") => ["libusbK.sys", "libusbK.dll", "libusb0.dll"],
        (DriverType.LibUsbK, "amd64") => ["libusbK.sys", "libusbK.dll", "libusbK_x86.dll", "libusb0.dll", "libusb0_x86.dll"],
        _ => [],
    };

    /// <summary>
    /// Verifies that the driver pack has everything the INF will copy for this machine's architecture, so a dry run reports
    /// exactly what a real run would. Throws <see cref="WdiException"/> with the missing files.
    /// </summary>
    public static void ValidatePack(DriverType type, string? packDir)
    {
        if (type is not (DriverType.LibUsb0 or DriverType.LibUsbK)) return;
        string arch = SystemInfo.NativeArchFolder();
        if (type == DriverType.LibUsbK && arch == "arm64")
            throw new WdiException(WdiError.NotSupported, "libusbK has no ARM64 driver; use WinUSB or libusb-win32 on ARM64");
        if (packDir is null || !Directory.Exists(packDir))
            throw new WdiException(WdiError.NotFound, $"{type} needs a driver pack directory (x86\\, amd64\\, arm64\\ subfolders with the driver binaries); use --driver-pack");
        Security.ValidateInputPath(packDir, "driver pack");

        var missing = RequiredPackFiles(type, arch).Where(f => !File.Exists(Path.Combine(packDir, arch, f))).ToList();
        if (missing.Count > 0)
            throw new WdiException(WdiError.NotFound, $"Driver pack '{packDir}' is missing for {arch}: {string.Join(", ", missing.Select(m => $"{arch}\\{m}"))}");
    }

    private const int MaxCopyFiles = 200;
    private const long MaxCopyBytes = 256L * 1024 * 1024;

    private static void CopyTree(string source, string destination)
    {
        // Bounded and reparse-point free: a pack directory is untrusted input that is copied as administrator.
        string srcRoot = Path.GetFullPath(source);
        int files = 0;
        long bytes = 0;
        foreach (string f in Directory.EnumerateFiles(srcRoot, "*", SearchOption.AllDirectories))
        {
            if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0) continue;
            string? dir = Path.GetDirectoryName(f);
            if (dir is not null && Security.HasReparsePoint(dir) && !string.Equals(dir, srcRoot, StringComparison.OrdinalIgnoreCase)) continue;
            if (++files > MaxCopyFiles) throw new WdiException(WdiError.Overflow, $"Driver pack has more than {MaxCopyFiles} files");
            bytes += new FileInfo(f).Length;
            if (bytes > MaxCopyBytes) throw new WdiException(WdiError.Overflow, "Driver pack is larger than 256 MB");
        }
        CopyTreeCore(source, destination);
    }

    private static void CopyTreeCore(string source, string destination)
    {
        string src = Path.GetFullPath(source);
        foreach (string file in Directory.EnumerateFiles(src, "*", SearchOption.AllDirectories))
        {
            string target = Path.Combine(destination, Path.GetRelativePath(src, file));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.Copy(file, target, overwrite: true);
        }
    }

    private static List<string> ListFiles(string dir) =>
        Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)
            .Select(f => Path.GetRelativePath(dir, f))
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToList();

    /// <summary>When the policy pins pack hashes, every binary in <paramref name="stagedDirectory"/> must be one of them.</summary>
    private static void VerifyPinnedPack(string stagedDirectory)
    {
        string[] pins = GuardrailPolicy.Current.PinnedPackHashes;
        if (pins.Length == 0) return;
        var allowed = new HashSet<string>(pins.Select(p => p.Trim().ToLowerInvariant()), StringComparer.Ordinal);
        var offenders = new List<string>();
        foreach (string f in Directory.EnumerateFiles(stagedDirectory, "*", SearchOption.AllDirectories))
        {
            if (Path.GetExtension(f).ToLowerInvariant() is not (".sys" or ".dll" or ".exe")) continue;
            using FileStream s = File.OpenRead(f);
            string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(s)).ToLowerInvariant();
            if (!allowed.Contains(hash)) offenders.Add($"{Path.GetRelativePath(stagedDirectory, f)} ({hash[..12]}...)");
        }
        if (offenders.Count > 0)
            throw new WdiException(WdiError.PolicyDenied, $"Driver pack file(s) not pinned by the policy (pinnedPackHashes): {string.Join(", ", offenders)}");
    }
}
