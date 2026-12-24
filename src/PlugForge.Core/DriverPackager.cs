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

    public static Result<PrepareResult, WdiFailure> Prepare(UsbDevice device, string outputDirectory, string infName,
        PrepareOptions? options = null, ILogger? logger = null) =>
        Attempt.Run(() => PrepareCore(device, outputDirectory, infName, options ?? new PrepareOptions(), logger ?? NullLogger.Instance));

    private static Result<PrepareResult, WdiFailure> PrepareCore(UsbDevice device, string outputDirectory, string infName, PrepareOptions options, ILogger logger)
    {
        var warnings = new List<string>();

        if (!OperatingSystem.IsWindowsVersionAtLeast(10))
            return new WdiFailure(WdiError.NotSupported, "This version of Windows is no longer supported (Windows 10 or later required)");

        string infFileName = Path.GetFileName(infName);
        if (!infFileName.EndsWith(".inf", StringComparison.OrdinalIgnoreCase))
            return new WdiFailure(WdiError.InvalidParam, "Inf name provided must have a '.inf' extension");
        if (options.DriverType is < DriverType.WinUsb or > DriverType.User)
            return new WdiFailure(WdiError.InvalidParam, "Unknown driver type");

        string outDir = Path.GetFullPath(outputDirectory);
        if (Attempt.Do(() => Directory.CreateDirectory(outDir)).TryGetError(out WdiFailure? noDirectory))
            return noDirectory with { Error = WdiError.Access, Message = $"Unable to create directory '{outDir}' ({noDirectory.Message})" };

        DriverType type = options.DriverType;

        // Custom drivers: libwdi can't autogenerate an inf, it just extracts the user files.
        if (type == DriverType.User)
        {
            logger.LogInformation("Custom driver - extracting binaries only (no inf/cat creation)");
            if (options.DriverPackDirectory is null || !Directory.Exists(options.DriverPackDirectory))
                return new WdiFailure(WdiError.NotFound, "A driver pack directory with the user files is required for a custom driver");
            if (CopyTree(options.DriverPackDirectory, outDir).TryGetError(out WdiFailure? userFiles)) return userFiles;
            return new PrepareResult(outDir, "", null, false, type, "", "", ListFiles(outDir), warnings);
        }

        if (string.IsNullOrEmpty(device.Description))
            return new WdiFailure(WdiError.InvalidParam, "No device description was given for the device - aborting");

        // libusb-win32 / libusbK binaries come from the user's driver pack.
        bool lk = false;
        string? packDir = options.DriverPackDirectory;
        if (type is DriverType.LibUsb0 or DriverType.LibUsbK)
        {
            if (ValidatePack(type, packDir).Bind(() => CopyTree(packDir!, outDir)).Bind(() => VerifyPinnedPack(outDir)).TryGetError(out WdiFailure? badPack)) return badPack;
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
                return new WdiFailure(WdiError.InvalidParam, "WCID is not available for this driver type");
            useGuid = false;
        }
        else
        {
            hardwareId = UsbIds.FormatHardwareId(device.Vid, device.Pid, device.IsComposite, device.Mi);
            if (!string.IsNullOrWhiteSpace(options.HardwareId))
            {
                if (!Security.RequireHardwareId(options.HardwareId).TryGetValue(out string? given, out WdiFailure? badId)) return badId;
                hardwareId = given;
            }
            useGuid = true;
        }

        string interfaceGuid;
        if (options.UseWcidDriver) interfaceGuid = "UNUSED";
        else if (!string.IsNullOrWhiteSpace(options.DeviceGuid))
        {
            if (!Security.RequireGuid(options.DeviceGuid).TryGetValue(out string? given, out WdiFailure? badGuid)) return badGuid;
            interfaceGuid = given;
        }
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
        Result<string, WdiFailure> template = options.ExternalInf is not null
            ? Attempt.Get("could not read the external inf", () => File.ReadAllText(options.ExternalInf))
            : InfGenerator.LoadTemplate(InfGenerator.InfTemplates[type]);
        if (template.Bind(t => InfGenerator.WriteInf(infPath, InfGenerator.Expand(t, entities))).TryGetError(out WdiFailure? noInf)) return noInf;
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

            if (!InfGenerator.LoadTemplate(InfGenerator.CatTemplates[type]).TryGetValue(out string? catTemplate, out WdiFailure? noTemplate)) return noTemplate;
            List<string> catList = InfGenerator.ParseCatList(InfGenerator.Expand(catTemplate, entities));
            catList.Add(infFileName);

            string hwId = "USB\\" + hardwareId;
            string certSubject = options.CertSubject ?? $"CN={hwId} (PlugForge autogenerated)";

            // Failures are fatal on Windows 10+ unless test signing is enabled.
            if (CatalogBuilder.Create(catPath, hwId, outDir, catList, logger).TryGetValue(out CatalogContents? contents, out WdiFailure? noCat))
            {
                resultCat = catPath;
                foreach (WdiFailure skipped in contents.Skipped) Warn(skipped);
            }
            else
            {
                noCat = noCat.While("Could not create cat file") with { Error = WdiError.CatMissing };
                if (!testSigning) return noCat;
                Warn(noCat);
            }

            if (resultCat is not null && !options.DisableSigning)
            {
                if (SelfSigner.SelfSignFile(catPath, certSubject, installInStores: true, logger).TryGetValue(out certThumbprint, out WdiFailure? notSigned))
                {
                    signed = true;
                }
                else
                {
                    notSigned = notSigned.While("Could not sign cat file") with { Error = WdiError.Unsigned };
                    if (!testSigning) return notSigned;
                    Warn(notSigned);
                }
            }
        }

        return new PrepareResult(outDir, infPath, resultCat, signed, type, hardwareId, interfaceGuid, ListFiles(outDir), warnings) { CertThumbprint = certThumbprint };

        void Warn(WdiFailure f)
        {
            f.Log(logger, LogLevel.Warning);
            warnings.Add(f.Message);
        }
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
    /// exactly what a real run would. The failure names the missing files.
    /// </summary>
    public static Result<WdiFailure> ValidatePack(DriverType type, string? packDir)
    {
        if (type is not (DriverType.LibUsb0 or DriverType.LibUsbK)) return Result.Ok<WdiFailure>();
        string arch = SystemInfo.NativeArchFolder();
        if (type == DriverType.LibUsbK && arch == "arm64")
            return new WdiFailure(WdiError.NotSupported, "libusbK has no ARM64 driver; use WinUSB or libusb-win32 on ARM64");
        if (packDir is null || !Directory.Exists(packDir))
            return new WdiFailure(WdiError.NotFound, $"{type} needs a driver pack directory (x86\\, amd64\\, arm64\\ subfolders with the driver binaries); use --driver-pack");
        if (Security.ValidateInputPath(packDir, "driver pack").TryGetError(out WdiFailure? badPath)) return badPath;

        var missing = RequiredPackFiles(type, arch).Where(f => !File.Exists(Path.Combine(packDir, arch, f))).ToList();
        return Result.FromCondition(missing.Count == 0,
            new WdiFailure(WdiError.NotFound, $"Driver pack '{packDir}' is missing for {arch}: {string.Join(", ", missing.Select(m => $"{arch}\\{m}"))}"));
    }

    private const int MaxCopyFiles = 200;
    private const long MaxCopyBytes = 256L * 1024 * 1024;

    private static Result<WdiFailure> CopyTree(string source, string destination)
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
            if (++files > MaxCopyFiles) return new WdiFailure(WdiError.Overflow, $"Driver pack has more than {MaxCopyFiles} files");
            bytes += new FileInfo(f).Length;
            if (bytes > MaxCopyBytes) return new WdiFailure(WdiError.Overflow, "Driver pack is larger than 256 MB");
        }
        return Attempt.Do("could not copy the driver pack", () => CopyTreeCore(source, destination));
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
    private static Result<WdiFailure> VerifyPinnedPack(string stagedDirectory)
    {
        string[] pins = GuardrailPolicy.Current.PinnedPackHashes;
        if (pins.Length == 0) return Result.Ok<WdiFailure>();
        var allowed = new HashSet<string>(pins.Select(p => p.Trim().ToLowerInvariant()), StringComparer.Ordinal);
        var offenders = new List<string>();
        foreach (string f in Directory.EnumerateFiles(stagedDirectory, "*", SearchOption.AllDirectories))
        {
            if (Path.GetExtension(f).ToLowerInvariant() is not (".sys" or ".dll" or ".exe")) continue;
            using FileStream s = File.OpenRead(f);
            string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(s)).ToLowerInvariant();
            if (!allowed.Contains(hash)) offenders.Add($"{Path.GetRelativePath(stagedDirectory, f)} ({hash[..12]}...)");
        }
        return Result.FromCondition(offenders.Count == 0,
            new WdiFailure(WdiError.PolicyDenied, $"Driver pack file(s) not pinned by the policy (pinnedPackHashes): {string.Join(", ", offenders)}"));
    }
}
