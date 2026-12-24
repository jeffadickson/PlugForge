using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using static PlugForge.Core.Native.NativeMethods;

namespace PlugForge.Core;

/// <summary>Environment checks libwdi performs through scattered Win32 calls.</summary>
public static class SystemInfo
{
    /// <summary>True when running with an elevated administrator token (<c>IsUserAnAdmin</c>).</summary>
    [SupportedOSPlatform("windows")]
    public static bool IsElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>
    /// Detects Windows "test signing" mode via <c>NtQuerySystemInformation(SystemCodeIntegrityInformation)</c>.
    /// Returns false when it cannot be determined.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static bool IsTestSigningEnabled()
    {
        try
        {
            var sci = new SYSTEM_CODEINTEGRITY_INFORMATION { Length = (uint)Marshal.SizeOf<SYSTEM_CODEINTEGRITY_INFORMATION>() };
            int status = NtQuerySystemInformation(0x67, ref sci, (int)sci.Length, out int returned);
            return status >= 0 && returned == (int)sci.Length && (sci.CodeIntegrityOptions & 0x02) != 0;
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            return false;
        }
    }

    /// <summary>The folder name libwdi uses for a platform: <c>x86</c>, <c>amd64</c> or <c>arm64</c>.</summary>
    public static string NativeArchFolder() => RuntimeInformation.OSArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        _ => "x86",
    };

    /// <summary>UEFI Secure Boot state; null when it cannot be determined (legacy BIOS or no access).</summary>
    [SupportedOSPlatform("windows")]
    public static bool? IsSecureBootEnabled() =>
        ReadDword(@"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled").Match(v => v is { } i ? i == 1 : (bool?)null, _ => null);

    /// <summary>Memory Integrity / hypervisor-enforced code integrity; null when Windows does not let us read the setting.</summary>
    [SupportedOSPlatform("windows")]
    public static bool? IsHvciEnabled() =>
        ReadDword(@"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled").Match(v => v == 1, _ => (bool?)null);

    /// <summary>Windows S mode (only Microsoft-signed code runs); null when Windows does not let us read the setting.</summary>
    [SupportedOSPlatform("windows")]
    public static bool? IsSMode() => ReadDword(@"SYSTEM\CurrentControlSet\Control\CI\Policy", "SkuPolicyRequired").Match(v => v == 1, _ => (bool?)null);

    /// <summary>A registry setting: null when it is not set, a failure when it cannot be read.</summary>
    [SupportedOSPlatform("windows")]
    private static Result<int?, WdiFailure> ReadDword(string subKey, string name) => Attempt.Get(() =>
    {
        using var key = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(subKey);
        return key?.GetValue(name) as int?;
    });

    /// <summary>
    /// A warning when a third-party kernel driver (libusb-win32 / libusbK) is likely to be refused by kernel code integrity:
    /// a self-signed catalog cannot satisfy Secure Boot / HVCI / S mode unless test-signing is on. WinUSB and usbser are
    /// Microsoft in-box drivers and are unaffected.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static string? KernelDriverWarning(DriverType type)
    {
        if (type is not (DriverType.LibUsb0 or DriverType.LibUsbK)) return null;
        if (IsTestSigningEnabled()) return null;
        var reasons = new List<string>();
        if (IsSecureBootEnabled() == true) reasons.Add("Secure Boot");
        if (IsHvciEnabled() == true) reasons.Add("Memory Integrity (HVCI)");
        if (IsSMode() == true) reasons.Add("S mode");
        return reasons.Count == 0 ? null
            : $"{string.Join(" and ", reasons)} is on: Windows may refuse to load this kernel driver (problem code 52 / 0xC0000428) because the catalog is self-signed. Prefer WinUSB, or use a properly signed libusb package.";
    }

    public static string Describe() =>
        $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture}), elevated={(OperatingSystem.IsWindows() && IsElevated())}";
}
