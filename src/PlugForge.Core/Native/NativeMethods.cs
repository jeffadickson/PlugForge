using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace PlugForge.Core.Native;

/// <summary>Win32 P/Invoke surface used by the port (SetupAPI, CfgMgr32, Newdev, Crypt32, WinTrust, MSSign32).</summary>
internal static class NativeMethods
{
    public static readonly IntPtr InvalidHandleValue = new(-1);

    // ---- SetupAPI ---------------------------------------------------------------------------------------------------
    public const uint DIGCF_PRESENT = 0x2;
    public const uint DIGCF_ALLCLASSES = 0x4;
    public const uint SPDRP_DEVICEDESC = 0x00;
    public const uint SPDRP_HARDWAREID = 0x01;
    public const uint SPDRP_COMPATIBLEIDS = 0x02;
    public const uint SPDRP_SERVICE = 0x04;
    public const uint SPDRP_DRIVER = 0x09;
    public const uint SPDRP_CONFIGFLAGS = 0x0A;
    public const uint SPDRP_UPPERFILTERS = 0x11;
    public const uint DICS_FLAG_GLOBAL = 1;
    public const uint DIREG_DRV = 2;
    public const int KEY_READ = 0x20019;
    public const uint CONFIGFLAG_REINSTALL = 0x20;
    public const uint CM_REENUMERATE_RETRY_INSTALLATION = 0x2;
    public const uint CR_SUCCESS = 0;
    public const uint CR_NO_SUCH_DEVNODE = 0x0D;
    public const uint INSTALLFLAG_FORCE = 0x1;
    public const uint SPOST_PATH = 1;

    [StructLayout(LayoutKind.Sequential)]
    public struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public UIntPtr Reserved;

        public static SP_DEVINFO_DATA Create() => new() { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct DEVPROPKEY
    {
        public Guid fmtid;
        public uint pid;
    }

    /// <summary>DEVPKEY_Device_BusReportedDeviceDesc</summary>
    public static DEVPROPKEY DEVPKEY_Device_BusReportedDeviceDesc => new()
    {
        fmtid = new Guid(0x540b947e, 0x8b40, 0x45bc, 0xa8, 0xa2, 0x6a, 0x0b, 0x89, 0x4c, 0xbd, 0xa2),
        pid = 4,
    };

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr SetupDiGetClassDevsW(IntPtr classGuid, string? enumerator, IntPtr hwndParent, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    public static extern bool SetupDiEnumDeviceInfo(IntPtr deviceInfoSet, uint memberIndex, ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    public static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData,
        uint property, out uint propertyRegDataType, byte[]? propertyBuffer, uint propertyBufferSize, out uint requiredSize);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData,
        uint property, byte[] propertyBuffer, uint propertyBufferSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    public static extern bool SetupDiGetDevicePropertyW(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData,
        ref DEVPROPKEY propertyKey, out uint propertyType, byte[]? propertyBuffer, uint propertyBufferSize,
        out uint requiredSize, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    public static extern IntPtr SetupDiOpenDevRegKey(IntPtr deviceInfoSet, ref SP_DEVINFO_DATA deviceInfoData,
        uint scope, uint hwProfile, uint keyType, int samDesired);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool SetupCopyOEMInfW(string sourceInfFileName, string? oemSourceMediaLocation,
        uint oemSourceMediaType, uint copyStyle, char[]? destinationInfFileName, uint destinationInfFileNameSize,
        out uint requiredSize, IntPtr destinationInfFileNameComponent);

    // ---- CfgMgr32 ---------------------------------------------------------------------------------------------------
    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    public static extern uint CM_Get_Device_IDW(uint devInst, char[] buffer, uint bufferLen, uint flags);

    [DllImport("cfgmgr32.dll", CharSet = CharSet.Unicode)]
    public static extern uint CM_Locate_DevNodeW(out uint devInst, string? deviceId, uint flags);

    [DllImport("cfgmgr32.dll")]
    public static extern uint CM_Reenumerate_DevNode(uint devInst, uint flags);

    [DllImport("cfgmgr32.dll")]
    public static extern uint CM_Get_DevNode_Status(out uint status, out uint problemNumber, uint devInst, uint flags);

    [DllImport("cfgmgr32.dll")]
    public static extern uint CM_Get_Parent(out uint parent, uint devInst, uint flags);

    // ---- Setupapi (undocumented but exported by name; used by libwdi) ----------------------------------------------
    [DllImport("setupapi.dll", EntryPoint = "CMP_WaitNoPendingInstallEvents")]
    public static extern uint CMP_WaitNoPendingInstallEvents(uint timeout);

    // ---- Newdev -----------------------------------------------------------------------------------------------------
    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr hwndParent, string hardwareId, string fullInfPath,
        uint installFlags, out bool rebootRequired);

    // ---- Advapi32 ---------------------------------------------------------------------------------------------------
    public const uint PROV_RSA_FULL = 1;
    public const uint CRYPT_VERIFYCONTEXT = 0xF0000000;

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CryptAcquireContextW(out IntPtr provider, string? container, string? providerName,
        uint provType, uint flags);

    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool CryptReleaseContext(IntPtr provider, uint flags);

    // ---- Crypt32 ----------------------------------------------------------------------------------------------------
    public const uint X509_ASN_ENCODING = 1;

    [DllImport("crypt32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    public static extern bool CryptEncodeObject(uint encodingType, string structType, IntPtr structInfo,
        byte[]? encoded, ref uint encodedSize);

    // ---- WinTrust (catalog files) -----------------------------------------------------------------------------------
    public const uint CRYPTCAT_OPEN_CREATENEW = 0x1;
    public const uint CRYPTCAT_ATTR_AUTHENTICATED = 0x10000000;
    public const uint CRYPTCAT_ATTR_NAMEASCII = 0x1;
    public const uint CRYPTCAT_ATTR_DATAASCII = 0x10000;

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CryptCATOpen(string fileName, uint openFlags, IntPtr provider, uint publicVersion, uint encodingType);

    [DllImport("wintrust.dll", SetLastError = true)]
    public static extern bool CryptCATClose(IntPtr catalog);

    [DllImport("wintrust.dll", SetLastError = true)]
    public static extern bool CryptCATPersistStore(IntPtr catalog);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CryptCATPutCatAttrInfo(IntPtr catalog, string referenceTag, uint attrTypeAndAction,
        uint dataSize, byte[] data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CryptCATPutMemberInfo(IntPtr catalog, string? fileName, string referenceTag,
        ref Guid subjectType, uint certVersion, uint sipIndirectDataSize, IntPtr sipIndirectData);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CryptCATPutAttrInfo(IntPtr catalog, IntPtr catMember, string referenceTag,
        uint attrTypeAndAction, uint dataSize, byte[] data);

    [DllImport("wintrust.dll", SetLastError = true)]
    public static extern bool CryptCATAdminCalcHashFromFileHandle(SafeFileHandle file, ref uint hashSize, byte[]? hash, uint flags);

    // ---- MSSign32 ---------------------------------------------------------------------------------------------------
    [DllImport("mssign32.dll")]
    public static extern int SignerSignEx(uint flags, IntPtr subjectInfo, IntPtr signerCert, IntPtr signatureInfo,
        IntPtr providerInfo, IntPtr httpTimeStamp, IntPtr request, IntPtr sipData, out IntPtr signerContext);

    [DllImport("mssign32.dll")]
    public static extern int SignerFreeSignerContext(IntPtr signerContext);

    // ---- Ntdll ------------------------------------------------------------------------------------------------------
    [DllImport("ntdll.dll")]
    public static extern int NtQuerySystemInformation(int infoClass, ref SYSTEM_CODEINTEGRITY_INFORMATION info,
        int infoLength, out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    public struct SYSTEM_CODEINTEGRITY_INFORMATION
    {
        public uint Length;
        public uint CodeIntegrityOptions;
    }

    /// <summary>
    /// Formats a Win32 / SetupAPI / HRESULT error like libwdi's <c>wdi_windows_error_str</c>.
    /// </summary>
    public static string ErrorString(int code)
    {
        uint c = unchecked((uint)code);
        // SetupAPI errors are 0xE000xxxx; map to an HRESULT (FACILITY_SETUPAPI = 15) so FormatMessage knows them.
        int hr = (c & 0xE0000000) switch
        {
            0 when c != 0 => unchecked((int)(0x80070000 | (c & 0xFFFF))),
            0xE0000000 => unchecked((int)(0x80000000 | (15u << 16) | (c & 0xFFFF))),
            _ => code,
        };
        string text = Marshal.GetPInvokeErrorMessage(hr);
        return $"[0x{c:X8}] {text}";
    }
}
