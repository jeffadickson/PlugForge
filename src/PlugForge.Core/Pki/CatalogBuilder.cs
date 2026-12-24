using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using static PlugForge.Core.Native.NativeMethods;

namespace PlugForge.Core.Pki;

/// <summary>What went into a catalog, and why each listed file that is not in it was left out (Windows rejects such a file at install time).</summary>
public sealed record CatalogContents(int Hashed, IReadOnlyList<WdiFailure> Skipped);

/// <summary>
/// Port of libwdi's <c>CreateCat</c>: builds a security catalog (.cat) with the CryptCAT API, listing the SHA-1
/// Authenticode hashes of the driver package files so the package can be (self-)signed.
/// </summary>
[SupportedOSPlatform("windows")]
public static class CatalogBuilder
{
    // From the inf2cat /os parameter - doesn't seem to be used by the OS though...
    private const string OsAttribute = "7_X86,7_X64,8_X86,8_X64,8_ARM,10_X86,10_X64,10_ARM,10_ARM64";
    private const string MemberOsAttribute = "2:5.1,2:5.2,2:6.0,2:6.1";
    private const string SpcPeImageDataObjId = "1.3.6.1.4.1.311.2.1.15";
    private const string SpcCabDataObjId = "1.3.6.1.4.1.311.2.1.25";
    private const string OidSha1 = "1.3.14.3.2.26";
    private const uint SpcFileLinkChoice = 3;
    private const int Sha1HashLength = 20;
    private const uint AttrFlags = CRYPTCAT_ATTR_AUTHENTICATED | CRYPTCAT_ATTR_NAMEASCII | CRYPTCAT_ATTR_DATAASCII;

    private static readonly Guid InfSubjectGuid = new(0xDE351A42, 0x8E59, 0x11D0, 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE);
    private static readonly Guid PeSubjectGuid = new(0xC689AAB8, 0x8E78, 0x11D0, 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE);

    // ---- Interop structs (SPC_* / SIP_INDIRECT_DATA from wintrust.h / mssip.h) -------------------------------------
    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_BLOB { public uint cbData; public IntPtr pbData; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_BIT_BLOB { public uint cbData; public IntPtr pbData; public uint cUnusedBits; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SPC_LINK { public uint dwLinkChoice; public IntPtr pwszFile; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SPC_PE_IMAGE_DATA { public CRYPT_BIT_BLOB Flags; public IntPtr pFile; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIP_INDIRECT_DATA
    {
        public IntPtr DataObjId;       // LPSTR
        public CRYPT_BLOB DataValue;
        public IntPtr DigestAlgorithmObjId; // LPSTR
        public CRYPT_BLOB DigestParameters;
        public CRYPT_BLOB Digest;
    }

    /// <summary>
    /// Creates <paramref name="catPath"/> with the given hardware id, covering each file of
    /// <paramref name="fileList"/> found (recursively) under <paramref name="searchDirectory"/>.
    /// </summary>
    public static Result<CatalogContents, WdiFailure> Create(string catPath, string hardwareId, string searchDirectory, IReadOnlyList<string> fileList,
        ILogger? logger = null) => Attempt.Run<CatalogContents>(() =>
    {
        logger ??= NullLogger.Instance;

        if (!CryptAcquireContextW(out IntPtr hProv, null, null, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
            return new WdiFailure(WdiError.CatMissing, "Unable to acquire crypt context for cat creation: " + ErrorString(Marshal.GetLastWin32Error()));

        IntPtr hCat = IntPtr.Zero;
        try
        {
            // Most of the cat strings are lowercase.
            string hwidLower = hardwareId.ToLowerInvariant();

            if (File.Exists(catPath)) File.Delete(catPath);
            hCat = CryptCATOpen(catPath, CRYPTCAT_OPEN_CREATENEW, hProv, 0, 0);
            if (hCat == InvalidHandleValue || hCat == IntPtr.Zero)
            {
                hCat = IntPtr.Zero;
                return new WdiFailure(WdiError.CatMissing, $"Unable to create file '{catPath}': " + ErrorString(Marshal.GetLastWin32Error()));
            }

            IntPtr cat = hCat;
            if (PutCatAttr(cat, "HWID1", hwidLower).Bind(() => PutCatAttr(cat, "OS", OsAttribute)).TryGetError(out WdiFailure? noAttribute)) return noAttribute;

            // Hash every listed file that exists in the search tree.
            var wanted = new HashSet<string>(fileList.Select(f => f.ToLowerInvariant()), StringComparer.Ordinal);
            string root = Path.GetFullPath(searchDirectory);
            int added = 0;
            var skipped = new List<WdiFailure>();
            foreach (string file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                string name = Path.GetFileName(file).ToLowerInvariant();
                if (!wanted.Contains(name)) continue;
                if (AddFileHash(hCat, file, name).TryGetError(out WdiFailure? notAdded))
                {
                    skipped.Add(notAdded.While($"'{name}' is not covered by the catalog"));
                    continue;
                }
                added++;
                logger.LogInformation("added hash for '{File}'", file);
            }

            // The cat needs to be sorted before being saved.
            if (!CryptCATPersistStore(hCat))
                return new WdiFailure(WdiError.CatMissing, "Unable to sort file: " + ErrorString(Marshal.GetLastWin32Error()));

            logger.LogInformation("Successfully created file '{Cat}'", catPath);
            return new CatalogContents(added, skipped);
        }
        finally
        {
            if (hCat != IntPtr.Zero) CryptCATClose(hCat);
            CryptReleaseContext(hProv, 0);
        }
    });

    /// <summary>The Authenticode SHA-1 hash libwdi stores for a file (<c>CryptCATAdminCalcHashFromFileHandle</c>).</summary>
    public static Result<byte[], WdiFailure> CalcHash(string path) => Attempt.Run<byte[]>(() =>
    {
        using SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        uint size = Sha1HashLength;
        var hash = new byte[Sha1HashLength];
        if (!CryptCATAdminCalcHashFromFileHandle(handle, ref size, hash, 0))
            return new WdiFailure(WdiError.Io, $"Unable to hash '{path}': " + ErrorString(Marshal.GetLastWin32Error()));
        return size == hash.Length ? hash : hash[..(int)size];
    });

    private static byte[] Utf16Z(string s) => Encoding.Unicode.GetBytes(s + "\0");

    private static Result<WdiFailure> PutCatAttr(IntPtr hCat, string tag, string value)
    {
        if (CryptCATPutCatAttrInfo(hCat, tag, AttrFlags, (uint)Utf16Z(value).Length, Utf16Z(value)) == IntPtr.Zero)
            return new WdiFailure(WdiError.CatMissing, $"Failed to set {tag} cat attribute: " + ErrorString(Marshal.GetLastWin32Error()));
        return Result.Ok<WdiFailure>();
    }

    private static Result<WdiFailure> AddFileHash(IntPtr hCat, string filePath, string lowerName)
    {
        string ext = Path.GetExtension(lowerName).TrimStart('.');
        bool pe;
        switch (ext)
        {
            case "dll" or "sys" or "exe": pe = true; break;
            case "inf": pe = false; break;
            default: return new WdiFailure(WdiError.NotSupported, $"a catalog cannot hold a '.{ext}' file");
        }

        if (!CalcHash(filePath).TryGetValue(out byte[]? hash, out WdiFailure? notHashed)) return notHashed;

        var allocations = new List<IntPtr>();
        try
        {
            IntPtr Alloc(int size)
            {
                IntPtr p = Marshal.AllocHGlobal(size);
                allocations.Add(p);
                return p;
            }
            IntPtr AllocAnsi(string s) { IntPtr p = Marshal.StringToHGlobalAnsi(s); allocations.Add(p); return p; }

            // An "<<<Obsolete>>>" Authenticode link must be populated for each entry.
            IntPtr obsolete = Marshal.StringToHGlobalUni("<<<Obsolete>>>");
            allocations.Add(obsolete);
            IntPtr link = Alloc(Marshal.SizeOf<SPC_LINK>());
            Marshal.StructureToPtr(new SPC_LINK { dwLinkChoice = SpcFileLinkChoice, pwszFile = obsolete }, link, false);

            // PE and INF encode the link differently.
            Result<byte[], WdiFailure> encoding;
            if (pe)
            {
                IntPtr flagByte = Alloc(1);
                Marshal.WriteByte(flagByte, 0xA0);   // flags used for the SPC_PE_IMAGE_DATA "<<<Obsolete>>>" link
                IntPtr imageData = Alloc(Marshal.SizeOf<SPC_PE_IMAGE_DATA>());
                Marshal.StructureToPtr(new SPC_PE_IMAGE_DATA
                {
                    Flags = new CRYPT_BIT_BLOB { cbData = 1, pbData = flagByte, cUnusedBits = 0 },
                    pFile = link,
                }, imageData, false);
                encoding = Encode(SpcPeImageDataObjId, imageData);
            }
            else
            {
                encoding = Encode(SpcCabDataObjId, link);
            }
            if (!encoding.TryGetValue(out byte[]? encoded, out WdiFailure? notEncoded)) return notEncoded;

            IntPtr encodedPtr = Alloc(encoded.Length);
            Marshal.Copy(encoded, 0, encodedPtr, encoded.Length);
            IntPtr hashPtr = Alloc(hash.Length);
            Marshal.Copy(hash, 0, hashPtr, hash.Length);

            IntPtr sip = Alloc(Marshal.SizeOf<SIP_INDIRECT_DATA>());
            Marshal.StructureToPtr(new SIP_INDIRECT_DATA
            {
                DataObjId = AllocAnsi(pe ? SpcPeImageDataObjId : SpcCabDataObjId),
                DataValue = new CRYPT_BLOB { cbData = (uint)encoded.Length, pbData = encodedPtr },
                DigestAlgorithmObjId = AllocAnsi(OidSha1),
                DigestParameters = default,
                Digest = new CRYPT_BLOB { cbData = (uint)hash.Length, pbData = hashPtr },
            }, sip, false);

            // The member reference tag is the upper-case hex hash.
            string tag = Convert.ToHexString(hash);
            Guid subject = pe ? PeSubjectGuid : InfSubjectGuid;
            IntPtr member = CryptCATPutMemberInfo(hCat, null, tag, ref subject, 0x200, (uint)Marshal.SizeOf<SIP_INDIRECT_DATA>(), sip);
            if (member == IntPtr.Zero)
                return new WdiFailure(WdiError.CatMissing, "Unable to create its catalog entry: " + ErrorString(Marshal.GetLastWin32Error()));

            byte[] nameBytes = Utf16Z(lowerName);
            byte[] osBytes = Utf16Z(MemberOsAttribute);
            if (CryptCATPutAttrInfo(hCat, member, "File", AttrFlags, (uint)nameBytes.Length, nameBytes) == IntPtr.Zero
                || CryptCATPutAttrInfo(hCat, member, "OSAttr", AttrFlags, (uint)osBytes.Length, osBytes) == IntPtr.Zero)
                return new WdiFailure(WdiError.CatMissing, "Unable to create its catalog attributes: " + ErrorString(Marshal.GetLastWin32Error()));
            return Result.Ok<WdiFailure>();
        }
        finally
        {
            foreach (IntPtr p in allocations) Marshal.FreeHGlobal(p);
        }
    }

    private static Result<byte[], WdiFailure> Encode(string structType, IntPtr structInfo)
    {
        uint size = 0;
        if (!CryptEncodeObject(X509_ASN_ENCODING, structType, structInfo, null, ref size))
            return new WdiFailure(WdiError.Other, $"Unable to encode {structType}: " + ErrorString(Marshal.GetLastWin32Error()));
        var buf = new byte[size];
        if (!CryptEncodeObject(X509_ASN_ENCODING, structType, structInfo, buf, ref size))
            return new WdiFailure(WdiError.Other, $"Unable to encode {structType}: " + ErrorString(Marshal.GetLastWin32Error()));
        return size == buf.Length ? buf : buf[..(int)size];
    }
}
