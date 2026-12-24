using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using static PlugForge.Core.Native.NativeMethods;

namespace PlugForge.Core.Pki;

/// <summary>
/// Port of libwdi's <c>CreateSelfSignedCert</c>, <c>SelfSignFile</c> and the Root / Trusted Publisher store
/// management. Certificates are created with the BCL (<see cref="CertificateRequest"/>); only the catalog signing
/// itself (<c>SignerSignEx</c>) is a native call.
/// </summary>
[SupportedOSPlatform("windows")]
public static class SelfSigner
{
    private const string OidCodeSigning = "1.3.6.1.5.5.7.3.3";
    private const string OidCps = "1.3.6.1.5.5.7.2.1";
    private const string OidSubjectAltName = "2.5.29.17";
    private const string OidCertPolicies = "2.5.29.32";
    private const string SpcSpOpusInfoObjId = "1.3.6.1.4.1.311.2.1.12";
    private const string SpcStatementTypeObjId = "1.3.6.1.4.1.311.2.1.11";
    private const int KeySize = 4096;
    private const uint CALG_SHA_256 = 0x0000800C;
    private const uint SIGNER_SUBJECT_FILE = 1;
    private const uint SIGNER_CERT_STORE = 2;
    private const uint SIGNER_CERT_POLICY_CHAIN = 2;

    public const string DefaultSanText = "Created by PlugForge (port of libwdi, http://libwdi.akeo.ie)";
    public const string DefaultCpsUrl = "http://libwdi-cps.akeo.ie";

    // SP_OPUS_INFO_DATA / STATEMENT_TYPE_DATA blobs from libwdi's mssign32.h
    private static readonly byte[] SpOpusInfoData = [0x30, 0x00];
    private static readonly byte[] StatementTypeData = [0x30, 0x0c, 0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x15];

    /// <summary>
    /// Creates a self-signed code-signing certificate. The returned certificate carries a persisted (user) CNG
    /// private key so <c>SignerSignEx</c> can use it; callers must call <see cref="DeletePrivateKey"/> afterwards.
    /// </summary>
    public static Result<X509Certificate2, WdiFailure> CreateSelfSignedCertificate(string subject, ILogger? logger = null) => Attempt.Get("could not create a certificate", () =>
    {
        logger ??= NullLogger.Instance;

        using RSA rsa = RSA.Create(KeySize);
        var request = new CertificateRequest(new X500DistinguishedName(subject), rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        // Enhanced Key Usage: code signing only (critical)
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid(OidCodeSigning)], critical: true));
        // Abuse Alt Name to insert ourselves in the e-mail field
        request.CertificateExtensions.Add(BuildSubjectAltName(DefaultSanText));
        // CPS Certificate Policies - this enables the "Issuer Statement" button on the cert
        request.CertificateExtensions.Add(BuildCertificatePolicies(DefaultCpsUrl));

        DateTimeOffset now = DateTimeOffset.UtcNow;
        int days = Math.Clamp(GuardrailPolicy.Current.CertificateValidityDays, 1, 3650);
        using X509Certificate2 ephemeral = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(days));
        logger.LogInformation("Created new self-signed certificate '{Subject}'", subject);

        // Re-import so the private key is persisted and bound to the certificate context (KEY_PROV_INFO);
        // SignerSignEx needs that association.
        string password = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        byte[] pfx = ephemeral.ExportPkcs12(Pkcs12ExportPbeParameters.Pbes2Aes256Sha256, password);
        return X509CertificateLoader.LoadPkcs12(pfx, password, X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.UserKeySet);
    });

    internal static X509Extension BuildSubjectAltName(string rfc822Name)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            // GeneralName ::= [1] IA5String (rfc822Name)
            writer.WriteCharacterString(UniversalTagNumber.IA5String, rfc822Name, new Asn1Tag(TagClass.ContextSpecific, 1));
        }
        return new X509Extension(new Oid(OidSubjectAltName), writer.Encode(), critical: false);
    }

    internal static X509Extension BuildCertificatePolicies(string cpsUrl)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())            // CertificatePolicies
        using (writer.PushSequence())            // PolicyInformation
        {
            writer.WriteObjectIdentifier(OidCps);
            using (writer.PushSequence())        // policyQualifiers
            using (writer.PushSequence())        // PolicyQualifierInfo
            {
                writer.WriteObjectIdentifier(OidCps);
                writer.WriteCharacterString(UniversalTagNumber.IA5String, cpsUrl);
            }
        }
        return new X509Extension(new Oid(OidCertPolicies), writer.Encode(), critical: false);
    }

    /// <summary>
    /// Deletes the private key behind <paramref name="certificate"/>. Because the certificate gets installed as a
    /// Root CA and Trusted Publisher, the private key MUST be destroyed so it cannot be reused to self-sign
    /// malicious applications. A key that is still there is a failure.
    /// </summary>
    public static Result<WdiFailure> DeletePrivateKey(X509Certificate2 certificate, ILogger? logger = null) => Attempt.Run(() =>
    {
        using RSA? rsa = certificate.GetRSAPrivateKey();
        if (rsa is not RSACng cng) return new WdiFailure(WdiError.Unsigned, "the signing key is not a CNG key that can be deleted");
        cng.Key.Delete();
        logger?.LogInformation("Successfully deleted private key");
        return Result.Ok<WdiFailure>();
    });

    /// <summary>Adds the public part of a certificate to a LocalMachine store (requires elevation).</summary>
    public static Result<WdiFailure> AddToStore(X509Certificate2 certificate, StoreName storeName) =>
        Attempt.Do($"could not add the certificate to the '{storeName}' store", () =>
        {
            using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);
            using var store = new X509Store(storeName, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Add(publicOnly);
        });

    /// <summary>
    /// True only for certificates this tool (or libwdi/Zadig) created: self-issued, with a subject of exactly the shape we generate
    /// (<c>CN=USB\VID_xxxx&amp;PID_xxxx[&amp;MI_xx] (PlugForge|libwdi autogenerated)</c> or the WCID form). Real libwdi-created certificates
    /// installed by upstream Zadig carry no subject-alternative-name marker, so the marker is NOT required (it is still written on new ones).
    /// The shape is public, so this guards against accidents and other certificates, not against a deliberate forger.
    /// </summary>
    public static bool IsOurCertificate(X509Certificate2 c) =>
        string.Equals(c.Subject, c.Issuer, StringComparison.Ordinal) && Security.IsOurCertificateSubject(c.Subject);

    public sealed record OwnedCertificate(string Store, string Subject, string Thumbprint, DateTime NotAfter);

    /// <summary>
    /// Writes our certificates matching <paramref name="filter"/> to <c>&lt;thumbprint&gt;.cer</c> files in <paramref name="directory"/> (a backup
    /// before removal) and returns how many. One certificate that cannot be exported fails the whole export: a partial backup must not look complete.
    /// </summary>
    public static Result<int, WdiFailure> ExportOurCertificates(string directory, Func<OwnedCertificate, bool> filter, bool direct = false) => Attempt.Run<int>(() =>
    {
        int count = 0;
        var done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (StoreName name in new[] { StoreName.Root, StoreName.TrustedPublisher })
        {
            using var store = new X509Store(name, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            foreach (X509Certificate2 c in store.Certificates)
            {
                if (IsOurCertificate(c) && filter(new OwnedCertificate(name.ToString(), c.Subject, c.Thumbprint, c.NotAfter)) && done.Add(c.Thumbprint))
                {
                    string cerPath = Path.Combine(directory, c.Thumbprint + ".cer");
                    byte[] cerBytes = c.Export(X509ContentType.Cert);
                    if (direct) { Directory.CreateDirectory(directory); File.WriteAllBytes(cerPath, cerBytes); }   // direct: caller guarantees an admin-only folder
                    else if (Security.SafeWriteFile(cerPath, cerBytes).TryGetError(out WdiFailure? notWritten)) return notWritten;   // link-safe even when elevated
                    count++;
                }
                c.Dispose();
            }
        }
        return count;
    });

    /// <summary>Certificates created by PlugForge / libwdi currently trusted machine-wide.</summary>
    public static Result<IReadOnlyList<OwnedCertificate>, WdiFailure> ListOurCertificates() => Attempt.Get<IReadOnlyList<OwnedCertificate>>("cannot read the machine certificate stores", () =>
    {
        var result = new List<OwnedCertificate>();
        foreach (StoreName name in new[] { StoreName.Root, StoreName.TrustedPublisher })
        {
            using var store = new X509Store(name, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            foreach (X509Certificate2 c in store.Certificates)
            {
                if (IsOurCertificate(c)) result.Add(new OwnedCertificate(name.ToString(), c.Subject, c.Thumbprint, c.NotAfter));
                c.Dispose();
            }
        }
        return result;
    });

    /// <summary>
    /// Removes certificates with exactly this subject from a LocalMachine store, but ONLY ones this tool created
    /// (<see cref="IsOurCertificate"/>); anything else with the same name is left alone. Returns the count removed.
    /// </summary>
    public static Result<int, WdiFailure> RemoveFromStore(string subject, StoreName storeName) =>
        RemoveOurs(storeName, X509FindType.FindBySubjectDistinguishedName, subject);

    /// <summary>Removes one of our certificates by thumbprint from both machine stores. The second store is tried even when the first one fails.</summary>
    public static Result<int, WdiFailure> RemoveByThumbprint(string thumbprint)
    {
        Result<int, WdiFailure> root = RemoveOurs(StoreName.Root, X509FindType.FindByThumbprint, thumbprint);
        Result<int, WdiFailure> publisher = RemoveOurs(StoreName.TrustedPublisher, X509FindType.FindByThumbprint, thumbprint);
        return root.Bind(a => publisher.Map(b => a + b));
    }

    private static Result<int, WdiFailure> RemoveOurs(StoreName storeName, X509FindType by, string value) =>
        Attempt.Get($"could not remove certificates from the '{storeName}' store", () =>
        {
            using var store = new X509Store(storeName, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            int count = 0;
            foreach (X509Certificate2 c in store.Certificates.Find(by, value, validOnly: false))
            {
                if (IsOurCertificate(c)) { store.Remove(c); count++; }
                c.Dispose();
            }
            return count;
        });

    /// <summary>Installs a certificate (e.g. from a .cer file) in the LocalMachine Trusted Publisher store.</summary>
    public static Result<WdiFailure> InstallTrustedPublisher(byte[] certificateData) => Attempt.Run(() =>
    {
        using var cert = X509CertificateLoader.LoadCertificate(certificateData);
        return AddToStore(cert, StoreName.TrustedPublisher);
    });

    /// <summary>
    /// Port of <c>SelfSignFile</c>: creates a certificate for <paramref name="subject"/>, installs it in the Root and
    /// TrustedPublisher machine stores (when <paramref name="installInStores"/>), signs <paramref name="filePath"/>
    /// with it, then destroys the private key. If anything goes wrong, or the private key cannot be destroyed, the
    /// certificate is removed from the stores again so a trusted root with a live key can never be left behind.
    /// If even that removal fails, the returned failure says so and how to finish the job.
    /// Returns the certificate thumbprint.
    /// </summary>
    public static Result<string, WdiFailure> SelfSignFile(string filePath, string subject, bool installInStores = true, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        if (Security.RequireCertSubject(subject).TryGetError(out WdiFailure? badSubject)) return badSubject;

        // Delete any previous certificate of ours with the same subject
        if (installInStores && RemoveFromStore(subject, StoreName.Root).Bind(_ => RemoveFromStore(subject, StoreName.TrustedPublisher)).TryGetError(out WdiFailure? stale))
            return stale;

        if (!CreateSelfSignedCertificate(subject, logger).TryGetValue(out X509Certificate2? created, out WdiFailure? notCreated)) return notCreated;
        using X509Certificate2 cert = created;
        string thumbprint = cert.Thumbprint;

        Result<WdiFailure> signed = Attempt.Run(() =>
        {
            if (installInStores)
            {
                if (AddToStore(cert, StoreName.Root).TryGetError(out WdiFailure? noRoot)) return noRoot;
                if (AddToStore(cert, StoreName.TrustedPublisher).TryGetError(out WdiFailure? noPublisher)) return noPublisher;
                logger.LogInformation("Added certificate '{Subject}' ({Thumbprint}) to 'Root' and 'TrustedPublisher' stores", subject, thumbprint);
            }
            return SignFile(filePath, cert, chainPolicy: installInStores ? SIGNER_CERT_POLICY_CHAIN : 0);
        });

        // Whatever happened above, the key must go; and unless everything worked, so must the trust.
        bool keyLeft = DeletePrivateKey(cert, logger).TryGetError(out WdiFailure? key);
        bool unsigned = signed.TryGetError(out WdiFailure? why);
        if (!unsigned && !keyLeft)
        {
            logger.LogInformation("Successfully signed file '{File}'", filePath);
            return thumbprint;
        }

        string message = string.Join("; ", new[] { why?.Message, keyLeft ? $"the signing key could not be destroyed ({key!.Message})" : null }.Where(m => m is not null));
        if (installInStores)
            message += RemoveByThumbprint(thumbprint).Match(
                _ => $"; certificate {thumbprint} was removed again for safety",
                f => $"; WARNING: certificate {thumbprint} may STILL BE TRUSTED by this machine ({f.Message}). Remove it now: plugforge cert-cleanup --thumbprint {thumbprint} --yes");
        return (why ?? key!) with { Error = WdiError.Unsigned, Message = message };
    }

    private static Result<WdiFailure> SignFile(string filePath, X509Certificate2 cert, uint chainPolicy)
    {
        var allocs = new List<IntPtr>();
        IntPtr Alloc(int size)
        {
            IntPtr p = Marshal.AllocHGlobal(size);
            allocs.Add(p);
            return p;
        }
        IntPtr signerContext = IntPtr.Zero;
        try
        {
            IntPtr fileName = Marshal.StringToHGlobalUni(filePath); allocs.Add(fileName);
            IntPtr pIndex = Alloc(4); Marshal.WriteInt32(pIndex, 0);

            IntPtr fileInfo = Alloc(Marshal.SizeOf<SIGNER_FILE_INFO>());
            Marshal.StructureToPtr(new SIGNER_FILE_INFO { cbSize = (uint)Marshal.SizeOf<SIGNER_FILE_INFO>(), pwszFileName = fileName }, fileInfo, false);

            IntPtr subjectInfo = Alloc(Marshal.SizeOf<SIGNER_SUBJECT_INFO>());
            Marshal.StructureToPtr(new SIGNER_SUBJECT_INFO
            {
                cbSize = (uint)Marshal.SizeOf<SIGNER_SUBJECT_INFO>(),
                pdwIndex = pIndex,
                dwSubjectChoice = SIGNER_SUBJECT_FILE,
                pSignerFileInfo = fileInfo,
            }, subjectInfo, false);

            IntPtr storeInfo = Alloc(Marshal.SizeOf<SIGNER_CERT_STORE_INFO>());
            Marshal.StructureToPtr(new SIGNER_CERT_STORE_INFO
            {
                cbSize = (uint)Marshal.SizeOf<SIGNER_CERT_STORE_INFO>(),
                pSigningCert = cert.Handle,
                dwCertPolicy = chainPolicy,
                hCertStore = IntPtr.Zero,
            }, storeInfo, false);

            IntPtr signerCert = Alloc(Marshal.SizeOf<SIGNER_CERT>());
            Marshal.StructureToPtr(new SIGNER_CERT
            {
                cbSize = (uint)Marshal.SizeOf<SIGNER_CERT>(),
                dwCertChoice = SIGNER_CERT_STORE,
                pCertStoreInfo = storeInfo,
            }, signerCert, false);

            // Additional Authenticode attributes
            IntPtr opusData = CopyToNative(SpOpusInfoData, allocs);
            IntPtr stmtData = CopyToNative(StatementTypeData, allocs);
            IntPtr blobs = Alloc(2 * Marshal.SizeOf<CRYPT_BLOB>());
            Marshal.StructureToPtr(new CRYPT_BLOB { cbData = (uint)SpOpusInfoData.Length, pbData = opusData }, blobs, false);
            Marshal.StructureToPtr(new CRYPT_BLOB { cbData = (uint)StatementTypeData.Length, pbData = stmtData }, blobs + Marshal.SizeOf<CRYPT_BLOB>(), false);

            IntPtr attrs = Alloc(2 * Marshal.SizeOf<CRYPT_ATTRIBUTE>());
            IntPtr oid0 = Marshal.StringToHGlobalAnsi(SpcSpOpusInfoObjId); allocs.Add(oid0);
            IntPtr oid1 = Marshal.StringToHGlobalAnsi(SpcStatementTypeObjId); allocs.Add(oid1);
            Marshal.StructureToPtr(new CRYPT_ATTRIBUTE { pszObjId = oid0, cValue = 1, rgValue = blobs }, attrs, false);
            Marshal.StructureToPtr(new CRYPT_ATTRIBUTE { pszObjId = oid1, cValue = 1, rgValue = blobs + Marshal.SizeOf<CRYPT_BLOB>() },
                attrs + Marshal.SizeOf<CRYPT_ATTRIBUTE>(), false);
            IntPtr attrArray = Alloc(Marshal.SizeOf<CRYPT_ATTRIBUTES>());
            Marshal.StructureToPtr(new CRYPT_ATTRIBUTES { cAttr = 2, rgAttr = attrs }, attrArray, false);

            IntPtr sigInfo = Alloc(Marshal.SizeOf<SIGNER_SIGNATURE_INFO>());
            Marshal.StructureToPtr(new SIGNER_SIGNATURE_INFO
            {
                cbSize = (uint)Marshal.SizeOf<SIGNER_SIGNATURE_INFO>(),
                algidHash = CALG_SHA_256,
                dwAttrChoice = 0, // SIGNER_NO_ATTR
                pAttrAuthcode = IntPtr.Zero,
                psAuthenticated = attrArray,
                psUnauthenticated = IntPtr.Zero,
            }, sigInfo, false);

            int hr = SignerSignEx(0, subjectInfo, signerCert, sigInfo, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out signerContext);
            return Result.FromCondition(hr == 0, new WdiFailure(WdiError.Unsigned, "SignerSignEx failed: " + ErrorString(hr)));
        }
        finally
        {
            if (signerContext != IntPtr.Zero) SignerFreeSignerContext(signerContext);
            foreach (IntPtr p in allocs) Marshal.FreeHGlobal(p);
        }
    }

    private static IntPtr CopyToNative(byte[] data, List<IntPtr> allocs)
    {
        IntPtr p = Marshal.AllocHGlobal(data.Length);
        allocs.Add(p);
        Marshal.Copy(data, 0, p, data.Length);
        return p;
    }

    // ---- Interop structs (mssign32.h) -------------------------------------------------------------------------------
    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_FILE_INFO { public uint cbSize; public IntPtr pwszFileName; public IntPtr hFile; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_SUBJECT_INFO { public uint cbSize; public IntPtr pdwIndex; public uint dwSubjectChoice; public IntPtr pSignerFileInfo; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_CERT_STORE_INFO { public uint cbSize; public IntPtr pSigningCert; public uint dwCertPolicy; public IntPtr hCertStore; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_CERT { public uint cbSize; public uint dwCertChoice; public IntPtr pCertStoreInfo; public IntPtr hwnd; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_BLOB { public uint cbData; public IntPtr pbData; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_ATTRIBUTE { public IntPtr pszObjId; public uint cValue; public IntPtr rgValue; }

    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_ATTRIBUTES { public uint cAttr; public IntPtr rgAttr; }

    [StructLayout(LayoutKind.Sequential)]
    private struct SIGNER_SIGNATURE_INFO
    {
        public uint cbSize;
        public uint algidHash;
        public uint dwAttrChoice;
        public IntPtr pAttrAuthcode;
        public IntPtr psAuthenticated;
        public IntPtr psUnauthenticated;
    }
}
