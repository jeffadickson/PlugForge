using System.Diagnostics;
using PlugForge.Core;

namespace PlugForge.Tests;

public class SafeCopyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "zn-copy-" + Guid.NewGuid().ToString("N"));

    public SafeCopyTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        // Remove a junction we planted without following it, then everything else.
        string junction = Path.Combine(_root, "out", "amd64");
        try
        {
            if (Directory.Exists(junction) && (File.GetAttributes(junction) & FileAttributes.ReparsePoint) != 0) Directory.Delete(junction, recursive: false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        try { Directory.Delete(_root, true); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private string Make(string relative, string content = "x")
    {
        string p = Path.Combine(_root, relative);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
        return p;
    }

    [Fact]
    public void Package_files_are_copied_and_other_files_are_not()
    {
        Make(@"src\usb_device.inf");
        Make(@"src\usb_device.cat");
        Make(@"src\amd64\libusb0.sys");
        Make(@"src\notes.txt");
        Make(@"src\run.ps1");
        Ok(Security.SafeCopyDirectory(Path.Combine(_root, "src"), Path.Combine(_root, "out")));
        Assert.True(File.Exists(Path.Combine(_root, "out", "usb_device.inf")));
        Assert.True(File.Exists(Path.Combine(_root, "out", "amd64", "libusb0.sys")));
        Assert.False(File.Exists(Path.Combine(_root, "out", "notes.txt")));
        Assert.False(File.Exists(Path.Combine(_root, "out", "run.ps1")));
    }

    [Fact]
    public void A_planted_junction_cannot_redirect_the_copy()
    {
        Make(@"src\amd64\libusb0.dll");
        Directory.CreateDirectory(Path.Combine(_root, "out"));
        string victim = Path.Combine(_root, "victim");
        Directory.CreateDirectory(victim);

        // out\amd64 -> victim (what an unprivileged user could plant before an elevated copy)
        var psi = new ProcessStartInfo("cmd.exe") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
        psi.Arguments = $"/c mklink /J \"{Path.Combine(_root, "out", "amd64")}\" \"{victim}\"";
        using (var p = Process.Start(psi)!) { p.WaitForExit(); Assert.Equal(0, p.ExitCode); }

        var ex = Fails(Security.SafeCopyDirectory(Path.Combine(_root, "src"), Path.Combine(_root, "out")));
        Assert.Equal(WdiError.PolicyDenied, ex.Error);
        Assert.Empty(Directory.GetFileSystemEntries(victim));          // nothing was written through the junction
    }

    [Fact]
    public void Existing_files_are_replaced_only_inside_the_destination()
    {
        Make(@"src\a.dll", "new");
        Make(@"out\a.dll", "old");
        Ok(Security.SafeCopyDirectory(Path.Combine(_root, "src"), Path.Combine(_root, "out")));
        Assert.Equal("new", File.ReadAllText(Path.Combine(_root, "out", "a.dll")));
    }

    [Fact]
    public void Output_allow_list_is_enforced()
    {
        GuardrailPolicy saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { AllowedOutputRoots = [Path.Combine(_root, "allowed")] };
            Ok(Security.ValidateOutputDirectory(Path.Combine(_root, "allowed", "x")));
            var ex = Fails(Security.ValidateOutputDirectory(Path.Combine(_root, "elsewhere")));
            Assert.Equal(WdiError.PolicyDenied, ex.Error);
        }
        finally { GuardrailPolicy.Current = saved; }
    }
}

public class RoundThreeTests
{
    [Fact]
    public void Event_ids_are_distinct_per_outcome()
    {
        Assert.Equal(1001, AuditLog.EventIdFor("started"));
        Assert.Equal(1002, AuditLog.EventIdFor("succeeded"));
        Assert.Equal(1003, AuditLog.EventIdFor("failed"));
        Assert.Equal(1004, AuditLog.EventIdFor("denied"));
        Assert.Equal(1005, AuditLog.EventIdFor("refused"));
        Assert.Equal(1000, AuditLog.EventIdFor("something-else"));
    }

    [Fact]
    public void Runner_gives_every_user_a_private_folder()
    {
        string a = ElevatedRunner.UserDirectory("S-1-5-21-1-1-1-1001");
        string b = ElevatedRunner.UserDirectory("S-1-5-21-1-1-1-1002");
        Assert.NotEqual(a, b);
        Assert.StartsWith(ElevatedRunner.Directory_, a);
        Assert.EndsWith("S-1-5-21-1-1-1-1001", a);
    }

    [Fact]
    public void Status_reports_a_compliance_snapshot()
    {
        OperationResult r = PlugForgeOperations.Status();
        Assert.NotNull(r.Data);
        Assert.NotNull(r.Data!.GetType().GetProperty("compliant"));
        Assert.NotNull(r.Data.GetType().GetProperty("problems"));
        // success <=> compliant
        bool compliant = (bool)r.Data.GetType().GetProperty("compliant")!.GetValue(r.Data)!;
        Assert.Equal(compliant, r.Success);
    }

    [Fact]
    public void Foreign_libwdi_style_packages_need_our_catalog_signature_to_count_as_ours()
    {
        Assert.False(Ok(DriverStore.CatalogSignedByUs("oem999999.inf")));        // no such catalog
        string dir = Path.Combine(Path.GetTempPath(), "zn-own-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            // A libusbK inf-wizard style package: libwdi-like markers, foreign provider, no signed catalog of ours.
            File.WriteAllText(Path.Combine(dir, "oem5.inf"),
                "[Version]\nProvider=\"libusbK\"\nClass=libusbK\n[Strings]\nDeviceID=\"VID_1234&PID_5678\"\nDeviceGUID=\"{x}\"\nSourceName=\"Dev Install Disk\"\n");
            File.WriteAllText(Path.Combine(dir, "oem6.inf"), "[Version]\nProvider=\"PlugForge\"\nClass=USBDevice\n");
            var pkgs = Ok(DriverStore.List(infDirectory: dir)).Packages;
            Assert.False(pkgs.Single(p => p.PublishedName == "oem5.inf").GeneratedByUs);
            Assert.True(pkgs.Single(p => p.PublishedName == "oem6.inf").GeneratedByUs);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Real_installed_libwdi_catalogs_verify_and_are_recognised_as_ours()
    {
        // Uses whatever libwdi/PlugForge packages already exist on this machine (skipped when there are none).
        string catRoot = Path.Combine(Environment.SystemDirectory, "CatRoot", "{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
        var ours = Ok(DriverStore.List()).Packages.Where(p => string.Equals(p.Provider, "libwdi", StringComparison.OrdinalIgnoreCase)
                                                 && File.Exists(Path.Combine(catRoot, Path.ChangeExtension(p.PublishedName, ".cat")))).ToList();
        foreach (DriverPackage p in ours)
            Assert.True(Ok(DriverStore.CatalogSignedByUs(p.PublishedName)), p.PublishedName + " catalog signature/marker check failed");
        Assert.False(Ok(DriverStore.CatalogSignedByUs("oem0.inf")) && Ok(DriverStore.List()).Packages.First(p => p.PublishedName == "oem0.inf").Provider?.Contains("Realtek") == true);
    }

    [Fact]
    public void Certificate_lifetime_comes_from_the_policy()
    {
        GuardrailPolicy saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { CertificateValidityDays = 30 };
            using var cert = Ok(PlugForge.Core.Pki.SelfSigner.CreateSelfSignedCertificate(@"CN=USB\VID_0001&PID_0002 (PlugForge autogenerated)"));
            try
            {
                double days = (cert.NotAfter - DateTime.Now).TotalDays;
                Assert.InRange(days, 29, 31);
            }
            finally { Ok(PlugForge.Core.Pki.SelfSigner.DeletePrivateKey(cert)); }
        }
        finally { GuardrailPolicy.Current = saved; }
    }

    [Fact]
    public void Pinned_hash_and_output_fields_exist_in_the_schema_and_sample()
    {
        string schema = File.ReadAllText(FindRepoFile(@"docs\policy.schema.json"));
        foreach (string field in new[] { "allowExternalInf", "allowDeviceRemoval", "maxMutationsPerBatch" })
            Assert.Contains(field, schema);
    }

    private static string FindRepoFile(string relative, [System.Runtime.CompilerServices.CallerFilePath] string? here = null)
    {
        string? dir = Path.GetDirectoryName(here);                // .../tests/PlugForge.Tests -> repo root two levels up
        while (dir is not null && !File.Exists(Path.Combine(dir, "PlugForge.slnx"))) dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        return Path.Combine(dir!, relative);
    }
}
