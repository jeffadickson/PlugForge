using PlugForge.Core;

namespace PlugForge.Tests;

public class HardeningTests
{
    [Fact]
    public void Stock_windows_binaries_are_trusted_despite_ordinary_root_acls()
    {
        // C:\ lets Authenticated Users create folders; that must not make everything below it untrusted.
        Assert.True(Security.IsTrustedFile(Path.Combine(Environment.SystemDirectory, "cmd.exe")));
    }

    [Fact]
    public void User_writable_files_are_not_trusted()
    {
        string f = Path.Combine(Path.GetTempPath(), "zn-trust-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(f, "{}");
        try { Assert.False(Security.IsTrustedFile(f)); }
        finally { File.Delete(f); }
    }

    [Theory]
    [InlineData(@"\\?\C:\Windows\System32\x")]
    [InlineData(@"\\?\UNC\server\share\x")]
    [InlineData(@"\\.\C:\x")]
    [InlineData(@"\\server\share\x")]
    [InlineData(@"C:\temp\file.txt:stream")]
    public void Device_unc_and_stream_paths_are_rejected(string path)
    {
        Assert.Throws<WdiException>(() => Security.ValidateOutputDirectory(path));
        Assert.Throws<WdiException>(() => Security.ValidateInputPath(path, "x"));
    }

    [Fact]
    public void Short_names_and_dot_segments_cannot_dodge_the_protected_roots()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.Throws<WdiException>(() => Security.ValidateOutputDirectory(windows.ToUpperInvariant() + @"\.\Temp\.."));
        Assert.Throws<WdiException>(() => Security.ValidateOutputDirectory(@"C:\PROGRA~1\x"));
        Assert.Throws<WdiException>(() => Security.ValidateOutputDirectory(@"C:\PROGRA~1\PlugForge"));
    }

    [Fact]
    public void Staging_directory_is_admin_only_when_elevated()
    {
        if (!SystemInfo.IsElevated()) return;           // creating it needs elevation
        string dir = Security.CreateAdminStagingDirectory();
        try { Assert.True(Security.IsAdminOnlyWritable(dir)); }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Pinned_pack_hashes_reject_unpinned_binaries()
    {
        string native = SystemInfo.NativeArchFolder();
        if (native is "arm64") return;
        string root = Path.Combine(Path.GetTempPath(), "zn-pin-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(root, "pack", native));
        foreach (string f in DriverPackager.RequiredPackFiles(DriverType.LibUsb0, native))
            File.WriteAllText(Path.Combine(root, "pack", native, f), "x");
        GuardrailPolicy saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { PinnedPackHashes = ["00" + new string('a', 62)] };
            var device = new UsbDevice { Vid = 1, Pid = 2, Description = "Board" };
            var ex = Assert.Throws<WdiException>(() => DriverPackager.Prepare(device, Path.Combine(root, "out"), "p.inf",
                new PrepareOptions { DriverType = DriverType.LibUsb0, DisableCat = true, DriverPackDirectory = Path.Combine(root, "pack") }));
            Assert.Equal(WdiError.PolicyDenied, ex.Error);
            Assert.Contains("not pinned", ex.Message);

            // Pin the real hash of the single content ("x") and it passes.
            string hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData("x"u8.ToArray())).ToLowerInvariant();
            GuardrailPolicy.Current = GuardrailPolicy.Default with { PinnedPackHashes = [hash] };
            var ok = DriverPackager.Prepare(device, Path.Combine(root, "out2"), "p.inf",
                new PrepareOptions { DriverType = DriverType.LibUsb0, DisableCat = true, DriverPackDirectory = Path.Combine(root, "pack") });
            Assert.True(File.Exists(ok.InfPath));
        }
        finally
        {
            GuardrailPolicy.Current = saved;
            Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Agents_cannot_pass_driver_packs()
    {
        string output = JsonCommands.Run("""{"command":"install","vid":"1209","pid":"0001","driver":"libusbk","driverPack":"C:\\p","dryRun":true}""", requireConfirm: true);
        Assert.Contains("not available to agents", output);
    }

    [Fact]
    public void Install_for_an_absent_device_has_no_shared_id_problem()
    {
        var r = PlugForgeOperations.Install(new DriverRequest { Vid = 0xFFFE, Pid = 0x0001, Driver = "winusb", DryRun = true }, InstallMode.Install);
        Assert.True(r.Success);
    }

    [Fact]
    public void Task_definition_for_system_mode_grants_only_listed_users_run_rights()
    {
        string xml = ElevatedRunner.BuildTaskXml(["S-1-5-21-1-2-3-1001"], @"C:\Program Files\PlugForge\plugforge.exe", @"CORP\alice", system: true);
        Assert.Contains("S-1-5-18", xml);
        Assert.Contains("ServiceAccount", xml);
        Assert.Contains("(A;;FRFX;;;S-1-5-21-1-2-3-1001)", xml);
        Assert.Contains("D:(A;;FA;;;BA)(A;;FA;;;SY)", xml);
        Assert.DoesNotContain("(A;;FRFX;;;AU)", xml);
        string userMode = ElevatedRunner.BuildTaskXml(["S-1-5-21-9"], @"C:\x\plugforge.exe", "me", system: false);
        Assert.Contains("InteractiveToken", userMode);
        Assert.DoesNotContain("S-1-5-18", userMode);
    }

    [Fact]
    public void Hardware_id_matching_ignores_revision_suffixes()
    {
        Assert.True(DriverStore.MatchesHardwareId(["VID_1209&PID_0001&REV_0100"], "VID_1209&PID_0001"));
        Assert.True(DriverStore.MatchesHardwareId(["VID_1209&PID_0001"], "VID_1209&PID_0001&REV_0200"));
        Assert.False(DriverStore.MatchesHardwareId(["VID_1209&PID_0002"], "VID_1209&PID_0001"));
        Assert.False(DriverStore.MatchesHardwareId(["VID_1209&PID_0001&MI_00"], "VID_1209&PID_0001"));
    }

    [Fact]
    public void Pack_verify_fails_for_an_incomplete_pack_and_audit_verify_for_a_missing_file()
    {
        string dir = Path.Combine(Path.GetTempPath(), "zn-pv-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "readme.txt"), "not a pack");
            var r = PlugForgeOperations.VerifyPack(dir);
            Assert.False(r.Success);
            Assert.Equal(WdiError.NotFound, r.Error);
        }
        finally { Directory.Delete(dir, true); }
        Assert.Equal(WdiError.NotFound, PlugForgeOperations.AuditVerify(@"C:\definitely\not\here\audit.jsonl").Error);
    }

    [Fact]
    public void Json_shapes_strip_rendering_duplicates()
    {
        var tree = OperationResult.Ok("1 root(s)", new { text = "ascii", tree = new[] { 1 } });
        Assert.DoesNotContain("ascii", System.Text.Json.JsonSerializer.Serialize(tree.JsonData));
        var export = OperationResult.Ok("1", new { format = "json", text = (string?)null, devices = new[] { 1, 2 } });
        Assert.Equal("[1,2]", System.Text.Json.JsonSerializer.Serialize(export.JsonData));
    }
}
