using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CsCheck;
using PlugForge.Core;
using PlugForge.Core.Pki;
using PlugForge.Mcp;
using PlugForge.Tui;

namespace PlugForge.Tests;

public class UsbIdsTests
{
    [Theory]
    [InlineData(@"USB\VID_045E&PID_0289\5&2ab6", 0x045E, 0x0289, false, 0, true)]
    [InlineData(@"USB\VID_0403&PID_6010&MI_01\7&2FEB2BE7&0&0001", 0x0403, 0x6010, true, 1, true)]
    [InlineData(@"USB\ROOT_HUB30\4&abc&0&0", 0, 0, false, 0, false)]
    [InlineData(@"usb\vid_1209&pid_0001", 0x1209, 0x0001, false, 0, true)]
    public void Parse_extracts_ids(string id, int vid, int pid, bool composite, int mi, bool hasVid)
    {
        UsbIds.Parse(id, out ushort v, out ushort p, out bool c, out byte m, out bool h);
        Assert.Equal((ushort)vid, v);
        Assert.Equal((ushort)pid, p);
        Assert.Equal(composite, c);
        Assert.Equal((byte)mi, m);
        Assert.Equal(hasVid, h);
    }

    [Fact]
    public void Format_then_parse_roundtrips()
    {
        Gen.Select(Gen.UShort, Gen.UShort, Gen.Byte, Gen.Bool).Sample(t =>
        {
            (ushort vid, ushort pid, byte mi, bool composite) = t;
            string id = @"USB\" + UsbIds.FormatHardwareId(vid, pid, composite, mi) + @"\serial";
            UsbIds.Parse(id, out ushort v, out ushort p, out bool c, out byte m, out bool h);
            return v == vid && p == pid && c == composite && (!composite || m == mi) && h;
        });
    }

    [Fact]
    public void DriverVersion_packs_four_words()
    {
        Assert.Equal(0UL, DeviceEnumerator.ParseDriverVersion(null));
        Assert.Equal((10UL << 48) | (0UL << 32) | (26100UL << 16) | 9818UL, DeviceEnumerator.ParseDriverVersion("10.0.26100.9818"));
        var d = new UsbDevice { DriverVersion = DeviceEnumerator.ParseDriverVersion("2.12.36.20") };
        Assert.Equal("2.12.36.20", d.DriverVersionString);
    }
}

public class VendorTests
{
    [Fact]
    public void Table_is_loaded_and_resolves()
    {
        Assert.Equal(3423, VendorDatabase.Count);
        Assert.Equal("Microsoft Corp.", VendorDatabase.GetVendorName(0x045E));
        Assert.Null(VendorDatabase.GetVendorName(0xFFFD));
    }

    [Fact]
    public void Android_devices_are_recognised()
    {
        Assert.True(AndroidDevices.IsAndroidDevice(0x0451, 0xD022));
        Assert.False(AndroidDevices.IsAndroidDevice(0x045E, 0x0289));
    }
}

public class InfGeneratorTests
{
    [Fact]
    public void Expand_replaces_known_tokens_and_keeps_unknown()
    {
        var map = new Dictionary<string, string> { ["A"] = "x", ["B_1"] = "yy" };
        Assert.Equal("x-yy-#UNKNOWN#-# not a token #", InfGenerator.Expand("#A#-#B_1#-#UNKNOWN#-# not a token #", map));
    }

    [Fact]
    public void Cat_list_ignores_comments_and_blank_lines()
    {
        var names = InfGenerator.ParseCatList("# comment\r\n\r\n  libusb0.sys  \nlibusb0.dll\n#x\n");
        Assert.Equal(["libusb0.sys", "libusb0.dll"], names);
    }

    [Fact]
    public void All_templates_expand_without_leftover_tokens()
    {
        foreach (DriverType type in new[] { DriverType.WinUsb, DriverType.LibUsb0, DriverType.LibUsbK, DriverType.Cdc })
        {
            var entities = InfGenerator.BuildEntities("a.inf", "a.cat", "Dev", "VID_1234&PID_5678", "{11111111-2222-3333-4444-555555555555}",
                "Vendor", new DateTime(2026, 1, 2), new Version(1, 2, 3, 4), true, true);
            string inf = InfGenerator.Expand(Ok(InfGenerator.LoadTemplate(InfGenerator.InfTemplates[type])), entities);
            Assert.DoesNotContain("#DEVICE_", inf);
            Assert.DoesNotContain("#CAT_FILENAME#", inf);
            Assert.DoesNotContain("#DRIVER_", inf);
            Assert.DoesNotContain("#KMDF_VERSION#", inf);
            Assert.Contains("VID_1234&PID_5678", inf);
            InfGenerator.ParseCatList(InfGenerator.Expand(Ok(InfGenerator.LoadTemplate(InfGenerator.CatTemplates[type])), entities));
        }
    }
}

public class InstallerErrorMappingTests
{
    [Theory]
    [InlineData(5u, WdiError.NeedsAdmin)]
    [InlineData(2u, WdiError.NotFound)]
    [InlineData(87u, WdiError.InvalidParam)]
    [InlineData(0xE000020Bu, WdiError.Success)]      // ERROR_NO_SUCH_DEVINST
    [InlineData(0xE000022Fu, WdiError.Unsigned)]     // ERROR_NO_CATALOG_FOR_OEM_INF
    [InlineData(0xE0000304u, WdiError.CatMissing)]
    [InlineData(0xE0000246u, WdiError.PendingInstallation)]
    [InlineData(0x12345678u, WdiError.Other)]
    public void MapError_matches_libwdi(uint code, WdiError expected) =>
        Assert.Equal(expected, DriverInstaller.MapError(code, "x.inf").Error);
}

public class PackagerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "PlugForgeTests", Guid.NewGuid().ToString("N"));

    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    private static UsbDevice Device(string desc = "Test Device") =>
        new() { Vid = 0x045E, Pid = 0x0289, Description = desc };

    // DisableCat keeps these tests from ever creating certificates or touching machine certificate stores,
    // even when the test run happens to be elevated.
    [Fact]
    public void WinUsb_inf_is_utf16_with_bom_and_escapes_quotes()
    {
        PrepareResult r = Ok(DriverPackager.Prepare(Device("Say \"hi\" Ctrl"), _dir, "t.inf",
            new PrepareOptions { DriverType = DriverType.WinUsb, DisableCat = true, DeviceGuid = "{11111111-2222-3333-4444-555555555555}" }));
        byte[] bytes = File.ReadAllBytes(r.InfPath);
        Assert.Equal(0xFF, bytes[0]);
        Assert.Equal(0xFE, bytes[1]);
        string text = Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        Assert.Contains("DeviceName = \"Say \"\"hi\"\" Ctrl\"", text);
        Assert.Contains("DeviceID   = \"VID_045E&PID_0289\"", text);
        Assert.Contains("{11111111-2222-3333-4444-555555555555}", text);
        Assert.Contains("VendorName = \"Microsoft Corp.\"", text);
        Assert.Contains("AddReg = AddDeviceInterfaceGUID", text);
        Assert.Contains("CatalogFile = t.cat", text);
        Assert.Null(r.CatPath);
    }

    [Fact]
    public void Wcid_uses_compatible_id_and_no_interface_guid()
    {
        PrepareResult r = Ok(DriverPackager.Prepare(Device(), _dir, "w.inf",
            new PrepareOptions { DriverType = DriverType.WinUsb, UseWcidDriver = true, DisableCat = true }));
        string text = Encoding.Unicode.GetString(File.ReadAllBytes(r.InfPath));
        Assert.Contains("MS_COMP_WINUSB", text);
        Assert.Contains("AddReg = NoDeviceInterfaceGUID", text);
    }

    [Fact]
    public void Composite_device_includes_mi()
    {
        PrepareResult r = Ok(DriverPackager.Prepare(Device() with { IsComposite = true, Mi = 2 }, _dir, "c.inf",
            new PrepareOptions { DriverType = DriverType.Cdc, DisableCat = true }));
        Assert.Equal("VID_045E&PID_0289&MI_02", r.HardwareId);
    }

    [Fact]
    public void Android_device_gets_google_guid()
    {
        PrepareResult r = Ok(DriverPackager.Prepare(Device() with { Vid = 0x0451, Pid = 0xD022 }, _dir, "a.inf",
            new PrepareOptions { DriverType = DriverType.WinUsb, DisableCat = true }));
        Assert.Equal(AndroidDevices.InterfaceGuid, r.InterfaceGuid);
    }

    [Fact]
    public void LibUsbK_without_pack_fails_clearly()
    {
        var ex = Fails(DriverPackager.Prepare(Device(), _dir, "k.inf",
            new PrepareOptions { DriverType = DriverType.LibUsbK, DisableCat = true }));
        Assert.Equal(WdiError.NotFound, ex.Error);
    }

    [Fact]
    public void LibUsb0_with_pack_copies_binaries_and_adds_libusbk_dlls()
    {
        string pack = Path.Combine(_dir, "pack");
        string native = SystemInfo.NativeArchFolder();
        foreach (string arch in new[] { "x86", "amd64", "arm64" })
        {
            Directory.CreateDirectory(Path.Combine(pack, arch));
            foreach (string f in DriverPackager.RequiredPackFiles(DriverType.LibUsb0, arch).Append("libusbK.dll"))
                File.WriteAllText(Path.Combine(pack, arch, f), "x");
        }
        PrepareResult r = Ok(DriverPackager.Prepare(Device(), Path.Combine(_dir, "out"), "l.inf",
            new PrepareOptions { DriverType = DriverType.LibUsb0, DisableCat = true, DriverPackDirectory = pack }));
        Assert.Contains(Path.Combine(native, "libusb0.sys"), r.Files);
        string text = Encoding.Unicode.GetString(File.ReadAllBytes(r.InfPath));
        Assert.Contains("libusbk.dll", text);
    }

    [Fact]
    public void Bad_inf_name_is_rejected()
    {
        var ex = Fails(DriverPackager.Prepare(Device(), _dir, "nope.txt"));
        Assert.Equal(WdiError.InvalidParam, ex.Error);
    }
}

/// <summary>Native catalog + signing paths. These never touch the Root / TrustedPublisher stores.</summary>
public class PkiTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "PlugForgeTests", Guid.NewGuid().ToString("N"));

    public PkiTests() => Directory.CreateDirectory(_dir);

    public void Dispose() { try { Directory.Delete(_dir, true); } catch (IOException) { } }

    [Fact]
    public void Catalog_is_created_with_hashes_for_listed_files()
    {
        File.WriteAllText(Path.Combine(_dir, "t.inf"), "[Version]\r\nSignature=\"$Windows NT$\"\r\n");
        File.Copy(Path.Combine(Environment.SystemDirectory, "winusb.dll"), Path.Combine(_dir, "mydrv.dll"));
        string cat = Path.Combine(_dir, "t.cat");

        CatalogContents made = Ok(CatalogBuilder.Create(cat, @"USB\VID_1234&PID_5678", _dir, ["t.inf", "mydrv.dll", "missing.sys"]));

        Assert.Equal(2, made.Hashed);
        Assert.Empty(made.Skipped);            // a listed file the package does not have is normal (the list covers every architecture)
        byte[] bytes = File.ReadAllBytes(cat);
        Assert.True(bytes.Length > 100);
        Assert.Equal(0x30, bytes[0]);    // DER SEQUENCE
        Assert.True(bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes("vid_1234&pid_5678")) >= 0, "HWID1 attribute missing");
    }

    [Fact]
    public void Hash_is_sha1_authenticode_for_pe_files()
    {
        byte[] h = Ok(CatalogBuilder.CalcHash(Path.Combine(Environment.SystemDirectory, "winusb.dll")));
        Assert.Equal(20, h.Length);
    }

    [Fact]
    public void Self_signed_cert_signs_a_catalog()
    {
        File.WriteAllText(Path.Combine(_dir, "s.inf"), "[Version]\r\nSignature=\"$Windows NT$\"\r\n");
        string cat = Path.Combine(_dir, "s.cat");
        Ok(CatalogBuilder.Create(cat, @"USB\VID_1234&PID_5678", _dir, ["s.inf"]));
        byte[] before = File.ReadAllBytes(cat);

        Ok(SelfSigner.SelfSignFile(cat, @"CN=USB\VID_1234&PID_5678 (PlugForge autogenerated)", installInStores: false));

        byte[] after = File.ReadAllBytes(cat);
        Assert.True(after.Length > before.Length, "signing should add a PKCS#7 signature");
        // The signer certificate is embedded in the signed catalog.
        using var signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(cat));
        Assert.Equal(@"CN=USB\VID_1234&PID_5678 (PlugForge autogenerated)", signer.Subject);
    }

    [Fact]
    public void Certificate_has_code_signing_eku_and_extensions()
    {
        using X509Certificate2 cert = Ok(SelfSigner.CreateSelfSignedCertificate(@"CN=USB\VID_0001&PID_0002 (PlugForge autogenerated)"));
        try
        {
            Assert.True(cert.HasPrivateKey);
            var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().Single();
            Assert.True(eku.Critical);
            Assert.Contains(eku.EnhancedKeyUsages.Cast<Oid>(), o => o.Value == "1.3.6.1.5.5.7.3.3");
            Assert.Contains(cert.Extensions, e => e.Oid?.Value == "2.5.29.17");
            Assert.Contains(cert.Extensions, e => e.Oid?.Value == "2.5.29.32");
            Assert.Equal(4096, cert.GetRSAPublicKey()!.KeySize);
        }
        finally
        {
            Ok(SelfSigner.DeletePrivateKey(cert));
        }
    }
}

public class McpToolTests
{
    [Fact]
    public void Driver_names_parse() =>
        Assert.Equal(DriverType.LibUsbK, Ok(PlugForgeOperations.ParseDriver(" LibUSBK ")));

    [Fact]
    public void Ids_parse_hex_with_or_without_prefix()
    {
        Assert.Equal(0x045E, Ok(UsbIds.ParseId("0x045e", "vid")));
        Assert.Equal(0x045E, Ok(UsbIds.ParseId("045E", "vid")));
        Fails(UsbIds.ParseId("xyz", "vid"));
    }

    [Fact]
    public void Install_without_confirm_is_a_dry_run_and_changes_nothing()
    {
        var tools = new PlugForgeTools(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
        var r = tools.InstallDriver(null!, "winusb", confirm: false, vid: "1209", pid: "0001");
        Assert.True(r.Success);
        Assert.StartsWith("[dry run]", r.Message);
    }

    [Fact]
    public void Json_runner_requires_confirm_for_changes_when_asked()
    {
        string output = JsonCommands.Run("""{"command":"install","vid":"1209","pid":"0001"}""", requireConfirm: true);
        Assert.Contains("Not executed", output);
        Assert.Contains("\"executed\": false", output);
    }
}

public class GuardrailTests
{
    private static UsbDevice Dev(string? driver, string desc = "Thing") => new() { Vid = 0x1234, Pid = 0x5678, Description = desc, Driver = driver };

    [Theory]
    [InlineData("HidUsb")]
    [InlineData("usbhub3")]
    [InlineData("USBSTOR")]
    [InlineData("usbccgp")]
    public void Protected_drivers_cannot_be_replaced(string service)
    {
        var d = GuardrailPolicy.Default.EvaluateInstall(Dev(service), DriverType.WinUsb, connected: true, selfSign: false, usesDriverPack: false);
        Assert.False(d.Allowed);
        Assert.Contains("protected", d.Reason);
    }

    [Fact]
    public void Ordinary_device_is_allowed_and_blocklists_apply()
    {
        Assert.True(GuardrailPolicy.Default.EvaluateInstall(Dev(null), DriverType.WinUsb, true, true, false).Allowed);
        var blocked = GuardrailPolicy.Default with { BlockedDevices = ["1234:*"] };
        Assert.False(blocked.EvaluateInstall(Dev(null), DriverType.WinUsb, true, false, false).Allowed);
        var onlyOthers = GuardrailPolicy.Default with { AllowedDevices = ["ABCD:0001"] };
        Assert.False(onlyOthers.EvaluateInstall(Dev(null), DriverType.WinUsb, true, false, false).Allowed);
    }

    [Fact]
    public void Read_only_signing_driver_and_pack_rules()
    {
        Assert.False((GuardrailPolicy.Default with { ReadOnly = true }).EvaluateInstall(Dev(null), DriverType.WinUsb, true, false, false).Allowed);
        Assert.False((GuardrailPolicy.Default with { AllowSelfSigning = false }).EvaluateInstall(Dev(null), DriverType.WinUsb, true, true, false).Allowed);
        Assert.True((GuardrailPolicy.Default with { AllowSelfSigning = false }).EvaluateInstall(Dev(null), DriverType.WinUsb, true, false, false).Allowed);
        Assert.False((GuardrailPolicy.Default with { AllowedDrivers = ["winusb"] }).EvaluateInstall(Dev(null), DriverType.LibUsbK, true, false, false).Allowed);
        Assert.False((GuardrailPolicy.Default with { AllowDriverPacks = false }).EvaluateInstall(Dev(null), DriverType.LibUsb0, true, false, true).Allowed);
        Assert.False(GuardrailPolicy.Default.EvaluateInstall(Dev(null, "Hub (Composite Parent)"), DriverType.WinUsb, true, false, false).Allowed);
        Assert.False(GuardrailPolicy.Default.EvaluateTrustCertificate().Allowed);
    }

    [Fact]
    public void Invalid_policy_file_fails_closed()
    {
        string file = Path.Combine(Path.GetTempPath(), "zn-policy-" + Guid.NewGuid().ToString("N") + ".json");
        File.WriteAllText(file, "{ not json");
        try
        {
            var ex = Fails(GuardrailPolicy.Load(file));
            Assert.Equal(WdiError.PolicyDenied, ex.Error);
            File.WriteAllText(file, """{ "readOnly": true, "blockedDevices": ["1234:*"], "maxMutationsPerBatch": 2 } // comment""");
            var p = Ok(GuardrailPolicy.Load(file));
            Assert.True(p.ReadOnly);
            Assert.Equal(2, p.MaxMutationsPerBatch);
        }
        finally { File.Delete(file); }
    }

    [Fact]
    public void Batch_with_too_many_changes_is_refused_before_anything_runs()
    {
        string output = JsonCommands.Run(
            """[{"command":"install","vid":"1209","pid":"0001"},{"command":"install","vid":"1209","pid":"0002"}]""", requireConfirm: false);
        Assert.Contains("PolicyDenied", output);
        Assert.Contains("limit 1", output);
    }

    [Fact]
    public void Policy_denial_is_audited_and_previews_respect_policy()
    {
        string audit = Path.Combine(Path.GetTempPath(), "zn-audit-" + Guid.NewGuid().ToString("N") + ".jsonl");
        string? saved_audit = Environment.GetEnvironmentVariable("PLUGFORGE_AUDIT");
        Environment.SetEnvironmentVariable("PLUGFORGE_AUDIT", audit);
        GuardrailPolicy saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { BlockedDevices = ["1209:*"] };
            OperationResult r = PlugForgeOperations.Install(new DriverRequest { Vid = 0x1209, Pid = 1, Driver = "winusb", DryRun = true }, InstallMode.Install);
            Assert.Equal(WdiError.PolicyDenied, r.Error);
            Assert.Contains("denied", File.ReadAllText(audit));
        }
        finally
        {
            GuardrailPolicy.Current = saved;
            Environment.SetEnvironmentVariable("PLUGFORGE_AUDIT", saved_audit);
            File.Delete(audit);
        }
    }
}

public class OperationsTests
{
    [Fact]
    public void Replace_and_reinstall_need_a_connected_device()
    {
        var replace = PlugForgeOperations.Install(new DriverRequest { Vid = 0xFFFE, Pid = 0xFFFE, Driver = "winusb", DryRun = true }, InstallMode.Replace);
        Assert.Equal(WdiError.NoDevice, replace.Error);
        var reinstall = PlugForgeOperations.Install(new DriverRequest { Vid = 0xFFFE, Pid = 0xFFFE, DryRun = true }, InstallMode.Reinstall);
        Assert.Equal(WdiError.NoDevice, reinstall.Error);
    }

    [Theory]
    [InlineData("winusb", DriverType.WinUsb)]
    [InlineData("WinUSB", DriverType.WinUsb)]
    [InlineData("usbser", DriverType.Cdc)]
    [InlineData("libusbK", DriverType.LibUsbK)]
    public void Current_service_maps_back_to_a_driver(string service, DriverType expected) =>
        Assert.Equal(expected, PlugForgeOperations.TypeFromService(service));

    [Fact]
    public void Json_runner_handles_each_read_command_and_bad_input()
    {
        Assert.Contains("\"success\": true", JsonCommands.Run("""{"command":"vendor","vid":"045e"}""", false));
        Assert.Contains("Microsoft Corp.", JsonCommands.Run("""{"command":"vendor","vid":"045e"}""", false));
        Assert.Contains("\"command\": \"list\"", JsonCommands.Run("""{"command":"list","all":true}""", false));
        Assert.Contains("Unknown command", JsonCommands.Run("""{"command":"frobnicate"}""", false));
        Assert.Contains("Invalid JSON", JsonCommands.Run("{nope", false));
        Assert.Contains("Missing required argument", JsonCommands.Run("""{"command":"vendor"}""", false));
        string batch = JsonCommands.Run("""{"commands":[{"command":"nope"},{"command":"info"}],"stopOnError":true}""", false);
        Assert.DoesNotContain("\"command\": \"info\"", batch);
    }
}

public class TuiTests
{
    private sealed class FakeBackend : ITuiBackend
    {
        public bool Elevated => false;
        public bool RunnerInstalled => true;
        public List<string> Calls { get; } = [];

        public OperationResult List(bool all) => OperationResult.Ok("ok", (IReadOnlyList<DeviceView>)
        [
            new("1209:0001", "1209", "0001", false, null, "Test Board", null, null, @"USB\VID_1209&PID_0001\1", @"USB\VID_1209&PID_0001", "pid.codes", true),
            new("0403:6010/00", "0403", "6010", true, 0, "JTAG Debugger (Interface 0)", "WinUSB", "6.1.7600.16385", @"USB\VID_0403&PID_6010&MI_00\2", "x", "FTDI", false),
            new("046D:C52B", "046D", "C52B", false, null, "USB Receiver", "HidUsb", "10.0.1", @"USB\VID_046D&PID_C52B\3", "x", "Logitech", false),
        ]);

        public OperationResult Install(InstallMode mode, DriverRequest r)
        {
            Calls.Add($"{mode}:{r.DeviceId}:{r.Driver}");
            return OperationResult.Ok("Driver installed.");
        }

        public OperationResult Extract(DriverRequest r) { Calls.Add($"extract:{r.DeviceId}:{r.Out}"); return OperationResult.Ok("extracted"); }
        public OperationResult Restore(DriverRequest r) { Calls.Add($"restore:{r.DeviceId}"); return OperationResult.Ok("restored"); }
        public OperationResult Control(string action, DriverRequest r) { Calls.Add($"{action}:{r.DeviceId}"); return OperationResult.Ok(action + "d"); }
        public OperationResult Tree() => OperationResult.Ok("Hub (usbhub3)\n└─ 1209:0001 Test Board");
        public GuardrailPolicy.Decision Check(UsbDevice device, DriverType driver) => GuardrailPolicy.Default.EvaluateInstall(device, driver, true, false, false);
    }

    private static (PlugForgeSession Session, FakeBackend Backend) Make()
    {
        var backend = new FakeBackend();
        var session = new PlugForgeSession(backend, () => (100, 34), background: a => a());   // run background work inline
        session.Refresh();
        return (session, backend);
    }

    private static string Text(PlugForgeSession s) => Lacquer.TerminalText.StripControls(s.Render(Lacquer.RenderOptions.Plain));

    [Fact]
    public void Renders_devices_commands_and_policy_verdict()
    {
        var (s, _) = Make();
        string screen = Text(s);
        Assert.Contains("PlugForge", screen);
        Assert.Contains("Test Board", screen);
        Assert.Contains("JTAG Debugger (Interface 0)", screen);
        Assert.Contains("Install", screen);
        Assert.Contains("policy: allowed", screen);
        Assert.Contains("LOG", screen);
    }

    [Fact]
    public void Protected_device_shows_policy_denial_and_still_runs_through_backend_policy()
    {
        var (s, _) = Make();
        s.Handle(new(Lacquer.Interactive.InteractiveKey.Down));
        s.Handle(new(Lacquer.Interactive.InteractiveKey.Down));      // the HidUsb receiver
        Assert.Contains("policy: DENIED", Text(s));
    }

    [Fact]
    public void Install_needs_confirmation_then_calls_backend()
    {
        var (s, b) = Make();
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('i'));
        Assert.Contains("[Y]es", Text(s));
        Assert.Empty(b.Calls);
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('x'));   // any other key cancels
        Assert.Empty(b.Calls);
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('i'));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('y'));
        Assert.Equal([@"Install:USB\VID_1209&PID_0001\1:winusb"], b.Calls);
        Assert.Contains(s.LogEntries, e => e.Message == "Driver installed.");
    }

    [Fact]
    public void Driver_cycles_and_replace_requires_an_existing_driver()
    {
        var (s, b) = Make();
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('p'));          // driverless device: replace refused
        Assert.Contains("use Install", s.Status);
        s.Handle(new(Lacquer.Interactive.InteractiveKey.Down));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('d'));          // -> libusb-win32
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('p'));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('y'));
        Assert.Equal([@"Replace:USB\VID_0403&PID_6010&MI_00\2:libusb0"], b.Calls);
    }

    [Fact]
    public void Reinstall_keeps_the_current_driver_and_quit_completes()
    {
        var (s, b) = Make();
        s.Handle(new(Lacquer.Interactive.InteractiveKey.Down));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('n'));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('y'));
        Assert.Equal([@"Reinstall:USB\VID_0403&PID_6010&MI_00\2:"], b.Calls);
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('q'));
        Assert.True(s.IsCompleted);
    }

    [Fact]
    public void Extract_goes_to_a_documents_folder()
    {
        var (s, b) = Make();
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('e'));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('y'));
        Assert.Single(b.Calls);
        Assert.StartsWith("extract:", b.Calls[0]);
        Assert.Contains("1209_0001", b.Calls[0]);
    }

    [Fact]
    public void Elevated_runner_task_xml_is_well_formed_and_escaped()
    {
        string xml = ElevatedRunner.BuildTaskXml("S-1-5-21-1", @"C:\Tools & Co\plugforge.exe", @"PC\me<1>");
        var doc = System.Xml.Linq.XDocument.Parse(xml.Replace("encoding=\"UTF-16\"", "encoding=\"utf-8\""));
        System.Xml.Linq.XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        Assert.Equal("HighestAvailable", doc.Descendants(ns + "RunLevel").Single().Value);
        // The task starts cmd.exe only to scrub injectable environment variables, then runs the protected program.
        Assert.EndsWith("cmd.exe", doc.Descendants(ns + "Command").Single().Value, StringComparison.OrdinalIgnoreCase);
        string args = doc.Descendants(ns + "Arguments").Single().Value;
        Assert.Contains(@"""C:\Tools & Co\plugforge.exe"" elevated serve", args);
        Assert.Contains("set DOTNET_STARTUP_HOOKS=", args);
        Assert.Contains("set DOTNET_ROOT=", args);
        Assert.Contains("set PLUGFORGE_POLICY=", args);
        Assert.Contains("set DOTNET_EnableDiagnostics=0", args);
        Assert.Empty(doc.Descendants(ns + "Triggers").Single().Elements());
    }
}
