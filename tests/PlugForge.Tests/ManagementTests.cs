using PlugForge.Core;
using PlugForge.Tui;

namespace PlugForge.Tests;

public class ManagementTests
{
    [Fact]
    public void Published_name_validation_blocks_injection()
    {
        Assert.True(DriverStore.IsValidPublishedName("oem42.inf"));
        Assert.True(DriverStore.IsValidPublishedName("OEM0.INF"));
        Assert.False(DriverStore.IsValidPublishedName("oem42.inf /force"));
        Assert.False(DriverStore.IsValidPublishedName(@"..\oem1.inf"));
        Assert.False(DriverStore.IsValidPublishedName("input.inf"));
        var bad = PlugForgeOperations.RemoveDriverPackage("oem1.inf /uninstall", true, true, dryRun: true);
        Assert.Equal(WdiError.InvalidParam, bad.Error);
    }

    [Fact]
    public void Inf_parser_resolves_strings_and_handles_comments()
    {
        string text = "; hdr\r\n[Version]\r\nSignature=\"$Windows NT$\"\r\nProvider=%Mfg% ; trailing\r\nClass=USBDevice\r\nDriverVer=10/29/2026, 10.0.26100.9818\r\nCatalogFile=a.cat\r\n[Strings]\r\nMfg=\"libwdi\"\r\n";
        var info = DriverStore.ParseInf(text);
        Assert.Equal("libwdi", info.Provider);
        Assert.Equal("USBDevice", info.ClassName);
        Assert.Equal("10/29/2026", info.Date);
        Assert.Equal("10.0.26100.9818", info.Version);
        Assert.Equal("a.cat", info.Catalog);
    }

    [Fact]
    public void Store_listing_reads_published_infs_from_a_directory()
    {
        string dir = Path.Combine(Path.GetTempPath(), "zn-inf-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "oem7.inf"), "[Version]\nProvider=\"PlugForge\"\nClass=USBDevice\nDriverVer=01/02/2026,1.2.3.4\n");
            File.WriteAllText(Path.Combine(dir, "oem8.inf"), "[Version]\nProvider=\"Contoso\"\nClass=Net\n");
            File.WriteAllText(Path.Combine(dir, "notoem.inf"), "[Version]\nProvider=\"x\"\n");
            var devices = new[] { new UsbDevice { Vid = 1, Pid = 2, Description = "Dev", DriverInfPath = "oem7.inf" } };
            var all = Ok(DriverStore.List(devices: devices, infDirectory: dir)).Packages;
            Assert.Equal(["oem7.inf", "oem8.inf"], all.Select(p => p.PublishedName));
            Assert.Single(all[0].Devices);
            Assert.Single(Ok(DriverStore.List("net", infDirectory: dir)).Packages);
            Assert.True(DriverStore.IsOwnProvider(all[0].Provider));
            Assert.False(DriverStore.IsOwnProvider(all[1].Provider));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Policy_protects_vendor_packages_and_device_control()
    {
        var own = new DriverPackage("oem1.inf", "libwdi", "USBDevice", null, null, null, []) { GeneratedByUs = true };
        var vendor = own with { Provider = "Contoso", GeneratedByUs = false };
        Assert.True(GuardrailPolicy.Default.EvaluatePackageRemoval(own).Allowed);
        Assert.False(GuardrailPolicy.Default.EvaluatePackageRemoval(vendor).Allowed);
        Assert.True((GuardrailPolicy.Default with { AllowRemoveAnyDriverPackage = true }).EvaluatePackageRemoval(vendor).Allowed);
        Assert.False((GuardrailPolicy.Default with { AllowDriverPackageRemoval = false }).EvaluatePackageRemoval(own).Allowed);

        var dev = new UsbDevice { Vid = 1, Pid = 2, Description = "Board", Driver = "WinUSB" };
        Assert.True(GuardrailPolicy.Default.EvaluateDeviceControl(dev, "disable").Allowed);
        Assert.False(GuardrailPolicy.Default.EvaluateDeviceControl(dev, "remove").Allowed);
        Assert.False(GuardrailPolicy.Default.EvaluateDeviceControl(dev with { Driver = "HidUsb" }, "disable").Allowed);
        Assert.False((GuardrailPolicy.Default with { AllowDeviceControl = false }).EvaluateDeviceControl(dev, "restart").Allowed);
        Assert.True((GuardrailPolicy.Default with { AllowDeviceRemoval = true }).EvaluateDeviceControl(dev, "remove").Allowed);
    }

    [Fact]
    public void Tree_nests_children_and_roots_orphans()
    {
        DeviceView V(string id, string desc, string drv) => new("0000:0000", "0000", "0000", false, null, desc, drv, null, id, null, null, false);
        var tree = UsbTree.Build(
        [
            (V("HUB", "Hub", "usbhub3"), "ROOT"),
            (V("A", "Board A", "WinUSB"), "HUB"),
            (V("B", "Board B", "libusbK"), "HUB"),
            (V("C", "Dock", "usbccgp"), "HUB"),
            (V("C1", "Dock iface", "FTDIBUS"), "C"),
        ]);
        Assert.Single(tree);
        Assert.Equal(3, tree[0].Children.Count);
        string text = UsbTree.Render(tree);
        Assert.Contains("├─ ", text);
        Assert.Contains("└─ ", text);
        Assert.Contains("Dock iface", text);
    }

    [Fact]
    public void Csv_export_quotes_and_defuses_formulas()
    {
        Assert.Equal("\"a,b\"", UsbTree.Csv("a,b"));
        Assert.Equal("\"say \"\"hi\"\"\"", UsbTree.Csv("say \"hi\""));
        Assert.Equal("'=CMD()", UsbTree.Csv("=CMD()"));
        Assert.Equal("", UsbTree.Csv(null));
        var csv = UsbTree.ExportCsv([new DeviceView("1:2", "0001", "0002", false, null, "=evil", "WinUSB", null, "id", "hw", "V", false)]);
        Assert.Contains("'=evil", csv);
    }

    [Fact]
    public void Wcid_is_detected_from_the_compatible_id()
    {
        Assert.Equal("WINUSB", DeviceView.WcidOf(@"USB\MS_COMP_WINUSB"));
        Assert.Equal("LIBUSBK", DeviceView.WcidOf(@"usb\ms_comp_LIBUSBK"));
        Assert.Null(DeviceView.WcidOf(@"USB\Class_FF&SubClass_00"));
        Assert.Null(DeviceView.WcidOf(null));
    }

    [Fact]
    public void Preset_and_ini_files_parse_like_zadig()
    {
        var preset = Ok(IniFiles.ParsePreset("# c\n[device]\n  Description = \"Sample Device\"\n  VID = 0xABCD\n  PID = 0x1234\n  MI = 0x01\n  GUID = \"{11111111-2222-3333-4444-555555555555}\"\n"));
        Assert.Equal("Sample Device", preset.Description);
        Assert.Equal((ushort)0xABCD, preset.Vid);
        Assert.Equal((ushort)0x1234, preset.Pid);
        Assert.Equal((byte)1, preset.Mi);
        Assert.Equal("{11111111-2222-3333-4444-555555555555}", preset.Guid);

        var ini = IniFiles.ParseIni("[general]\nadvanced_mode = true\nlog_level = 0\n[device]\nlist_all = true\ninclude_hubs = true\n[driver]\ndefault_driver = 2\ndefault_dir = \"C:\\\\usb_driver\"\n");
        Assert.True(ini.AdvancedMode);
        Assert.True(ini.ListAll);
        Assert.Equal("libusbk", ini.DefaultDriverName);
        Assert.Equal(@"C:\usb_driver", ini.DefaultDir);
        Assert.Equal(0, ini.LogLevel);
    }

    [Fact]
    public void Preset_supplies_missing_device_fields_to_the_inf_wizard()
    {
        string dir = Path.Combine(Path.GetTempPath(), "zn-preset-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string preset = Path.Combine(dir, "p.cfg");
            File.WriteAllText(preset, "[device]\nDescription = \"Preset Board\"\nVID = 0xFFFD\nPID = 0x0042\nMI = 0x02\n");
            var r = PlugForgeOperations.Inf(new DriverRequest { Preset = preset, Out = Path.Combine(dir, "out"), Driver = "winusb", HardwareId = "VID_FFFD&PID_0042&REV_0100&MI_02" });
            Assert.True(r.Success, r.Message);
            var pr = Assert.IsType<PrepareResult>(r.Data);
            Assert.Equal("VID_FFFD&PID_0042&REV_0100&MI_02", pr.HardwareId);
            Assert.Null(pr.CatPath);
            Assert.Contains("Preset Board", System.Text.Encoding.Unicode.GetString(File.ReadAllBytes(pr.InfPath)));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Update_check_parses_the_github_release()
    {
        string json = """{"tag_name":"v1.5.1","html_url":"https://x/y","published_at":"2024-06-13","body":"notes","assets":[{"name":"zadig-2.9.exe"}]}""";
        var r = Ok(UpdateCheck.Parse(json));
        Assert.Equal("2.9", r.LatestZadig);
        Assert.Equal("v1.5.1", r.LatestLibwdi);
        Assert.False(r.UpdateAvailable);
        Assert.True(Ok(UpdateCheck.Parse(json.Replace("2.9", "3.0"))).UpdateAvailable);
        Assert.True(UpdateCheck.IsNewer("2.10", "2.9"));
        Assert.False(UpdateCheck.IsNewer("2.9", "2.9"));
    }

    [Fact]
    public void Export_validates_format_and_json_runner_gates_new_mutations()
    {
        Assert.Equal(WdiError.InvalidParam, PlugForgeOperations.Export("xml", null).Error);
        foreach (string cmd in new[] { "restore", "enable", "disable", "restart", "remove-device" })
        {
            string output = JsonCommands.Run($$"""{"command":"{{cmd}}","vid":"FFFE","pid":"FFFE"}""", requireConfirm: true);
            Assert.Contains("Not executed", output);
        }
        Assert.Contains("Not executed", JsonCommands.Run("""{"command":"driver-remove","name":"oem1.inf"}""", requireConfirm: true));
        // two different mutations in one batch exceed the default limit
        string batch = JsonCommands.Run("""[{"command":"disable","vid":"FFFE","pid":"1"},{"command":"enable","vid":"FFFE","pid":"2"}]""", requireConfirm: false);
        Assert.Contains("PolicyDenied", batch);
    }

    [Fact]
    public void Restore_and_control_need_a_connected_device()
    {
        Assert.Equal(WdiError.NoDevice, PlugForgeOperations.Restore(new DriverRequest { Vid = 0xFFFE, Pid = 0xFFFE }, dryRun: true).Error);
        Assert.Equal(WdiError.NoDevice, PlugForgeOperations.DeviceControl("disable", new DriverRequest { Vid = 0xFFFE, Pid = 0xFFFE }, dryRun: true).Error);
        Assert.Equal(WdiError.InvalidParam, PlugForgeOperations.DeviceControl("explode", new DriverRequest { Vid = 1, Pid = 1 }, dryRun: true).Error);
    }
}

public class TuiManagementTests
{
    [Fact]
    public void Restore_and_disable_keys_confirm_then_call_backend_and_tree_toggles()
    {
        var backend = new Backend();
        var s = new PlugForgeSession(backend, () => (100, 34), background: a => a());
        s.Refresh();
        s.Handle(new(Lacquer.Interactive.InteractiveKey.Down));                    // the device that has a driver
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('u'));
        Assert.Contains("[Y]es", Lacquer.TerminalText.StripControls(s.Render(Lacquer.RenderOptions.Plain)));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('y'));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('b'));
        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('y'));
        Assert.Equal([@"restore:USB\VID_0403&PID_6010&MI_00\2", @"disable:USB\VID_0403&PID_6010&MI_00\2"], backend.Calls);

        s.Handle(Lacquer.Interactive.KeyStroke.FromCharacter('t'));
        Assert.Contains("Test Board", Lacquer.TerminalText.StripControls(s.Render(Lacquer.RenderOptions.Plain)));
    }

    private sealed class Backend : ITuiBackend
    {
        public bool Elevated => true;
        public bool RunnerInstalled => false;
        public List<string> Calls { get; } = [];

        public OperationResult List(bool all) => OperationResult.Ok("ok", (IReadOnlyList<DeviceView>)
        [
            new("1209:0001", "1209", "0001", false, null, "Test Board", null, null, @"USB\VID_1209&PID_0001\1", "x", "pid.codes", true),
            new("0403:6010/00", "0403", "6010", true, 0, "JTAG Debugger (Interface 0)", "WinUSB", "6.1", @"USB\VID_0403&PID_6010&MI_00\2", "x", "FTDI", false),
        ]);

        public OperationResult Install(InstallMode mode, DriverRequest r) => OperationResult.Ok("ok");
        public OperationResult Extract(DriverRequest r) => OperationResult.Ok("ok");
        public OperationResult Restore(DriverRequest r) { Calls.Add("restore:" + r.DeviceId); return OperationResult.Ok("restored"); }
        public OperationResult Control(string action, DriverRequest r) { Calls.Add(action + ":" + r.DeviceId); return OperationResult.Ok("done"); }
        public OperationResult Tree() => OperationResult.Ok("Hub\n└─ 1209:0001 Test Board");
        public GuardrailPolicy.Decision Check(UsbDevice device, DriverType driver) => GuardrailPolicy.Decision.Allow;
    }
}
