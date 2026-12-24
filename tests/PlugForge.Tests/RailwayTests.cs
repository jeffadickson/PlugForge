using System.Text.Json;
using System.Text.Json.Nodes;
using CsCheck;
using Microsoft.Extensions.Logging;
using PlugForge.Core;
using PlugForge.Tui;

namespace PlugForge.Tests;

/// <summary>Failures travel as values and are never hidden. Each test names a failure that used to be swallowed, or turned into a wrong answer.</summary>
public class RailwayTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("pf-rail-").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    private string Make(string name, string text)
    {
        string path = Path.Combine(_dir, name);
        File.WriteAllText(path, text);
        return path;
    }

    private static FileStream Lock(string path) => new(path, FileMode.Open, FileAccess.Read, FileShare.None);

    private sealed class ListLogger : ILogger
    {
        public List<(LogLevel Level, string Text)> Lines { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => Lines.Add((logLevel, formatter(state, exception)));
    }

    // ---- the boundary -----------------------------------------------------------------------------------------------------
    [Fact]
    public void Any_exception_becomes_a_failure_and_an_unplanned_one_keeps_its_type_name()
    {
        Assert.Equal(WdiError.NotFound, Fails(Attempt.Get(() => File.ReadAllText(Path.Combine(_dir, "no")))).Error);
        Assert.Equal(WdiError.Timeout, Fails(Attempt.Do(() => throw new OperationCanceledException())).Error);
        WdiFailure bug = Fails(Attempt.Do(() => throw new NullReferenceException("oops")));
        Assert.Equal(WdiError.Other, bug.Error);
        Assert.Contains(nameof(NullReferenceException), bug.Message);
        Assert.False(Attempt.Operation(() => throw new InvalidOperationException("x")).Success);
    }

    [Fact]
    public async Task An_asynchronous_failure_is_a_value_too()
    {
        // A busy clipboard used to throw out of an async void handler, which ends the program.
        WdiFailure f = Fails(await Attempt.DoAsync("copy", async () => { await Task.Yield(); throw new InvalidOperationException("clipboard busy"); }));
        Assert.StartsWith("copy: ", f.Message);
    }

    [Fact]
    public void A_tolerated_failure_is_logged_and_added_to_the_warnings()
    {
        var log = new ListLogger();
        var warnings = new List<string>();
        Attempt.Do(() => throw new IOException("disk")).Tolerate(log, warnings);
        Assert.Equal(["disk"], warnings);
        Assert.Contains(log.Lines, l => l is { Level: LogLevel.Warning, Text: "disk" });
    }

    // ---- ids --------------------------------------------------------------------------------------------------------------
    [Fact]
    public void An_interface_number_above_FF_is_refused_not_cut_down_to_another_interface() =>
        Gen.UShort.Sample(n =>
        {
            Result<byte, WdiFailure> r = UsbIds.ParseInterface(n.ToString("X"));
            if (n <= 0xFF) Assert.Equal((byte)n, Ok(r));
            else Assert.Equal(WdiError.InvalidParam, Fails(r).Error);
        });

    [Theory]
    [InlineData("""{"command":"inf","vid":"1209","pid":"0001","mi":"102","dryRun":true}""")]
    [InlineData("""{"command":"inf","vid":"1209","pid":"0001","mi":"zz","dryRun":true}""")]
    [InlineData("""{"command":"inf","vid":"12345","pid":"0001","dryRun":true}""")]
    public void Bad_ids_in_json_are_refused(string json) => AssertRefused(json, "not a valid");

    // ---- JSON -------------------------------------------------------------------------------------------------------------
    private static JsonElement RunJson(string json) => JsonDocument.Parse(JsonCommands.Run(json, requireConfirm: true)).RootElement;

    private static void AssertRefused(string json, string because)
    {
        JsonElement r = RunJson(json);
        Assert.False(r.GetProperty("success").GetBoolean());
        Assert.Contains(because, r.GetProperty("message").GetString());
    }

    [Theory]
    [InlineData("""{"command":"restart","vid":"1209","pid":"0001","dryRun":"yes"}""", "must be true or false")]
    [InlineData("""{"command":"restart","vid":"1209","pid":"0001","dryRun":1}""", "must be true or false")]
    [InlineData("""{"command":"restart","args":{"vid":"1209"},"dryRun":[]}""", "must be true or false")]
    [InlineData("""{"command":"restart","vid":"1209","dryRun":true,"dryRun":false}""", "Invalid JSON")]
    [InlineData("""{"command":["list"]}""", "must be a string")]
    [InlineData("""{"command":"vendor"}""", "Missing required argument \"vid\"")]
    [InlineData("""{"command":"status","minCertDays":"soon"}""", "must be a whole number")]
    [InlineData("""{"commands":[{"command":"help"}],"stopOnError":"maybe"}""", "must be true or false")]
    public void Unclear_json_is_refused_instead_of_guessed_at(string json, string because) => AssertRefused(json, because);

    [Fact]
    public void Text_booleans_still_work_in_json() =>
        Assert.True(RunJson("""{"command":"help","dryRun":"true"}""").GetProperty("success").GetBoolean());

    [Fact]
    public void Garbage_in_a_batch_is_answered_not_thrown()
    {
        string[] values = ["null", "1", "true", "\"x\"", "\"help\"", "[]", "{}", "\"yes\"", "-1.5e3"];
        Gen<string> value = Gen.Int[0, values.Length - 1].Select(i => values[i]);
        Gen.Select(value, value, value, value).Sample((command, dry, stop, extra) =>
        {
            string json = $$"""{"commands":[{"command":{{command}},"dryRun":{{dry}}},{{extra}}],"stopOnError":{{stop}}}""";
            JsonElement r = RunJson(json);
            Assert.True(r.GetProperty("success").ValueKind is JsonValueKind.True or JsonValueKind.False);
        });
    }

    // ---- handing a request to the runner ------------------------------------------------------------------------------------
    [Theory]
    [InlineData("install")]
    [InlineData("replace")]
    [InlineData("reinstall")]
    public void The_runner_is_told_everything_the_user_asked_for(string command)
    {
        var asked = new DriverRequest
        {
            DeviceId = @"USB\VID_1209&PID_0001\1", Vid = 0x1209, Pid = 1, Mi = 2, Serial = "s", Location = "Port_#0001.Hub_#0001", AllMatching = true,
            HardwareId = "VID_1209&PID_0001", Name = "n", Manufacturer = "m", Inf = "x.inf", Driver = "winusb", Wcid = true, Guid = "{11111111-2222-3333-4444-555555555555}",
            NoCat = true, NoSign = true, CertSubject = "CN=x (PlugForge autogenerated)", DriverPack = Path.Combine(_dir, "pack"), ExternalInf = Path.Combine(_dir, "e.inf"),
            Preset = Path.Combine(_dir, "p.cfg"), Out = Path.Combine(_dir, "out"), Filter = true, TimeoutMs = 5, KeepFiles = true,
        };
        var sent = (JsonObject)JsonNode.Parse(ElevatedRunner.RequestJson(command, asked).ToJsonString())!;
        Assert.Equal(asked, Ok(JsonCommands.Normalize(sent, command).Bind(JsonCommands.ToRequest)));
    }

    [Fact]
    public void A_relative_path_is_resolved_before_it_reaches_the_runner() =>
        Assert.Equal(Path.GetFullPath("pack"), (string?)ElevatedRunner.RequestJson("install", new DriverRequest { DriverPack = "pack" })["driverPack"]);

    [Fact]
    public void A_restore_handed_to_the_runner_keeps_its_backup_and_scope()
    {
        var device = new UsbDevice { Vid = 1, Pid = 2, Description = "d", DeviceId = @"USB\VID_0001&PID_0002\1" };
        JsonObject args = PlugForgeOperations.RestoreArgs(device, new DriverRequest { AllMatching = true }, _dir);
        args["command"] = "restore";
        DriverRequest received = Ok(JsonCommands.Normalize((JsonObject)JsonNode.Parse(args.ToJsonString())!, "restore").Bind(JsonCommands.ToRequest));
        Assert.Equal(_dir, received.Backup);
        Assert.True(received.AllMatching);
        Assert.Equal(device.DeviceId, received.DeviceId);
    }

    [Theory]
    [InlineData("")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("""{"success":"yes"}""")]
    [InlineData("""{"success":true""")]
    public void An_unreadable_runner_reply_is_never_a_success(string reply) => Assert.Contains("unreadable reply", Fails(ElevatedRunner.ParseReply(reply)).Message);

    [Fact]
    public void A_missing_runner_record_and_a_damaged_one_are_told_apart()
    {
        Assert.Equal(WdiError.NotFound, Fails(ElevatedRunner.ReadRecord(_dir)).Error);
        Make("runner.json", "{ damaged");
        Assert.NotEqual(WdiError.NotFound, Fails(ElevatedRunner.ReadRecord(_dir)).Error);
        Make("runner.json", """{"sid":"S-1-5-21-1-1-1-1001","system":true}""");
        Assert.True(Ok(ElevatedRunner.ReadRecord(_dir)).System);
    }

    // ---- files that cannot be read --------------------------------------------------------------------------------------------
    [Fact]
    public void An_unreadable_inf_in_a_backup_stops_the_blocked_device_check()
    {
        string good = Make("a.inf", "%x% = i, USB\\VID_1209&PID_0001"), locked = Make("b.inf", "USB\\VID_046D&PID_C52B");
        Assert.Contains(@"USB\VID_1209&PID_0001", Ok(PlugForgeOperations.UsbHardwareIdsIn([good])));
        using (Lock(locked)) Assert.Contains("b.inf", Fails(PlugForgeOperations.UsbHardwareIdsIn([good, locked])).Message);
    }

    [Fact]
    public void An_unreadable_package_is_listed_as_a_problem_next_to_the_readable_ones()
    {
        Make("oem1.inf", "[Version]\nProvider=\"PlugForge\"\nClass=USBDevice\n");
        string locked = Make("oem2.inf", "[Version]\nProvider=\"Contoso\"\n");
        using (Lock(locked))
        {
            DriverStoreListing listing = Ok(DriverStore.List(infDirectory: _dir));
            Assert.Equal("oem1.inf", Assert.Single(listing.Packages).PublishedName);
            Assert.Contains("oem2.inf", Assert.Single(listing.Problems).Message);
            Assert.Equal(["oem1.inf", "oem2.inf"], Ok(DriverStore.PublishedNames(_dir)).Order());      // rollback must know it was there before
        }
    }

    [Fact]
    public void An_audit_log_that_cannot_be_read_is_neither_intact_nor_broken()
    {
        string log = Make("audit.jsonl", "");
        using (Lock(log)) Assert.Contains("cannot read audit log", Fails(AuditLog.Verify(log)).Message);
    }

    [Fact]
    public void A_link_check_that_cannot_be_made_counts_as_a_link()
    {
        Fails(Security.ContainsLink("C:\\a\0b"));
        Assert.True(Security.HasReparsePoint("C:\\a\0b"));
        Assert.False(Security.HasReparsePoint(Path.Combine(_dir, "new")));
    }

    [Fact]
    public void A_policy_that_cannot_be_loaded_refuses_everything_and_says_why()
    {
        GuardrailPolicy locked = GuardrailPolicy.Locked(new WdiFailure(WdiError.PolicyDenied, "damaged file"));
        GuardrailPolicy.Decision d = locked.EvaluateInstall(new UsbDevice { Vid = 0x1209, Pid = 1, Description = "x" }, DriverType.WinUsb, connected: true, selfSign: false, usesDriverPack: false);
        Assert.False(d.Allowed);
        Assert.Contains("damaged file", d.Reason);
    }

    [Fact]
    public void A_folder_that_cannot_be_removed_is_logged()
    {
        string sub = Directory.CreateDirectory(Path.Combine(_dir, "sub")).FullName;
        string file = Path.Combine(sub, "f");
        File.WriteAllText(file, "x");
        var log = new ListLogger();
        using (Lock(file)) Attempt.RemoveTemporaryDirectory(sub, log);
        Assert.Contains(log.Lines, l => l.Level == LogLevel.Warning && l.Text.Contains(sub, StringComparison.Ordinal));
    }

    // ---- terminal UI ------------------------------------------------------------------------------------------------------------
    private sealed class FailingBackend : ITuiBackend
    {
        public bool Elevated => false;
        public bool RunnerInstalled => false;
        public OperationResult List(bool all) => new WdiFailure(WdiError.Access, "no access to the device list");
        public OperationResult Install(InstallMode mode, DriverRequest r) => OperationResult.Ok("");
        public OperationResult Extract(DriverRequest r) => OperationResult.Ok("");
        public OperationResult Restore(DriverRequest r) => OperationResult.Ok("");
        public OperationResult Control(string action, DriverRequest r) => OperationResult.Ok("");
        public OperationResult Tree() => OperationResult.Ok("");
        public GuardrailPolicy.Decision Check(UsbDevice d, DriverType t) => GuardrailPolicy.Default.EvaluateInstall(d, t, true, true, false);
    }

    [Fact]
    public void A_failed_scan_is_not_shown_as_no_devices()
    {
        var session = new PlugForgeSession(new FailingBackend(), background: a => a());
        session.Refresh();
        Assert.Equal("no access to the device list", session.Status);
    }
}
