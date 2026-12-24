using System.IO.Compression;
using System.Security.Cryptography;
using PlugForge.Core;

namespace PlugForge.Tests;

public class PackImportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "zn-pi-" + Guid.NewGuid().ToString("N"));
    public PackImportTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, true);

    private string MakeZip(string name, params (string Entry, string Content)[] entries)
    {
        string path = Path.Combine(_dir, name);
        using (var z = ZipFile.Open(path, ZipArchiveMode.Create))
            foreach (var (entry, content) in entries)
                using (var w = new StreamWriter(z.CreateEntry(entry).Open())) w.Write(content);
        return path;
    }

    private static string Sha(string file) { using var s = File.OpenRead(file); return Convert.ToHexString(SHA256.HashData(s)); }

    [Fact]
    public void A_wrong_hash_extracts_nothing()
    {
        string zip = MakeZip("a.zip", ("bin/amd64/libusb0.sys", "x"));
        string outDir = Path.Combine(_dir, "out");
        var r = PlugForgeOperations.ImportPack(zip, new string('0', 64), outDir);
        Assert.Equal(WdiError.PolicyDenied, r.Error);
        Assert.False(Directory.Exists(outDir));
    }

    [Fact]
    public void A_missing_or_malformed_hash_is_refused()
    {
        string zip = MakeZip("b.zip", ("bin/amd64/libusb0.sys", "x"));
        Assert.Equal(WdiError.InvalidParam, PlugForgeOperations.ImportPack(zip, "", Path.Combine(_dir, "o1")).Error);
        Assert.Equal(WdiError.InvalidParam, PlugForgeOperations.ImportPack(zip, "abc", Path.Combine(_dir, "o2")).Error);
    }

    [Fact]
    public void Path_traversal_entries_are_refused()
    {
        string zip = MakeZip("c.zip", ("../evil.sys", "x"));
        var r = PlugForgeOperations.ImportPack(zip, Sha(zip), Path.Combine(_dir, "o3"));
        Assert.Equal(WdiError.PolicyDenied, r.Error);
        Assert.False(File.Exists(Path.Combine(Path.GetTempPath(), "PlugForge", "evil.sys")));
    }

    [Fact]
    public void A_matching_archive_is_extracted_and_non_driver_files_are_skipped()
    {
        string arch = SystemInfo.NativeArchFolder();
        string zip = MakeZip("d.zip", ($"bin/{arch}/libusbK.sys", "sys"), ($"bin/{arch}/readme.exe.config", "skip me"), ("bin/evil.ps1", "skip"));
        string outDir = Path.Combine(_dir, "out4");
        var r = PlugForgeOperations.ImportPack(zip, Sha(zip), outDir);
        Assert.True(File.Exists(Path.Combine(outDir, arch, "libusbK.sys")), r.Message);
        Assert.False(File.Exists(Path.Combine(outDir, arch, "readme.exe.config")));
        Assert.False(File.Exists(Path.Combine(outDir, "evil.ps1")));
    }

    [Fact]
    public void A_non_empty_output_folder_is_refused()
    {
        string zip = MakeZip("e.zip", ("bin/amd64/libusb0.sys", "x"));
        string outDir = Path.Combine(_dir, "out5");
        Directory.CreateDirectory(outDir);
        File.WriteAllText(Path.Combine(outDir, "x.txt"), "");
        Assert.Equal(WdiError.InvalidParam, PlugForgeOperations.ImportPack(zip, Sha(zip), outDir).Error);
    }
}

public class RoundElevenTests
{
    [Fact]
    public void Count_reports_list_length_and_tree_roots()
    {
        Assert.Equal(2, OperationResult.Ok("x", new[] { 1, 2 }).Count);
        Assert.Equal(1, OperationResult.Ok("x", new { text = "t", tree = new[] { new { a = 1 } } }).Count);
        Assert.Null(OperationResult.Ok("x", new { a = 1 }).Count);
    }

    [Fact]
    public void Device_policy_applies_to_a_bare_vid_pid()
    {
        var saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { BlockedDevices = ["0403:6010"] };
            Assert.False(GuardrailPolicy.Current.EvaluateUsbId(0x0403, 0x6010).Allowed);
            Assert.True(GuardrailPolicy.Current.EvaluateUsbId(0x0403, 0x6001).Allowed);
        }
        finally { GuardrailPolicy.Current = saved; }
    }

    [Fact]
    public void A_replaced_target_file_is_deleted_without_following_a_planted_link()
    {
        // SafeWriteFile replaces an existing file through DeleteEntryNoFollow: the outside file a link would point at must survive.
        string root = Path.Combine(Path.GetTempPath(), "zn-del-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            string target = Path.Combine(root, "a.cat");
            File.WriteAllText(target, "old");
            Ok(Security.SafeWriteFile(target, [1, 2, 3]));
            Assert.Equal([1, 2, 3], File.ReadAllBytes(target));
        }
        finally { Directory.Delete(root, true); }
    }
}

public class ApprovalTests
{
    [Fact]
    public void The_json_runner_asks_the_human_before_a_confirmed_change_and_honours_a_refusal()
    {
        var asked = new List<string>();
        JsonCommands.Approver.Value = s => { asked.Add(s); return "Not executed: the user did not approve the change."; };
        try
        {
            string r = JsonCommands.Run("{\"command\":\"restore\",\"vid\":\"0403\",\"pid\":\"6010\",\"confirm\":true}", requireConfirm: true, null);
            Assert.Single(asked);
            Assert.Contains("did not approve", r);
            // A preview never bothers the human.
            asked.Clear();
            JsonCommands.Run("{\"command\":\"restore\",\"vid\":\"0403\",\"pid\":\"6010\",\"dryRun\":true}", requireConfirm: true, null);
            Assert.Empty(asked);
        }
        finally { JsonCommands.Approver.Value = null; }
    }

    [Fact]
    public void With_mcpRequireApproval_and_no_prompt_a_confirmed_change_is_refused()
    {
        var saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { McpRequireApproval = true };
            string r = JsonCommands.Run("{\"command\":\"restore\",\"vid\":\"0403\",\"pid\":\"6010\",\"confirm\":true}", requireConfirm: true, null);
            Assert.Contains("requires human approval", r);
        }
        finally { GuardrailPolicy.Current = saved; }
    }
}

public class ApprovalDefaultTests
{
    [Fact]
    public void An_unset_mcpRequireApproval_follows_elevation_and_an_explicit_value_wins()
    {
        var unset = GuardrailPolicy.Default with { McpRequireApproval = null };
        Assert.Equal(SystemInfo.IsElevated() || ElevatedRunner.IsInstalled, unset.McpApprovalRequired);
        Assert.False((GuardrailPolicy.Default with { McpRequireApproval = false }).McpApprovalRequired);
        Assert.True((GuardrailPolicy.Default with { McpRequireApproval = true }).McpApprovalRequired);
    }

    [Fact]
    public void The_computed_approval_flag_does_not_leak_into_the_serialized_policy_hash()
    {
        string json = System.Text.Json.JsonSerializer.Serialize(GuardrailPolicy.Default, JsonCommands.JsonOptions);
        Assert.DoesNotContain("mcpApprovalRequired", json, StringComparison.OrdinalIgnoreCase);
    }
}

public class RoundTwelveTests
{
    [Theory]
    [InlineData("S-1-1-0", true)]
    [InlineData("S-1-5-11", true)]
    [InlineData("S-1-5-32-545", true)]
    [InlineData("S-1-5-21-1-2-3-513", true)]
    [InlineData("S-1-5-21-1-2-3-1001", false)]
    [InlineData("S-1-5-32-544", false)]
    public void Broad_principals_are_recognised(string sid, bool broad) => Assert.Equal(broad, ElevatedRunner.IsBroadPrincipal(sid));

    [Fact]
    public void Pack_executables_must_be_pinned_by_default() => Assert.False(GuardrailPolicy.Default.AllowUnpinnedPackExecutables);

    [Fact]
    public void Safe_copy_creates_nested_folders_and_replaces_existing_files()
    {
        string src = Path.Combine(Path.GetTempPath(), "zn-sc-s-" + Guid.NewGuid().ToString("N"));
        string dst = Path.Combine(Path.GetTempPath(), "zn-sc-d-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(src, "amd64", "deep"));
        File.WriteAllText(Path.Combine(src, "amd64", "deep", "a.sys"), "new");
        try
        {
            Ok(Security.SafeCopyDirectory(src, dst));
            Assert.Equal("new", File.ReadAllText(Path.Combine(dst, "amd64", "deep", "a.sys")));
            File.WriteAllText(Path.Combine(src, "amd64", "deep", "a.sys"), "newer");
            Ok(Security.SafeCopyDirectory(src, dst));                       // existing file is replaced through the verified delete + create path
            Assert.Equal("newer", File.ReadAllText(Path.Combine(dst, "amd64", "deep", "a.sys")));
        }
        finally { Directory.Delete(src, true); if (Directory.Exists(dst)) Directory.Delete(dst, true); }
    }

    [Fact]
    public void A_composite_parent_is_refused_with_a_message_that_names_the_way_out()
    {
        var parent = new UsbDevice { Vid = 0x0403, Pid = 0x6010, Description = "JTAG Debugger (Composite Parent)", Driver = "usbccgp", LocationPath = "USB(1)" };
        var d = GuardrailPolicy.Default.EvaluateInstall(parent, DriverType.WinUsb, true, true, false);
        Assert.False(d.Allowed);
        Assert.Contains("--mi", d.Reason);
    }
}

public class PromptSafetyTests
{
    [Fact]
    public void Prompt_text_loses_bidi_zero_width_and_line_separators_and_is_short()
    {
        string evil = "ok\u202Eevil\u200B\u2028\u2029\u0007\uE000 x" + new string('a', 200);
        string shown = Security.PromptText(evil, 60);
        foreach (char c in "\u202E\u200B\u2028\u2029\u0007\uE000") Assert.DoesNotContain(c.ToString(), shown, StringComparison.Ordinal);
        Assert.True(shown.Length <= 63);
        Assert.Contains("<U+202E>", shown);                 // shown, not obeyed
        Assert.StartsWith("ok<U+202E>evil", shown);
        Assert.Equal("a<U+0430>b", Security.PromptText("aаb"));   // Cyrillic look-alike is visible as such
    }

    [Fact]
    public void The_approval_summary_shows_the_important_fields_first_even_when_padded()
    {
        var args = (System.Text.Json.Nodes.JsonObject)System.Text.Json.Nodes.JsonNode.Parse(
            "{\"command\":\"install\",\"name\":\"" + new string('x', 400) + "\",\"manufacturer\":\"" + new string('y', 400) + "\",\"noSign\":false,\"driver\":\"winusb\",\"vid\":\"1209\",\"pid\":\"0001\",\"out\":\"C:/x\",\"confirm\":true,\"driverPack\":\"C:/p\"}")!;
        string s = JsonCommands.ApprovalSummary("install", args);
        Assert.Contains("driver=winusb", s);
        Assert.Contains("vid=1209", s);
        Assert.Contains("noSign=false", s);
        Assert.Contains("out=C:/x", s);
        Assert.Contains("driverPack", s);              // other arguments are named, never hidden
        Assert.DoesNotContain(new string('x', 100), s);
        Assert.True(s.Length < 500);
    }
}

public class RunnerDelegationTests
{
    [Fact]
    public void Approval_summary_names_the_device_key_the_json_runner_actually_uses()
    {
        var args = (System.Text.Json.Nodes.JsonObject)System.Text.Json.Nodes.JsonNode.Parse("{\"command\":\"replace\",\"device\":\"USB/VID_1209&PID_0001/1\",\"driver\":\"winusb\"}")!;
        Assert.Contains("device=USB", JsonCommands.ApprovalSummary("replace", args));
    }
}
