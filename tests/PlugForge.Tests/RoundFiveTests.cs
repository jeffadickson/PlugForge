using PlugForge.Core;

namespace PlugForge.Tests;

public class RoundFiveTests
{
    [Fact]
    public void A_path_with_a_NUL_is_an_InvalidParam_not_a_crash()
    {
        var ex = Fails(Security.Canonicalize("C:\a\0b", "output path"));
        Assert.Equal(WdiError.InvalidParam, ex.Error);
    }

    [Fact]
    public void A_json_request_with_a_NUL_path_returns_a_failure_instead_of_throwing()
    {
        string json = "{\"command\":\"extract\",\"vid\":\"0x0483\",\"pid\":\"0x5740\",\"out\":\"C:\\a\u0000b\"}";
        string result = JsonCommands.Run(json, requireConfirm: false, null);
        Assert.Contains("\"success\":false", result.Replace(" ", ""));
    }

    [Fact]
    public void An_unknown_requester_profile_fails_closed()
    {
        var saved = GuardrailPolicy.Current;
        Security.RequesterProfileRoot.Value = "";
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default;
            var ex = Fails(Security.ValidateOutputDirectory(Path.Combine(Path.GetTempPath(), "zn-x")));
            Assert.Equal(WdiError.PolicyDenied, ex.Error);
        }
        finally { Security.RequesterProfileRoot.Value = null; GuardrailPolicy.Current = saved; }
    }

    [Fact]
    public void Status_reports_structured_failures()
    {
        var r = PlugForgeOperations.Status("0.0.0.0", null, null);
        Assert.False(r.Success);
        Assert.Contains("version", System.Text.Json.JsonSerializer.Serialize(r.JsonData));
        Assert.Equal(WdiError.NotCompliant, r.Error);
    }
}

public class RoundSixTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "zn-rb-" + Guid.NewGuid().ToString("N"));
    public RoundSixTests() { Directory.CreateDirectory(Path.Combine(_dir, "oem99")); File.WriteAllText(Path.Combine(_dir, "oem99", "x.inf"), "; test"); }
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void Restore_backup_previews_without_confirmation()
    {
        var r = PlugForgeOperations.RestoreBackup(_dir, confirm: false);
        Assert.True(r.Success);
        Assert.Contains("Preview only", r.Message);
    }

    [Fact]
    public void Restore_backup_rejects_an_option_like_folder_and_a_missing_folder()
    {
        Assert.Equal(WdiError.InvalidParam, PlugForgeOperations.RestoreBackup("--dry-run", false).Error);
        Assert.Equal(WdiError.NotFound, PlugForgeOperations.RestoreBackup(Path.Combine(_dir, "nope"), false).Error);
    }

    [Fact]
    public void Restore_backup_is_human_only_over_json()
    {
        string r = JsonCommands.Run("{\"command\":\"restore-backup\",\"directory\":\"" + _dir.Replace("\\", "\\\\") + "\",\"confirm\":true}", requireConfirm: true, null);
        Assert.Contains("\"success\":false", r.Replace(" ", ""));
    }
}

public class BackupManifestTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "zn-bm-" + Guid.NewGuid().ToString("N"));
    public BackupManifestTests()
    {
        Directory.CreateDirectory(Path.Combine(_dir, "oem7"));
        File.WriteAllText(Path.Combine(_dir, "oem7", "a.inf"), "; a");
        File.WriteAllText(Path.Combine(_dir, "oem7", "a.sys"), "binary");
    }
    public void Dispose() => Directory.Delete(_dir, true);

    private string Record()
    {
        string hash = Ok(BackupManifest.Write(_dir));
        Ok(AuditLog.Write(BackupManifest.AuditAction, "recorded", new { directory = _dir, manifestSha256 = hash }));
        return hash;
    }

    [Fact]
    public void An_untouched_recorded_backup_verifies()
    {
        Record();
        Ok(BackupManifest.Verify(_dir, _dir));
    }

    [Fact]
    public void A_modified_added_or_removed_file_is_detected()
    {
        Record();
        File.AppendAllText(Path.Combine(_dir, "oem7", "a.sys"), "x");
        Assert.Contains("modified", Fails(BackupManifest.Verify(_dir, _dir)).Message);
        File.WriteAllText(Path.Combine(_dir, "oem7", "a.sys"), "binary");
        Ok(BackupManifest.Verify(_dir, _dir));
        File.WriteAllText(Path.Combine(_dir, "oem7", "evil.inf"), "; planted");
        Assert.Contains("added", Fails(BackupManifest.Verify(_dir, _dir)).Message);
        File.Delete(Path.Combine(_dir, "oem7", "evil.inf"));
        File.Delete(Path.Combine(_dir, "oem7", "a.inf"));
        Assert.Contains("missing", Fails(BackupManifest.Verify(_dir, _dir)).Message);
    }

    [Fact]
    public void A_forged_manifest_without_an_audit_entry_is_refused()
    {
        Ok(BackupManifest.Write(_dir));                       // manifest exists, but its hash was never recorded
        Assert.Contains("not recorded", Fails(BackupManifest.Verify(_dir, _dir)).Message);
    }

    [Fact]
    public void A_recorded_manifest_does_not_authenticate_a_different_folder()
    {
        Record();
        Assert.Contains("not recorded", Fails(BackupManifest.Verify(_dir, _dir + "-copy")).Message);
    }

    [Fact]
    public void The_runner_refuses_human_only_commands()
    {
        JsonCommands.RefuseHumanOnly.Value = true;
        try
        {
            string r = JsonCommands.Run("{\"command\":\"cert-cleanup\",\"all\":true}", requireConfirm: false, null);
            Assert.Contains("not available to agents", r);
        }
        finally { JsonCommands.RefuseHumanOnly.Value = false; }
    }
}
