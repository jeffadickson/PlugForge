using CsCheck;
using Microsoft.Extensions.Logging.Abstractions;
using PlugForge.Core;
using Velopack;
using Velopack.Locators;
using Velopack.Logging;
using Velopack.Sources;

namespace PlugForge.Tests;

/// <summary>Updating PlugForge itself, against the real Velopack library with a release folder on disk. Update.exe is never started.</summary>
public class AppUpdateTests : IDisposable
{
    private const string FeedChannel = "win-x64";
    private readonly string _dir = Directory.CreateTempSubdirectory("pf-update-").FullName;
    private string Feed => Path.Combine(_dir, "feed");
    private string Root => Path.Combine(_dir, "app");
    private readonly List<string> _started = [];

    public AppUpdateTests()
    {
        Directory.CreateDirectory(Feed);
        Directory.CreateDirectory(Path.Combine(Root, "packages"));
        File.WriteAllText(Path.Combine(Root, "Update.exe"), "not a program");
    }

    public void Dispose() => Directory.Delete(_dir, true);

    /// <summary>Records what would have been started instead of starting it.</summary>
    private sealed class Locator(string version, string root, List<string> started)
        : TestVelopackLocator("PlugForge.App", version, Path.Combine(root, "packages"), Path.Combine(root, "current"), root, Path.Combine(root, "Update.exe"), FeedChannel), IProcessImpl
    {
        public override IProcessImpl Process => this;
        void IProcessImpl.StartProcess(string exePath, IEnumerable<string> args, string workDir, bool showWindow) => started.Add(string.Join(' ', args));
    }

    private void Publish(string version, string content = "package", string? sha256 = null)
    {
        byte[] bytes = System.Text.Encoding.UTF8.GetBytes(content);
        string file = $"PlugForge.App-{version}-{FeedChannel}-full.nupkg";
        File.WriteAllBytes(Path.Combine(Feed, file), bytes);
        string sha1 = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(bytes));
        sha256 ??= Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes));
        File.WriteAllText(Path.Combine(Feed, $"releases.{FeedChannel}.json"),
            $$"""{"Assets":[{"PackageId":"PlugForge.App","Version":"{{version}}","Type":"Full","FileName":"{{file}}","SHA1":"{{sha1}}","SHA256":"{{sha256}}","Size":{{bytes.Length}}}]}""");
    }

    private AppUpdate Updater(string installed = "1.0.0", bool elevated = false, bool isProtected = false, params string[] others) =>
        new(new SimpleFileSource(new DirectoryInfo(Feed)), Feed, new Locator(installed, Root, _started), elevated, NullLogger.Instance)
        {
            CloseTimeout = TimeSpan.Zero, OthersRunning = _ => others, IsProtected = _ => isProtected,
        };

    // ---- looking ----------------------------------------------------------------------------------------------------------
    [Fact]
    public void A_newer_release_is_found_and_nothing_is_installed()
    {
        Publish("1.2.0");
        AppUpdateStatus s = Ok(Updater().Check());
        Assert.Equal(("1.0.0", "1.2.0", true), (s.Current, s.Latest, s.UpdateAvailable));
        Assert.Empty(_started);
    }

    [Fact]
    public void An_update_is_offered_exactly_when_the_release_is_newer() =>
        Gen.Select(Gen.Int[0, 20], Gen.Int[0, 20], Gen.Int[0, 20], Gen.Int[0, 20]).Sample((a, b, c, d) =>
        {
            Publish($"1.{c}.{d}");
            Assert.Equal((c, d).CompareTo((a, b)) > 0, Ok(Updater($"1.{a}.{b}").Check()).UpdateAvailable);
        }, iter: 60, threads: 1);

    [Fact]
    public void No_published_release_is_a_failure_not_up_to_date() =>
        Assert.Equal(WdiError.NotFound, Fails(Updater().Check()).Error);

    [Fact]
    public void An_unreadable_feed_is_a_failure()
    {
        File.WriteAllText(Path.Combine(Feed, $"releases.{FeedChannel}.json"), "<html>not found</html>");
        WdiFailure f = Fails(Updater().Check());
        Assert.Equal(WdiError.Io, f.Error);
        Assert.StartsWith("Could not check", f.Message);
    }

    // ---- installing -------------------------------------------------------------------------------------------------------
    [Fact]
    public void A_verified_download_is_handed_to_the_updater_without_a_restart()
    {
        Publish("1.2.0");
        OperationResult r = Updater(elevated: true, isProtected: true).Install();
        Assert.True(r.Success, r.Message);
        Assert.Contains("as soon as this program closes", r.Message);
        string args = Assert.Single(_started);
        Assert.Contains("apply", args);
        Assert.Contains("--norestart", args);                       // an elevated updater would start the program elevated
        Assert.Contains(Path.Combine(Root, "packages"), args);      // downloaded into the install folder, not the user's profile
    }

    [Fact]
    public void A_download_that_does_not_match_its_hash_is_not_installed()
    {
        Publish("1.2.0", sha256: new string('0', 64));
        OperationResult r = Updater().Install();
        Assert.False(r.Success);
        Assert.Contains("not updated", r.Message);
        Assert.Empty(_started);
    }

    [Theory]
    [InlineData(true, false, WdiError.NeedsAdmin)]                  // would run files from the user's profile as administrator
    [InlineData(false, true, WdiError.Access)]                      // would run files from a user-writable folder as administrator
    public void An_update_never_crosses_from_a_user_writable_folder_to_administrator(bool isProtected, bool elevated, WdiError expected)
    {
        Publish("1.2.0");
        Assert.Equal(expected, Updater(elevated: elevated, isProtected: isProtected).Install().Error);
        Assert.Empty(_started);
        Assert.Empty(Directory.GetFiles(Path.Combine(Root, "packages"), "*.nupkg"));
    }

    [Fact]
    public void An_update_is_refused_while_another_PlugForge_runs()
    {
        Publish("1.2.0");
        OperationResult r = Updater(others: "plugforge (process 42)").Install();
        Assert.Equal(WdiError.Busy, r.Error);
        Assert.Contains("process 42", r.Message);
        Assert.Empty(_started);
    }

    [Fact]
    public void Installing_when_nothing_is_newer_does_nothing()
    {
        Publish("1.0.0");
        Assert.True(Updater(elevated: true).Install().Success);
        Assert.Empty(_started);
    }

    // ---- where updates come from ------------------------------------------------------------------------------------------
    [Theory]
    [InlineData("https://github.com/owner/repo", true)]
    [InlineData("https://github.com/owner/repo/", true)]
    [InlineData(@"C:\releases", true)]
    [InlineData("http://github.com/owner/repo", false)]
    [InlineData("https://github.com.evil.example/owner/repo", false)]
    [InlineData("https://user@github.com/owner/repo", false)]
    [InlineData("https://github.com/owner", false)]
    [InlineData("releases", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_a_GitHub_repository_or_a_folder_can_be_an_update_source(string? address, bool accepted)
    {
        if (accepted) Assert.NotNull(Ok(AppUpdate.SourceFor(address)));
        else Assert.NotEmpty(Fails(AppUpdate.SourceFor(address)).Message);
    }

    [Fact]
    public void A_copy_that_was_not_installed_says_so() =>
        Assert.Equal(WdiError.NotSupported, PlugForgeOperations.Update(install: false).Error);

    // ---- policy and agents ------------------------------------------------------------------------------------------------
    [Fact]
    public void The_policy_can_forbid_looking_and_installing()
    {
        GuardrailPolicy saved = GuardrailPolicy.Current;
        try
        {
            GuardrailPolicy.Current = GuardrailPolicy.Default with { AllowNetwork = false };
            Assert.Equal(WdiError.PolicyDenied, PlugForgeOperations.Update(install: false).Error);
            foreach (GuardrailPolicy p in new[] { GuardrailPolicy.Default with { AllowSelfUpdate = false }, GuardrailPolicy.Default with { ReadOnly = true } })
            {
                GuardrailPolicy.Current = p;
                Assert.Equal(WdiError.PolicyDenied, PlugForgeOperations.Update(install: true).Error);
                Assert.NotEqual(WdiError.PolicyDenied, PlugForgeOperations.Update(install: false).Error);
            }
        }
        finally { GuardrailPolicy.Current = saved; }
    }

    [Fact]
    public void An_agent_or_the_runner_cannot_install_an_update()
    {
        const string install = """{"command":"update","confirm":true}""";
        Assert.Contains("not available to agents", JsonCommands.Run(install, requireConfirm: true));
        Assert.DoesNotContain("not available to agents", JsonCommands.Run("""{"command":"update"}""", requireConfirm: true));
        JsonCommands.RefuseHumanOnly.Value = true;
        try { Assert.Contains("not available to agents", JsonCommands.Run(install, requireConfirm: false)); }
        finally { JsonCommands.RefuseHumanOnly.Value = false; }
    }
}
