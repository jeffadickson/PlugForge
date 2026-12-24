using System.Diagnostics;
using System.Reflection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Velopack;
using Velopack.Locators;
using Velopack.Logging;
using Velopack.Sources;

namespace PlugForge.Core;

/// <summary>What <c>plugforge update</c> found.</summary>
public sealed record AppUpdateStatus(string Current, string Latest, bool UpdateAvailable, long? DownloadBytes, string? ReleaseNotes, string Source);

/// <summary>
/// Updates PlugForge itself from its GitHub releases (Velopack). Only a copy installed with the PlugForge installer can do this; a copy from the
/// release zip is updated with <c>Install-PlugForge.ps1</c>.
/// <para>
/// Security: an unelevated Velopack client keeps the download, and a copy of Update.exe, in the user's profile and then runs them as administrator,
/// so anything running as that user could swap them first. PlugForge therefore only installs an update of a protected (Program Files) copy from a
/// process that is already elevated: the download and Update.exe then never leave the administrator-only install folder.
/// </para>
/// </summary>
internal sealed class AppUpdate(IUpdateSource source, string address, IVelopackLocator locator, bool elevated, ILogger logger)
{
    /// <summary>Where this build looks for updates (MSBuild property <c>PlugForgeUpdateSource</c>); null in a build that was not given one.</summary>
    public static string? BuiltInAddress { get; } = typeof(AppUpdate).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
        .FirstOrDefault(a => a.Key == "PlugForgeUpdateSource")?.Value is { Length: > 0 } s ? s : null;

    /// <summary>How long other PlugForge windows get to close before the update is refused (the GUI closes itself after asking for the update).</summary>
    internal TimeSpan CloseTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>The other PlugForge programs running from the install folder; the update would end them.</summary>
    internal Func<string, IReadOnlyList<string>> OthersRunning { get; init; } = FindOthers;

    /// <summary>Whether only administrators can change this file and its folder.</summary>
    internal Func<string, bool> IsProtected { get; init; } = Security.IsTrustedFile;

    /// <summary>The updater for the running copy.</summary>
    public static Result<AppUpdate, WdiFailure> ForThisCopy(ILogger logger) =>
        SourceFor(BuiltInAddress).Bind(source => Attempt.Run<AppUpdate>(() =>
        {
            IVelopackLocator locator = VelopackLocator.IsCurrentSet ? VelopackLocator.Current : VelopackLocator.CreateDefaultForPlatform(logger: new VelopackLog(logger));
            if (locator.CurrentlyInstalledVersion is null)
                return new WdiFailure(WdiError.NotSupported,
                    $"This copy was not installed with the PlugForge installer, so it cannot update itself. New versions: {ReleasePage(BuiltInAddress!)}");
            return new AppUpdate(source, BuiltInAddress!, locator, SystemInfo.IsElevated(), logger);
        }));

    /// <summary>A GitHub repository, or a folder for offline and test builds. Nothing else: the address decides what gets installed as administrator.</summary>
    internal static Result<IUpdateSource, WdiFailure> SourceFor(string? address)
    {
        if (string.IsNullOrWhiteSpace(address))
            return new WdiFailure(WdiError.NotSupported, "This build of PlugForge does not know where its releases are (it was built without PlugForgeUpdateSource), so it cannot look for updates");
        if (Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort && uri.UserInfo.Length == 0
            && uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) && uri.AbsolutePath.Trim('/').Split('/') is [{ Length: > 0 }, { Length: > 0 }])
            return Result.Ok<IUpdateSource, WdiFailure>(new GithubSource(address, accessToken: null, prerelease: false));
        if (Path.IsPathFullyQualified(address))
            return Result.Ok<IUpdateSource, WdiFailure>(new SimpleFileSource(new DirectoryInfo(address)));
        return new WdiFailure(WdiError.InvalidParam, $"'{address}' is not a place PlugForge can update from (expected https://github.com/OWNER/REPO or a folder)");
    }

    internal static string ReleasePage(string address) =>
        address.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? address.TrimEnd('/') + "/releases" : address;

    // ---- check --------------------------------------------------------------------------------------------------------
    public Result<AppUpdateStatus, WdiFailure> Check() => Look().Map(found => found.Status);

    private Result<(AppUpdateStatus Status, Velopack.UpdateInfo? Update, UpdateManager Manager), WdiFailure> Look() =>
        Attempt.Run<(AppUpdateStatus, Velopack.UpdateInfo?, UpdateManager)>(() =>
        {
            var feed = new RememberingSource(source);
            var manager = new UpdateManager(feed, locator: locator);
            string current = manager.CurrentVersion!.ToString();
            Velopack.UpdateInfo? update = manager.CheckForUpdates();

            // Velopack answers "no update" for an empty feed too. Nothing published is not the same as up to date.
            if (!feed.HasReleases) return new WdiFailure(WdiError.NotFound, $"No PlugForge installer has been published at {ReleasePage(address)}");
            VelopackAsset? target = update?.TargetFullRelease;
            return (new AppUpdateStatus(current, target?.Version.ToString() ?? current, target is not null, target?.Size, target?.NotesMarkdown, ReleasePage(address)), update, manager);
        }).MapError(f => f.Cause is null ? f : f.While("Could not check for a new PlugForge version") with { Error = f.Error == WdiError.Timeout ? WdiError.Timeout : WdiError.Io });

    // ---- install ------------------------------------------------------------------------------------------------------
    /// <summary>
    /// Downloads and verifies the newest version, then hands it to Update.exe, which waits for this process to end, replaces the program and keeps
    /// the old version if that fails. So success here means "about to be installed", and the message says so.
    /// </summary>
    public OperationResult Install()
    {
        if (!Look().TryGetValue(out var found, out WdiFailure? notChecked)) return notChecked;
        if (found.Update is null) return OperationResult.Ok($"PlugForge {found.Status.Current} is the newest version.", found.Status);
        if (MayInstallHere().TryGetError(out WdiFailure? notHere)) return notHere;
        if (WaitForOthers().TryGetError(out WdiFailure? inUse)) return inUse;

        string summary = $"update PlugForge {found.Status.Current} to {found.Status.Latest}";
        var details = new { summary, source = address, sha256 = found.Update.TargetFullRelease.SHA256 };
        if (PlugForgeOperations.AuditStart("update", details, logger).TryGetError(out WdiFailure? noAudit)) return noAudit;

        int shown = -1;
        void Progress(int percent)
        {
            if (percent / 10 == shown) return;
            shown = percent / 10;
            logger.LogInformation("Downloading PlugForge {Version}: {Percent}%", found.Status.Latest, percent);
        }
        Result<WdiFailure> handedOver = Attempt.Do("the download failed", () => found.Manager.DownloadUpdates(found.Update, Progress))      // checks size and SHA-256
            .Bind(() => Attempt.Do("the updater could not be started", () =>
                found.Manager.WaitExitThenApplyUpdates(found.Update.TargetFullRelease, silent: !Environment.UserInteractive, restart: false)));
        if (handedOver.TryGetError(out WdiFailure? failed))
        {
            AuditLog.Note("update", "failed", new { summary, reason = failed.Message }, logger);
            return failed.While("PlugForge was not updated");
        }
        AuditLog.Note("update", "handed-over", details, logger);
        return OperationResult.Ok($"PlugForge {found.Status.Latest} is downloaded and will be installed as soon as this program closes. Run `plugforge update` afterwards to check.", found.Status);
    }

    /// <summary>A protected copy is only updated by an elevated process, and an elevated process only updates a protected copy (see the class remarks).</summary>
    private Result<WdiFailure> MayInstallHere()
    {
        if (locator.UpdateExePath is not { } updater) return new WdiFailure(WdiError.NotFound, "The updater (Update.exe) is missing; reinstall PlugForge");
        // Unelevated, Velopack reports the copy in the user's profile, so the one in the install folder is what counts.
        bool isProtected = IsProtected(Path.Combine(locator.RootAppDir!, Path.GetFileName(updater)));
        return (isProtected, elevated) switch
        {
            (true, false) => new WdiFailure(WdiError.NeedsAdmin, "Installing an update needs administrator rights: run `plugforge update --yes` from an elevated prompt"),
            (false, true) => new WdiFailure(WdiError.Access, $"'{locator.RootAppDir}' can be changed without administrator rights, so it is not updated from an elevated process; run `plugforge update --yes` from a normal prompt"),
            _ => Result.Ok<WdiFailure>(),
        };
    }

    /// <summary>Update.exe ends every program running from the install folder. A driver installation must not be cut off, so wait, then refuse.</summary>
    private Result<WdiFailure> WaitForOthers()
    {
        var waited = Stopwatch.StartNew();
        IReadOnlyList<string> others;
        while ((others = OthersRunning(locator.RootAppDir!)).Count > 0 && waited.Elapsed < CloseTimeout) Thread.Sleep(250);
        return others.Count == 0
            ? Result.Ok<WdiFailure>()
            : new WdiFailure(WdiError.Busy, $"Close the other PlugForge programs first (windows, terminal UI, MCP servers): {string.Join(", ", others)}");
    }

    private static IReadOnlyList<string> FindOthers(string root)
    {
        string prefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
        var others = new List<string>();
        foreach (Process p in new[] { "plugforge", "PlugForge.Gui" }.SelectMany(Process.GetProcessesByName))
            using (p)
            {
                if (p.Id == Environment.ProcessId) continue;
                // A program whose path cannot be read might be one of ours, so it counts, unless it has just ended.
                bool ours = Attempt.Get(() => p.MainModule?.FileName).Match(
                    path => path is null || path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase),
                    _ => !Attempt.Get(() => p.HasExited).Recover(false));
                if (ours) others.Add($"{p.ProcessName} (process {p.Id})");
            }
        return others;
    }

    // ---- Velopack adapters --------------------------------------------------------------------------------------------
    /// <summary>Passes everything through and remembers whether the feed listed any full release.</summary>
    private sealed class RememberingSource(IUpdateSource inner) : IUpdateSource
    {
        public bool HasReleases { get; private set; }

        public async Task<VelopackAssetFeed> GetReleaseFeed(IVelopackLogger log, string? appId, string channel, Guid? stagingId = null, VelopackAsset? latestLocalRelease = null)
        {
            VelopackAssetFeed feed = await inner.GetReleaseFeed(log, appId, channel, stagingId, latestLocalRelease).ConfigureAwait(false);
            HasReleases = feed.Assets.Any(a => a.Type == VelopackAssetType.Full);
            return feed;
        }

        public Task DownloadReleaseEntry(IVelopackLogger log, VelopackAsset releaseEntry, string localFile, Action<int> progress, CancellationToken cancelToken = default) =>
            inner.DownloadReleaseEntry(log, releaseEntry, localFile, progress, cancelToken);
    }

    /// <summary>Velopack's own messages, one level down: its "information" is our debug log.</summary>
    private sealed class VelopackLog(ILogger logger) : IVelopackLogger
    {
        public void Log(VelopackLogLevel logLevel, string? message, Exception? exception) =>
            logger.Log(logLevel >= VelopackLogLevel.Warning ? LogLevel.Information : LogLevel.Debug, exception, "velopack: {Message}", message);
    }
}

public static partial class PlugForgeOperations
{
    /// <summary><c>update</c>: looks for a newer PlugForge; with <paramref name="install"/> also installs it (humans only).</summary>
    public static OperationResult Update(bool install, ILogger? logger = null)
    {
        ILogger log = logger ?? NullLogger.Instance;
        GuardrailPolicy policy = GuardrailPolicy.Current;
        if (!policy.AllowNetwork) return Denied("update", "look for a new PlugForge version", policy.Because("network access is not allowed"), log);
        if (install && policy.EvaluateSelfUpdate() is { Allowed: false } decision) return Denied("update", "update PlugForge", decision.Reason, log);

        return Attempt.Operation(() => AppUpdate.ForThisCopy(log).Match(
            updater => install ? updater.Install() : updater.Check().Match(Describe, f => f), f => f));
    }

    internal static OperationResult Describe(AppUpdateStatus s) => OperationResult.Ok(s.UpdateAvailable
        ? $"PlugForge {s.Latest} is available (this is {s.Current}). Install it with `plugforge update --yes`. {s.Source}"
        : $"PlugForge {s.Current} is the newest version.", s);
}
