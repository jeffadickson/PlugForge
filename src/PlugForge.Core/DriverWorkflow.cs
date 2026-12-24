using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace PlugForge.Core;

/// <summary>Outcome of <see cref="DriverWorkflow.PrepareAndInstall"/>.</summary>
public sealed record WorkflowResult(PrepareResult? Prepare, InstallResult? Install, string? PackageDirectory, bool PackageKept)
{
    public bool Success => Install is { Success: true };
}

/// <summary>The prepare-then-install sequence Zadig runs when you press "Install Driver".</summary>
[SupportedOSPlatform("windows")]
public static class DriverWorkflow
{
    public const string DefaultInfName = "usb_device.inf";

    /// <summary>
    /// Prepares the driver package, installs it, and removes the staging copy unless <paramref name="keepFiles"/> is set.
    /// When elevated, the package is ALWAYS built and signed in an administrator-only staging directory, never directly in
    /// a user-writable location, so no unprivileged process can swap the INF or binaries between hashing and signing; a
    /// caller-supplied <paramref name="workDirectory"/> receives a copy afterwards.
    /// A failure means nothing was installed; what Windows made of a prepared package is in the result.
    /// </summary>
    public static Result<WorkflowResult, WdiFailure> PrepareAndInstall(UsbDevice device, PrepareOptions prepare, InstallOptions? install = null,
        string? workDirectory = null, bool keepFiles = false, string infName = DefaultInfName, ILogger? logger = null) => Attempt.Run<WorkflowResult>(() =>
    {
        logger ??= NullLogger.Instance;
        // A folder that may not receive the copy is refused before anything is installed, not discovered afterwards.
        if (workDirectory is not null && Security.ValidateOutputDirectory(workDirectory).TryGetError(out WdiFailure? badTarget)) return badTarget;

        bool elevated = SystemInfo.IsElevated();
        string? stage = workDirectory ?? Path.Combine(Path.GetTempPath(), "PlugForge", Guid.NewGuid().ToString("N"));
        if (elevated && !Security.CreateAdminStagingDirectory().TryGetValue(out stage, out WdiFailure? noStage)) return noStage;
        bool stageIsOurs = elevated || workDirectory is null;

        try
        {
            if (!DriverPackager.Prepare(device, stage, infName, prepare, logger).TryGetValue(out PrepareResult? prepared, out WdiFailure? notPrepared)) return notPrepared;
            InstallOptions io = (install ?? new InstallOptions()) with
            {
                DriverPackDirectory = install?.DriverPackDirectory ?? prepare.DriverPackDirectory,
            };
            InstallResult installed = DriverInstaller.Install(device, stage, infName, io, logger);

            string? kept = null;
            if (workDirectory is not null || keepFiles)
            {
                string target = workDirectory ?? Path.Combine(Path.GetTempPath(), "PlugForge", "kept-" + Guid.NewGuid().ToString("N"));
                Result<WdiFailure> copy = string.Equals(Path.GetFullPath(target), Path.GetFullPath(stage), StringComparison.OrdinalIgnoreCase)
                    ? Result.Ok<WdiFailure>()
                    : Security.ValidateOutputDirectory(target).Bind(() => Security.SafeCopyDirectory(stage, target));
                if (copy.TryGetError(out WdiFailure? notKept))
                {
                    // Windows has already acted on the package: failing to keep a copy must not turn the install into a failure.
                    notKept = notKept.While("the driver package copy was not kept");
                    notKept.Log(logger, LogLevel.Warning);
                    prepared = prepared with { Warnings = [.. prepared.Warnings, notKept.Message] };
                }
                else kept = target;
            }
            return new WorkflowResult(prepared, installed, kept ?? stage, kept is not null);
        }
        finally
        {
            if (stageIsOurs && !(keepFiles && !elevated))
                Attempt.RemoveTemporaryDirectory(stage, logger);
        }
    });
}
