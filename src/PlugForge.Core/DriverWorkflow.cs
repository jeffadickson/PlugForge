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
    /// Prepare errors are thrown as <see cref="WdiException"/>; install errors are reported in the result.
    /// </summary>
    public static WorkflowResult PrepareAndInstall(UsbDevice device, PrepareOptions prepare, InstallOptions? install = null,
        string? workDirectory = null, bool keepFiles = false, string infName = DefaultInfName, ILogger? logger = null)
    {
        logger ??= NullLogger.Instance;
        bool elevated = SystemInfo.IsElevated();
        string stage = elevated
            ? Security.CreateAdminStagingDirectory()
            : (workDirectory ?? Path.Combine(Path.GetTempPath(), "PlugForge", Guid.NewGuid().ToString("N")));
        bool stageIsOurs = elevated || workDirectory is null;

        try
        {
            PrepareResult prepared = DriverPackager.Prepare(device, stage, infName, prepare, logger);
            InstallOptions io = (install ?? new InstallOptions()) with
            {
                DriverPackDirectory = install?.DriverPackDirectory ?? prepare.DriverPackDirectory,
            };
            InstallResult installed = DriverInstaller.Install(device, stage, infName, io, logger);

            string? kept = null;
            if (workDirectory is not null || keepFiles)
            {
                string target = workDirectory ?? Path.Combine(Path.GetTempPath(), "PlugForge", "kept-" + Guid.NewGuid().ToString("N"));
                if (!string.Equals(Path.GetFullPath(target), Path.GetFullPath(stage), StringComparison.OrdinalIgnoreCase))
                {
                    Security.ValidateOutputDirectory(target);
                    CopyDirectory(stage, target);
                }
                kept = target;
            }
            return new WorkflowResult(prepared, installed, kept ?? stage, kept is not null);
        }
        finally
        {
            if (stageIsOurs && !(keepFiles && !elevated))
            {
                try { Directory.Delete(stage, recursive: true); }
                catch (IOException ex) { logger.LogDebug("Could not remove staging directory '{Dir}': {Message}", stage, ex.Message); }
                catch (UnauthorizedAccessException ex) { logger.LogDebug("Could not remove staging directory '{Dir}': {Message}", stage, ex.Message); }
            }
        }
    }

    /// <summary>Copies a package into a folder that may be user-writable, without following planted links (see <see cref="Security.SafeCopyDirectory"/>).</summary>
    internal static void CopyDirectory(string source, string destination) => Security.SafeCopyDirectory(source, destination);
}
