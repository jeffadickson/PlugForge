using System.Runtime.CompilerServices;

// Tests mutate process-wide state (environment variables, the active policy), so run them one at a time.
[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace PlugForge.Tests;

internal static class TestSetup
{
    /// <summary>Keeps the test run from writing entries into the developer's real audit log.</summary>
    [ModuleInitializer]
    internal static void Init()
    {
        string dir = Path.Combine(Path.GetTempPath(), "PlugForgeTestAudit");
        Directory.CreateDirectory(dir);
        Environment.SetEnvironmentVariable("PLUGFORGE_AUDIT", Path.Combine(dir, "audit.jsonl"));
        PlugForge.Core.AuditLog.RequireProtectedAnchor = false;   // the temp audit file is user-owned in tests
    }
}
