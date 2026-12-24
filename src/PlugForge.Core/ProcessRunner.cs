using System.Diagnostics;

namespace PlugForge.Core;

/// <summary>What a console program printed (stdout, then stderr) and how it exited.</summary>
public sealed record ProcessOutput(int ExitCode, string Output);

/// <summary>Runs an in-box console program and captures its output. A program that cannot be started is a failure; its exit code is a value.</summary>
internal static class ProcessRunner
{
    public static Result<ProcessOutput, WdiFailure> Run(string program, IEnumerable<string> args, string? workingDirectory = null) =>
        Attempt.Run<ProcessOutput>(() =>
        {
            var psi = new ProcessStartInfo(program)
            {
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                WorkingDirectory = workingDirectory ?? "",
            };
            foreach (string a in args) psi.ArgumentList.Add(a);     // argument list: no shell, no injection
            using Process? p = Process.Start(psi);
            if (p is null) return new WdiFailure(WdiError.Other, $"{Path.GetFileName(program)} did not start");
            Task<string> errors = p.StandardError.ReadToEndAsync();  // both pipes are drained at once, so neither can fill up and block the program
            string output = p.StandardOutput.ReadToEnd();
            output += errors.GetAwaiter().GetResult();
            p.WaitForExit();
            return new ProcessOutput(p.ExitCode, output.Trim());
        });
}
