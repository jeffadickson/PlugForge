using System.ComponentModel;
using System.Security;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;

namespace PlugForge.Core;

/// <summary>
/// Why an operation did not produce its value. Every operation that can fail returns <c>Result&lt;T, WdiFailure&gt;</c> (or
/// <c>Result&lt;WdiFailure&gt;</c> when there is no value), so the failure travels to a caller that decides: report it, fall back, or carry on
/// and say so. Nothing in PlugForge throws for an expected failure, and the RailwayForge analyzer (RF0001) breaks the build when a result is ignored.
/// </summary>
public sealed record WdiFailure(WdiError Error, string Message) : IForgeError
{
    /// <summary>The exception a Windows / .NET call threw, when the failure came from one (for the debug log only).</summary>
    public Exception? Cause { get; init; }

    /// <summary>The exit code, when the failure is a program that ran and reported an error.</summary>
    public int? ExitCode { get; init; }

    /// <summary>Stable machine-readable code: the <see cref="WdiError"/> name.</summary>
    string IForgeError.Code => Error.ToString();

    public override string ToString() => $"{Error}: {Message}";

    /// <summary>The same failure with what was being attempted in front of the message.</summary>
    public WdiFailure While(string context) => this with { Message = $"{context}: {Message}" };

    /// <summary>
    /// Turns an exception from a Windows / .NET call into a failure. This is the only place exceptions become values; see <see cref="Attempt"/>.
    /// An exception type nobody planned for keeps its type name in the message, so a programming error is reported, never disguised.
    /// </summary>
    public static WdiFailure From(Exception ex)
    {
        WdiError error = ex switch
        {
            FileNotFoundException or DirectoryNotFoundException => WdiError.NotFound,
            UnauthorizedAccessException or SecurityException or CryptographicException => WdiError.Access,
            InvalidDataException or JsonException or FormatException or ArgumentException or NotSupportedException => WdiError.InvalidParam,
            IOException => WdiError.Io,
            TimeoutException => WdiError.Timeout,
            _ => WdiError.Other,
        };
        bool planned = error != WdiError.Other || ex is Win32Exception or System.Net.Http.HttpRequestException;
        return new WdiFailure(error, planned ? ex.Message : $"{ex.GetType().Name}: {ex.Message}") { Cause = ex };
    }
}

/// <summary>The boundary to code that throws (the file system, the registry, certificate stores, processes).</summary>
public static class Attempt
{
    public static Result<T, WdiFailure> Get<T>(Func<T> call)
    {
        try { return Result.Try(call, WdiFailure.From); }
        // Result.Try lets cancellation through for callers that asked for it. Nothing here can be cancelled, so to PlugForge it is a timeout.
        catch (OperationCanceledException ex) { return WdiFailure.From(ex) with { Error = WdiError.Timeout }; }
    }

    /// <summary>As <see cref="Get{T}(Func{T})"/>, with what was being attempted in front of the message.</summary>
    public static Result<T, WdiFailure> Get<T>(string context, Func<T> call) => Get(call).MapError(f => f.While(context));

    public static Result<WdiFailure> Do(Action call) => Get(() => { call(); return Unit.Value; }).Bind(_ => Result.Ok<WdiFailure>());

    public static Result<WdiFailure> Do(string context, Action call) => Do(call).MapError(f => f.While(context));

    /// <summary>As <see cref="Do(Action)"/> for asynchronous calls (a busy clipboard, for example).</summary>
    public static async Task<Result<WdiFailure>> DoAsync(string context, Func<Task> call)
    {
        try { await call(); return Result.Ok<WdiFailure>(); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return WdiFailure.From(ex).While(context); }
    }

    /// <summary>Runs code that itself returns a result but may also hit a throwing call that nothing closer to it handled.</summary>
    public static Result<T, WdiFailure> Run<T>(Func<Result<T, WdiFailure>> call) => Get(call).Bind(inner => inner);

    /// <inheritdoc cref="Run{T}(Func{Result{T, WdiFailure}})"/>
    public static Result<WdiFailure> Run(Func<Result<WdiFailure>> call) => Get(call).Bind(inner => inner);

    /// <summary>The same boundary for front-end operations.</summary>
    public static OperationResult Operation(Func<OperationResult> call) => Get(call).Match(r => r, f => f);

    /// <summary>
    /// Removes a temporary or staging folder. A folder that stays behind never changes the outcome of the operation that used it, so the caller
    /// tolerates it by handing the failure to the log.
    /// </summary>
    public static void RemoveTemporaryDirectory(string directory, ILogger? logger) =>
        Do($"could not remove the temporary folder '{directory}'", () => { if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true); })
            .Tolerate(logger);
}

public static class ResultExtensions
{
    /// <summary>
    /// The caller's explicit decision that this step may fail without failing the operation. The failure is not lost: it is logged as a warning.
    /// </summary>
    public static void Tolerate(this Result<WdiFailure> result, ILogger? logger, LogLevel level = LogLevel.Warning)
    {
        if (result.TryGetError(out WdiFailure? f)) f.Log(logger, level);
    }

    /// <summary>As <see cref="Tolerate(Result{WdiFailure}, ILogger?, LogLevel)"/>, adding the failure to what the user is told at the end.</summary>
    public static void Tolerate(this Result<WdiFailure> result, ILogger? logger, ICollection<string> warnings)
    {
        if (!result.TryGetError(out WdiFailure? f)) return;
        f.Log(logger, LogLevel.Warning);
        warnings.Add(f.Message);
    }

    /// <summary>The value, or <paramref name="fallback"/> with the failure logged.</summary>
    public static T OrFallback<T>(this Result<T, WdiFailure> result, T fallback, ILogger? logger, LogLevel level = LogLevel.Warning)
    {
        if (result.TryGetValue(out T? value, out WdiFailure? f)) return value;
        f.Log(logger, level);
        return fallback;
    }

    internal static void Log(this WdiFailure f, ILogger? logger, LogLevel level)
    {
        logger?.Log(level, "{Message}", f.Message);
        if (f.Cause is not null) logger?.LogDebug("cause: {Cause}", f.Cause);
    }
}
