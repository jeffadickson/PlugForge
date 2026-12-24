global using RailwayForge;
global using static PlugForge.Tests.Expect;
using PlugForge.Core;

namespace PlugForge.Tests;

/// <summary>Assertions on results: both return what the result carried, so a test can go on with it.</summary>
public static class Expect
{
    public static T Ok<T>(Result<T, WdiFailure> result)
    {
        if (result.TryGetValue(out T? value, out WdiFailure? failure)) return value;
        throw new Xunit.Sdk.XunitException($"expected a value, got {failure}");
    }

    public static void Ok(Result<WdiFailure> result)
    {
        if (result.TryGetError(out WdiFailure? failure)) throw new Xunit.Sdk.XunitException($"expected success, got {failure}");
    }

    public static WdiFailure Fails<T>(Result<T, WdiFailure> result) =>
        result.TryGetValue(out T? value, out WdiFailure? failure) ? throw new Xunit.Sdk.XunitException($"expected a failure, got '{value}'") : failure;

    public static WdiFailure Fails(Result<WdiFailure> result) =>
        result.TryGetError(out WdiFailure? failure) ? failure : throw new Xunit.Sdk.XunitException("expected a failure, got success");
}
