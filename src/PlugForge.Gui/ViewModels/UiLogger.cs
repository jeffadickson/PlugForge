using Microsoft.Extensions.Logging;

namespace PlugForge.Gui.ViewModels;

/// <summary>One line of the log drawer.</summary>
public sealed record LogEntry(string Time, LogLevel Level, string Message)
{
    public bool IsWarn => Level == LogLevel.Warning;
    public bool IsError => Level >= LogLevel.Error;
    public bool IsProblem => IsWarn || IsError;
    public bool IsInfo => !IsProblem;
}

/// <summary>ILogger that forwards formatted lines to a sink, marshalled through <c>post</c> (the UI thread).</summary>
internal sealed class UiLogger(Action<LogLevel, string> sink, Action<Action> post) : ILogger
{
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

    public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        string line = formatter(state, exception);
        if (exception is not null) line += " :: " + exception.Message;
        post(() => sink(logLevel, line));
    }

    public void Info(string m) => this.LogInformation("{Message}", m);
    public void Warn(string m) => this.LogWarning("{Message}", m);
    public void Error(string m) => this.LogError("{Message}", m);
}
