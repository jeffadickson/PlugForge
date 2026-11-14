using Lacquer.Interactive;

namespace PlugForge.Tui;

/// <summary>
/// Console terminal whose blocking key read can be interrupted: background work (installs, log lines) calls
/// <see cref="Wake"/> so the host repaints without waiting for the next key press. A wake is reported to the
/// session as a harmless no-op character stroke.
/// </summary>
public sealed class WakeableTerminal : IInteractiveTerminal
{
    private readonly ConsoleTerminal _inner = new();
    private readonly object _gate = new();
    private Task<KeyStroke>? _pendingRead;
    private TaskCompletionSource _wake = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public void Wake()
    {
        lock (_gate) _wake.TrySetResult();
    }

    public async ValueTask<KeyStroke> ReadKeyAsync(CancellationToken cancellationToken = default)
    {
        Task<KeyStroke> read;
        Task wake;
        lock (_gate)
        {
            // Console.ReadKey cannot be cancelled, so one read stays in flight across wakes.
            _pendingRead ??= Task.Run(() => _inner.ReadKeyAsync(CancellationToken.None).AsTask(), CancellationToken.None);
            read = _pendingRead;
            wake = _wake.Task;
        }

        Task finished = await Task.WhenAny(read, wake).WaitAsync(cancellationToken).ConfigureAwait(false);
        if (finished == read)
        {
            lock (_gate) _pendingRead = null;
            return await read.ConfigureAwait(false);
        }

        lock (_gate) _wake = new(TaskCreationOptions.RunContinuationsAsynchronously);
        return new KeyStroke(InteractiveKey.Character, '\0');
    }

    public ValueTask WriteAsync(string value, CancellationToken cancellationToken = default) =>
        _inner.WriteAsync(value, cancellationToken);
}
