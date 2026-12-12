namespace CipherVault.Client;

internal sealed class ConsoleOperationCancellation : IDisposable
{
    private readonly CancellationTokenSource _source = new();
    private readonly object _gate = new();
    private bool _disposed;

    internal ConsoleOperationCancellation()
    {
        Token = _source.Token;
        Console.CancelKeyPress += Cancel;
    }

    internal CancellationToken Token { get; }

    public void Dispose()
    {
        Console.CancelKeyPress -= Cancel;
        lock (_gate)
        {
            _disposed = true;
            _source.Dispose();
        }
    }

    private void Cancel(object? sender, ConsoleCancelEventArgs args)
    {
        lock (_gate)
        {
            if (!_disposed)
            {
                args.Cancel = true;
                _source.Cancel();
            }
        }
    }
}
