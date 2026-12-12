using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Client;

internal sealed class EncryptedFileDownload : IAsyncDisposable
{
    private readonly FileStream _container;

    private EncryptedFileDownload(FileStream container, string name) => (_container, Name) = (container, name);

    internal string Name { get; }

    internal static async Task<EncryptedFileDownload> ReceiveAsync(FilesApiClient files, Guid id, CancellationToken cancellationToken,
        string? temporaryDirectory = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        FileStream container = TemporaryContainer.Open(temporaryDirectory);
        try
        {
            string? name = await files.DownloadWithNameAsync(id, container, cancellationToken).ConfigureAwait(false);
            return new EncryptedFileDownload(container, IsSafeName(name) ? name! : $"{id:D}.bin");
        }
        catch
        {
            await container.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal string ResolveDestination(string path)
    {
        string fullPath = Path.GetFullPath(path);
        if (!Directory.Exists(fullPath) && !Path.EndsInDirectorySeparator(fullPath))
        {
            return fullPath;
        }

        string directory = Path.TrimEndingDirectorySeparator(fullPath);
        string destination = Path.GetFullPath(Name, directory);
        if (!string.Equals(Path.GetDirectoryName(destination), directory, StringComparison.Ordinal))
        {
            throw new IOException("The download name points outside the selected directory.");
        }

        return destination;
    }

    internal async Task RestoreAsync(string destinationPath, bool overwrite, Memory<char> password, CancellationToken cancellationToken)
    {
        try
        {
            _container.Position = 0;
            await StreamingFileCipher.DecryptWithPasswordAsync(_container, destinationPath, password, overwrite, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            password.Span.Clear();
        }
    }

    public ValueTask DisposeAsync() => _container.DisposeAsync();

    private static bool IsSafeName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.AsSpan().IndexOfAny("\\/:*?\"<>|") >= 0 || name.Any(char.IsControl) ||
            name.EndsWith('.') || !string.Equals(name, name.Trim(), StringComparison.Ordinal))
        {
            return false;
        }

        string stem = name.Split('.', 2)[0].TrimEnd().ToUpperInvariant();
        return stem is not ("CON" or "PRN" or "AUX" or "NUL" or "CONIN$" or "CONOUT$") &&
            !(stem.Length == 4 && (stem.StartsWith("COM", StringComparison.Ordinal) || stem.StartsWith("LPT", StringComparison.Ordinal)) &&
              stem[3] is >= '0' and <= '9' or '¹' or '²' or '³');
    }
}
