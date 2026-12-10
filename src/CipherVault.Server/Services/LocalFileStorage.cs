using CipherVault.Server.Configuration;
using Microsoft.Extensions.Options;

namespace CipherVault.Server.Services;

public sealed class LocalFileStorage(IOptions<FileStorageOptions> options, ILogger<LocalFileStorage> logger) : IFileStorage
{
    private readonly string _rootPath = options.Value.RootPath;

    public Task<string> SaveAsync(Stream source, CancellationToken cancellationToken = default) =>
        SaveAsync(source, Guid.NewGuid(), cancellationToken);

    public async Task<string> SaveAsync(Stream source, Guid fileId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();

        Directory.CreateDirectory(_rootPath);
        string key = fileId.ToString("N");
        string destination = Path.Combine(_rootPath, key);
        string temporary = Path.Combine(_rootPath, $".upload-{key}.tmp");
        bool temporaryCreated = false;

        try
        {
            await using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                bufferSize: 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                temporaryCreated = true;
                await source.CopyToAsync(output, cancellationToken).ConfigureAwait(false);
                await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: false);
            temporaryCreated = false;
            return key;
        }
        catch
        {
            if (temporaryCreated)
            {
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    logger.LogError(exception, "Could not remove the partial upload for file {FileId}.", fileId);
                }
            }

            throw;
        }
    }

    public Task<Stream> OpenReadAsync(string storageKey, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string path = GetPath(storageKey);
        if (!IsRegularFile(path))
        {
            throw new FileNotFoundException("The stored file was not found.");
        }

        Stream source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            bufferSize: 64 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        return Task.FromResult(source);
    }

    public Task DeleteAsync(string storageKey, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string path = GetPath(storageKey);
        if (IsRegularFile(path))
        {
            File.Delete(path);
        }

        return Task.CompletedTask;
    }

    public Task<bool> ExistsAsync(string storageKey, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(IsRegularFile(GetPath(storageKey)));
    }

    private string GetPath(string storageKey)
    {
        if (!Guid.TryParseExact(storageKey, "N", out Guid id) || storageKey != id.ToString("N"))
        {
            throw new ArgumentException("The storage key must be a canonical server-generated identifier.", nameof(storageKey));
        }

        return Path.Combine(_rootPath, storageKey);
    }

    private static bool IsRegularFile(string path)
    {
        try
        {
            return (File.GetAttributes(path) & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }
}
