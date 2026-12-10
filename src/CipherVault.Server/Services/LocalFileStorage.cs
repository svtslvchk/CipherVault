using CipherVault.Server.Configuration;
using Microsoft.Extensions.Options;

namespace CipherVault.Server.Services;

public sealed class LocalFileStorage(IOptions<FileStorageOptions> options, ILogger<LocalFileStorage> logger) : IFileStorage
{
    private const string PendingDeletionDirectory = ".pending-deletion";
    private const FileAttributes DirectoryFlags = FileAttributes.Directory | FileAttributes.ReparsePoint;
    private readonly string _rootPath = Path.TrimEndingDirectorySeparator(Path.GetFullPath(options.Value.RootPath));

    public Task<string> SaveAsync(Stream source, CancellationToken cancellationToken = default) =>
        SaveAsync(source, Guid.NewGuid(), cancellationToken);

    public async Task<string> SaveAsync(Stream source, Guid fileId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        cancellationToken.ThrowIfCancellationRequested();

        string key = fileId.ToString("N");
        CheckDirectoryPath(_rootPath, create: true);
        string destination = GetChildPath(_rootPath, key);
        string temporary = GetChildPath(_rootPath, $".upload-{key}.tmp");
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
            CheckDirectoryPath(_rootPath);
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
                    CheckDirectoryPath(_rootPath);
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

    public bool StageDeletion(string storageKey)
    {
        string original = GetPath(storageKey);
        if (!RequireRegularFileIfPresent(original))
        {
            return false;
        }

        string pending = GetPendingDeletionPath(original, createDirectory: true);
        File.Move(original, pending, overwrite: false);
        return true;
    }

    public void RestoreStagedDeletion(string storageKey)
    {
        string original = GetPath(storageKey);
        string pending = GetPendingDeletionPath(original);
        if (!RequireRegularFileIfPresent(pending))
        {
            throw new FileNotFoundException("The staged file was not found.");
        }

        File.Move(pending, original, overwrite: false);
    }

    public void CompleteStagedDeletion(string storageKey)
    {
        string pending = GetPendingDeletionPath(GetPath(storageKey));
        if (RequireRegularFileIfPresent(pending))
        {
            File.Delete(pending);
        }
    }

    private string GetPendingDeletionPath(string original, bool createDirectory = false)
    {
        string directory = GetChildPath(_rootPath, PendingDeletionDirectory);
        FileAttributes? attributes = GetAttributesIfPresent(directory);
        if (attributes is null && createDirectory)
        {
            Directory.CreateDirectory(directory);
            attributes = File.GetAttributes(directory);
        }

        if ((attributes & DirectoryFlags) != FileAttributes.Directory)
        {
            throw new IOException("The pending deletion path must be a regular directory.");
        }

        return GetChildPath(directory, Path.GetFileName(original));
    }

    private string GetPath(string storageKey)
    {
        if (!Guid.TryParseExact(storageKey, "N", out Guid id) || storageKey != id.ToString("N"))
        {
            throw new ArgumentException("The storage key must be a canonical server-generated identifier.", nameof(storageKey));
        }

        CheckDirectoryPath(_rootPath);
        return GetChildPath(_rootPath, storageKey);
    }

    private static string GetChildPath(string directory, string name)
    {
        string path = Path.GetFullPath(name, directory);
        if (!string.Equals(Path.GetDirectoryName(path), directory, StringComparison.Ordinal))
        {
            throw new IOException("The storage entry must be inside its assigned directory.");
        }

        return path;
    }

    private static void CheckDirectoryPath(string path, bool create = false)
    {
        string current = Path.GetPathRoot(path)!;
        foreach (string segment in path[current.Length..].Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, segment);
            FileAttributes? attributes = GetAttributesIfPresent(current);
            if (attributes is null)
            {
                if (!create)
                {
                    return;
                }

                Directory.CreateDirectory(current);
                attributes = File.GetAttributes(current);
            }

            if ((attributes.Value & DirectoryFlags) != FileAttributes.Directory)
            {
                throw new IOException("The storage path must consist of regular directories.");
            }
        }
    }

    private static bool IsRegularFile(string path) =>
        GetAttributesIfPresent(path) is { } attributes && (attributes & DirectoryFlags) == 0;

    private static bool RequireRegularFileIfPresent(string path)
    {
        if (GetAttributesIfPresent(path) is not { } attributes)
        {
            return false;
        }

        if ((attributes & DirectoryFlags) != 0)
        {
            throw new IOException("The storage entry must be a regular file.");
        }

        return true;
    }

    private static FileAttributes? GetAttributesIfPresent(string path)
    {
        try
        {
            return File.GetAttributes(path);
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}
