using System.Data;
using CipherVault.Contracts.Files;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using Microsoft.EntityFrameworkCore;

namespace CipherVault.Server.Services;

public sealed class FileMetadataService(
    ApplicationDbContext db, IFileStorage storage, TimeProvider clock, ILogger<FileMetadataService> logger)
{
    public async Task<IReadOnlyList<FileMetadataResponse>> ListAsync(Guid ownerId, CancellationToken cancellationToken) =>
        await db.StoredFiles.AsNoTracking()
            .Where(file => file.UserId == ownerId)
            .OrderByDescending(file => file.CreatedAtUtc)
            .ThenBy(file => file.Id)
            .Select(file => new FileMetadataResponse(file.Id, Path.GetFileName(file.VirtualPath), file.SizeBytes, file.CreatedAtUtc)
            {
                VirtualPath = file.VirtualPath
            })
            .ToListAsync(cancellationToken);

    internal async Task<(Stream Content, string Name)?> OpenDownloadAsync(
        Guid ownerId, Guid fileId, CancellationToken cancellationToken)
    {
        var metadata = await db.StoredFiles.AsNoTracking()
            .Where(file => file.Id == fileId && file.UserId == ownerId)
            .Select(file => new { file.StorageKey, file.VirtualPath })
            .SingleOrDefaultAsync(cancellationToken);

        if (metadata is null)
        {
            return null;
        }

        string name = Path.GetFileName(VirtualFilePath.Normalize(metadata.VirtualPath));
        Stream content = await storage.OpenReadAsync(metadata.StorageKey, cancellationToken);
        return (content, name);
    }

    internal async Task<FileMetadataResponse> UploadAsync(
        Guid ownerId, string name, IFormFile file, CancellationToken cancellationToken)
    {
        Guid id = Guid.NewGuid();
        await using Stream source = file.OpenReadStream();
        string storageKey = await storage.SaveAsync(source, id, cancellationToken);

        DateTime uploadedAt = clock.GetUtcNow().UtcDateTime;
        var storedFile = new StoredFile
        {
            Id = id,
            UserId = ownerId,
            VirtualPath = $"/{id:N}/{name}",
            StorageKey = storageKey,
            SizeBytes = file.Length,
            CreatedAtUtc = uploadedAt,
            UpdatedAtUtc = uploadedAt
        };

        try
        {
            db.StoredFiles.Add(storedFile);
            await db.SaveChangesAsync(cancellationToken);
        }
        catch
        {
            try
            {
                await storage.DeleteAsync(storageKey, CancellationToken.None);
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "Could not remove file {FileId} after saving its metadata failed.", id);
            }

            throw;
        }

        return new FileMetadataResponse(id, name, file.Length, uploadedAt) { VirtualPath = storedFile.VirtualPath };
    }

    internal async Task<bool> DeleteAsync(Guid ownerId, Guid fileId, CancellationToken cancellationToken)
    {
        // SQLite takes the write lock before the lookup, so another delete observes the committed result.
        await using var transaction = await db.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);
        StoredFile? file = await db.StoredFiles.SingleOrDefaultAsync(
            stored => stored.Id == fileId && stored.UserId == ownerId, cancellationToken);
        if (file is null)
        {
            return false;
        }

        cancellationToken.ThrowIfCancellationRequested();
        bool staged = storage.StageDeletion(file.StorageKey);
        if (!staged)
        {
            logger.LogWarning("File {FileId} is missing from storage. Removing its metadata.", fileId);
        }

        try
        {
            db.StoredFiles.Remove(file);
            await db.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        catch
        {
            if (staged)
            {
                try
                {
                    storage.RestoreStagedDeletion(file.StorageKey);
                }
                catch (Exception exception)
                {
                    logger.LogError(exception, "Could not restore file {FileId} after its metadata could not be deleted.", fileId);
                }
            }

            throw;
        }

        if (staged)
        {
            try
            {
                storage.CompleteStagedDeletion(file.StorageKey);
            }
            catch (Exception exception)
            {
                logger.LogError(exception, "Could not remove the staged file {FileId} after deleting its metadata.", fileId);
            }
        }

        return true;
    }
}
