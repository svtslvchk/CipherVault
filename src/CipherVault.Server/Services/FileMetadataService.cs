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
            .Select(file => new FileMetadataResponse(file.Id, Path.GetFileName(file.VirtualPath), file.SizeBytes, file.CreatedAtUtc))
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

        return new FileMetadataResponse(id, name, file.Length, uploadedAt);
    }
}
