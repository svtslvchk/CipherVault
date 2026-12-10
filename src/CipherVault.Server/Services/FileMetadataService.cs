using CipherVault.Contracts.Files;
using CipherVault.Server.Data;
using Microsoft.EntityFrameworkCore;

namespace CipherVault.Server.Services;

public sealed class FileMetadataService(ApplicationDbContext db)
{
    public async Task<IReadOnlyList<FileMetadataResponse>> ListAsync(Guid ownerId, CancellationToken cancellationToken) =>
        await db.StoredFiles.AsNoTracking()
            .Where(file => file.UserId == ownerId)
            .OrderByDescending(file => file.CreatedAtUtc)
            .ThenBy(file => file.Id)
            .Select(file => new FileMetadataResponse(file.Id, Path.GetFileName(file.VirtualPath), file.SizeBytes, file.CreatedAtUtc))
            .ToListAsync(cancellationToken);
}
