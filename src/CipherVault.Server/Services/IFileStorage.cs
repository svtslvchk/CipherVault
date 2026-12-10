namespace CipherVault.Server.Services;

public interface IFileStorage
{
    Task<string> SaveAsync(Stream source, CancellationToken cancellationToken = default);
    Task<string> SaveAsync(Stream source, Guid fileId, CancellationToken cancellationToken);
    Task<Stream> OpenReadAsync(string storageKey, CancellationToken cancellationToken = default);
    Task DeleteAsync(string storageKey, CancellationToken cancellationToken = default);
    Task<bool> ExistsAsync(string storageKey, CancellationToken cancellationToken = default);
    bool StageDeletion(string storageKey);
    void RestoreStagedDeletion(string storageKey);
    void CompleteStagedDeletion(string storageKey);
}
