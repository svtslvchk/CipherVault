namespace CipherVault.Server.Models;

public sealed class StoredFile
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public required string VirtualPath { get; set; }
    public required string StorageKey { get; set; }
    public long SizeBytes { get; set; }
    public DateTime CreatedAtUtc { get; set; }
    public DateTime UpdatedAtUtc { get; set; }

    public User User { get; set; } = null!;
}
