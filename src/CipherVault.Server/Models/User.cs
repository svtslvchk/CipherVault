namespace CipherVault.Server.Models;

public sealed class User
{
    public Guid Id { get; set; }
    public required string Username { get; set; }
    public required string PasswordHash { get; set; }
    public DateTime CreatedAtUtc { get; set; }

    public ICollection<StoredFile> Files { get; } = new List<StoredFile>();
}
