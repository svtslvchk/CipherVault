namespace CipherVault.Contracts.Files;

public sealed record FileMetadataResponse(Guid Id, string Name, long SizeBytes, DateTime UploadedAtUtc)
{
    public string VirtualPath { get; init; } = string.Empty;
}
