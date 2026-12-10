namespace CipherVault.Contracts.Authentication;

public sealed record RegisterResponse(Guid Id, string Username, DateTime CreatedAt);
