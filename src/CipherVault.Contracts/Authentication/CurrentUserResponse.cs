namespace CipherVault.Contracts.Authentication;

public sealed record CurrentUserResponse(Guid Id, string Username, DateTime CreatedAt);
