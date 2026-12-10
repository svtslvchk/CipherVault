namespace CipherVault.Contracts.Authentication;

public sealed record LoginResponse(string AccessToken, string TokenType, int ExpiresIn);
