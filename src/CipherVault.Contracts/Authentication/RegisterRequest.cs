namespace CipherVault.Contracts.Authentication;

public sealed class RegisterRequest
{
    public string? Username { get; init; }
    public string? Password { get; init; }
}
