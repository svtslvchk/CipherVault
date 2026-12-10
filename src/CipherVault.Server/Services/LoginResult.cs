using CipherVault.Contracts.Authentication;

namespace CipherVault.Server.Services;

public sealed record LoginResult(LoginResponse? Response, (string Field, string Message)? ValidationError = null)
{
    internal static LoginResult Unauthorized { get; } = new(Response: null);

    internal static LoginResult Invalid(string field, string error) => new(null, (field, error));
}
