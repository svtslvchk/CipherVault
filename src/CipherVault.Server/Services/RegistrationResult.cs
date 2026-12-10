using CipherVault.Contracts.Authentication;

namespace CipherVault.Server.Services;

public sealed record RegistrationResult(RegisterResponse? Response, (string Field, string Message)? ValidationError = null)
{
    internal static RegistrationResult UsernameTaken { get; } = new(Response: null);

    internal static RegistrationResult Invalid(string field, string error) => new(null, (field, error));
}
