using CipherVault.Contracts.Authentication;

namespace CipherVault.Server.Services;

public interface IAuthService
{
    Task<RegistrationResult> RegisterAsync(RegisterRequest request, CancellationToken cancellationToken = default);
}
