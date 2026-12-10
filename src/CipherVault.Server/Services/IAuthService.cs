using CipherVault.Contracts.Authentication;

namespace CipherVault.Server.Services;

public interface IAuthService
{
    Task<RegistrationResult> RegisterAsync(RegisterRequest request, CancellationToken cancellationToken = default);
    Task<LoginResult> LoginAsync(LoginRequest request, CancellationToken cancellationToken = default);
    Task<CurrentUserResponse?> GetUserAsync(Guid userId, CancellationToken cancellationToken = default);
}
