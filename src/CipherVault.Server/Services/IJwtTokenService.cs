namespace CipherVault.Server.Services;

public interface IJwtTokenService
{
    (string AccessToken, int ExpiresIn) CreateToken(Guid userId, string username);
}
