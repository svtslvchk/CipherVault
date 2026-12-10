namespace CipherVault.Server.Services;

public interface IPasswordHasher
{
    string HashPassword(string password);
    bool VerifyPassword(string password, string? passwordHash);
}
