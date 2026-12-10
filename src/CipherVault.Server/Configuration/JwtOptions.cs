using System.Security.Cryptography;

namespace CipherVault.Server.Configuration;

public sealed class JwtOptions
{
    public const string SectionName = "Jwt";
    private const int MinimumKeySize = 32;

    public string SecretKey { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public string Audience { get; set; } = string.Empty;
    public int ExpirationMinutes { get; set; }

    internal static bool HasValidSecretKey(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        try
        {
            byte[] key = Convert.FromBase64String(value);
            CryptographicOperations.ZeroMemory(key);
            return key.Length >= MinimumKeySize;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
