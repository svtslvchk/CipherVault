using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace CipherVault.Server.Services;

public sealed class PasswordHasher : IPasswordHasher
{
    private const int Iterations = 600_000;
    private const int SaltSize = 16;
    private const int KeySize = 32;
    private const int EncodedSaltSize = ((SaltSize + 2) / 3) * 4;
    private const int EncodedKeySize = ((KeySize + 2) / 3) * 4;
    private static readonly string Prefix = $"pbkdf2-sha256${Iterations.ToString(CultureInfo.InvariantCulture)}$";

    public string HashPassword(string password)
    {
        ArgumentNullException.ThrowIfNull(password);

        Span<byte> salt = stackalloc byte[SaltSize];
        RandomNumberGenerator.Fill(salt);
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(password, salt, key, Iterations, HashAlgorithmName.SHA256);
            return $"{Prefix}{Convert.ToBase64String(salt)}${Convert.ToBase64String(key)}";
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public bool VerifyPassword(string password, string? passwordHash)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (passwordHash is null || !passwordHash.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        ReadOnlySpan<char> encoded = passwordHash.AsSpan(Prefix.Length);
        if (encoded.Length != EncodedSaltSize + 1 + EncodedKeySize || encoded[EncodedSaltSize] != '$')
        {
            return false;
        }

        Span<byte> salt = stackalloc byte[SaltSize];
        Span<byte> expected = stackalloc byte[KeySize];
        if (!Convert.TryFromBase64Chars(encoded[..EncodedSaltSize], salt, out int saltSize)
            || saltSize != SaltSize
            || !Convert.TryFromBase64Chars(encoded[(EncodedSaltSize + 1)..], expected, out int keySize)
            || keySize != KeySize)
        {
            return false;
        }

        Span<byte> actual = stackalloc byte[KeySize];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(password, salt, actual, Iterations, HashAlgorithmName.SHA256);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actual);
        }
    }
}
