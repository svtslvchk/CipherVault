using CipherVault.Server.Services;

namespace CipherVault.Tests.Server;

public sealed class PasswordHasherTests
{
    private const string Password = "CipherVault пароль";
    private const string ReferenceHash =
        "pbkdf2-sha256$600000$AAECAwQFBgcICQoLDA0ODw==$t+a3av/ThU3O5pbgvQaZqHwbpLptrDgbkK9LG7GPoto=";

    private readonly IPasswordHasher _hasher = new PasswordHasher();

    [Fact]
    public void VerifyPassword_AcceptsTheCorrectPasswordAndMatchesTheReference()
    {
        string generated = _hasher.HashPassword(Password);

        Assert.True(_hasher.VerifyPassword(Password, generated));
        Assert.True(_hasher.VerifyPassword(Password, ReferenceHash));
    }

    [Fact]
    public void VerifyPassword_RejectsAnIncorrectPassword()
    {
        Assert.False(_hasher.VerifyPassword(Password + "!", ReferenceHash));
    }

    [Fact]
    public void HashPassword_UsesAFreshSaltAndStoresTheSpecifiedParameters()
    {
        string first = _hasher.HashPassword(Password);
        string second = _hasher.HashPassword(Password);
        string[] fields = first.Split('$');

        Assert.Equal(4, fields.Length);
        Assert.Equal("pbkdf2-sha256", fields[0]);
        Assert.Equal("600000", fields[1]);
        Assert.Equal(16, Convert.FromBase64String(fields[2]).Length);
        Assert.Equal(32, Convert.FromBase64String(fields[3]).Length);
        Assert.NotEqual(first, second);
        Assert.NotEqual(fields[2], second.Split('$')[2]);
    }

    [Fact]
    public void VerifyPassword_RejectsMalformedHashesAndUnsupportedParameters()
    {
        string?[] invalidHashes =
        [
            null,
            "",
            "pbkdf2-sha256$600000",
            ReferenceHash.Replace("pbkdf2-sha256", "pbkdf2-sha512"),
            ReferenceHash.Replace("$600000$", "$0$"),
            ReferenceHash.Replace("$600000$", "$6000000$"),
            ReferenceHash.Replace("AAEC", "!AEC"),
            ReferenceHash.Replace("Dw==$", "DwAA$"),
            ReferenceHash.Replace("t+a3", "t=a3"),
            ReferenceHash[..^4],
            ReferenceHash + "$extra"
        ];

        foreach (string? invalidHash in invalidHashes)
        {
            Assert.False(_hasher.VerifyPassword(Password, invalidHash));
        }
    }
}
