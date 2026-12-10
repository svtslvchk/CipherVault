using System.IdentityModel.Tokens.Jwt;
using System.Security.Cryptography;
using CipherVault.Server.Configuration;
using CipherVault.Server.Services;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace CipherVault.Tests.Server;

public sealed class JwtTokenServiceTests
{
    [Fact]
    public void CreateToken_SignsWithHs256AndSetsOnlyTheRequiredClaims()
    {
        byte[] key = RandomNumberGenerator.GetBytes(32);
        var options = new JwtOptions
        {
            SecretKey = Convert.ToBase64String(key),
            Issuer = "CipherVault",
            Audience = "CipherVault.Client",
            ExpirationMinutes = 60
        };
        DateTimeOffset issuedAt = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        var service = new JwtTokenService(Options.Create(options), new FixedClock(issuedAt));
        Guid id = Guid.NewGuid();

        (string signed, int lifetime) = service.CreateToken(id, "alice");

        var handler = new JwtSecurityTokenHandler { MapInboundClaims = false };
        var parameters = new TokenValidationParameters
        {
            IssuerSigningKey = new SymmetricSecurityKey(key),
            ValidateIssuerSigningKey = true,
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            ValidIssuer = options.Issuer,
            ValidAudience = options.Audience,
            ClockSkew = TimeSpan.Zero
        };
        handler.ValidateToken(signed, parameters, out SecurityToken validated);
        JwtSecurityToken jwt = Assert.IsType<JwtSecurityToken>(validated);

        Assert.Equal(SecurityAlgorithms.HmacSha256, jwt.Header.Alg);
        Assert.Equal(id.ToString("D"), jwt.Subject);
        Assert.Equal("alice", jwt.Payload[JwtRegisteredClaimNames.UniqueName]);
        Assert.Equal(3600, lifetime);
        Assert.Equal(issuedAt.UtcDateTime, jwt.IssuedAt);
        Assert.Equal(issuedAt.AddHours(1).UtcDateTime, jwt.ValidTo);
        Assert.True(Guid.TryParse(jwt.Id, out _));
        Assert.Equal(new[] { "aud", "exp", "iat", "iss", "jti", "sub", "unique_name" },
            jwt.Payload.Keys.Order(StringComparer.Ordinal));

        JwtSecurityToken next = handler.ReadJwtToken(service.CreateToken(id, "alice").AccessToken);
        Assert.NotEqual(jwt.Id, next.Id);

        key[0] ^= 1;
        parameters.IssuerSigningKey = new SymmetricSecurityKey(key);
        Assert.ThrowsAny<SecurityTokenException>(() => handler.ValidateToken(signed, parameters, out _));
    }

    private sealed class FixedClock(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }
}
