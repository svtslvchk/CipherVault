using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using CipherVault.Server.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace CipherVault.Server.Services;

public sealed class JwtTokenService : IJwtTokenService
{
    private readonly SigningCredentials _credentials;
    private readonly TimeProvider _clock;
    private readonly string _issuer;
    private readonly string _audience;
    private readonly int _expiresIn;

    public JwtTokenService(IOptions<JwtOptions> options, TimeProvider clock)
    {
        JwtOptions configuration = options.Value;
        var key = new SymmetricSecurityKey(Convert.FromBase64String(configuration.SecretKey));
        _credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
        _clock = clock;
        _issuer = configuration.Issuer;
        _audience = configuration.Audience;
        _expiresIn = checked(configuration.ExpirationMinutes * 60);
    }

    public (string AccessToken, int ExpiresIn) CreateToken(Guid userId, string username)
    {
        DateTimeOffset issuedAt = _clock.GetUtcNow();
        Claim[] claims =
        [
            new(JwtRegisteredClaimNames.Sub, userId.ToString("D")),
            new(JwtRegisteredClaimNames.UniqueName, username),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("D")),
            new(JwtRegisteredClaimNames.Iat, issuedAt.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64)
        ];
        var token = new JwtSecurityToken(
            issuer: _issuer,
            audience: _audience,
            claims: claims,
            expires: issuedAt.AddSeconds(_expiresIn).UtcDateTime,
            signingCredentials: _credentials);

        return (new JwtSecurityTokenHandler().WriteToken(token), _expiresIn);
    }
}
