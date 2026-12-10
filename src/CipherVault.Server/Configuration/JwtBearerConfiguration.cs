using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace CipherVault.Server.Configuration;

internal static class JwtBearerConfiguration
{
    internal static void Configure(JwtBearerOptions options, IOptions<JwtOptions> configuration)
    {
        JwtOptions jwt = configuration.Value;
        options.MapInboundClaims = false;
        options.IncludeErrorDetails = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            RequireSignedTokens = true,
            ValidateIssuerSigningKey = true,
            IssuerSigningKey = new SymmetricSecurityKey(Convert.FromBase64String(jwt.SecretKey)),
            ValidAlgorithms = [SecurityAlgorithms.HmacSha256],
            ValidateIssuer = true,
            ValidIssuer = jwt.Issuer,
            ValidateAudience = true,
            ValidAudience = jwt.Audience,
            IgnoreTrailingSlashWhenValidatingAudience = false,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.Zero,
            NameClaimType = JwtRegisteredClaimNames.UniqueName
        };
        options.Events.OnTokenValidated = context =>
        {
            ClaimsPrincipal? principal = context.Principal;
            if (CurrentUserService.GetUserId(principal) is null ||
                string.IsNullOrWhiteSpace(principal?.FindFirstValue(JwtRegisteredClaimNames.UniqueName)) ||
                string.IsNullOrWhiteSpace(principal?.FindFirstValue(JwtRegisteredClaimNames.Jti)) ||
                !long.TryParse(principal?.FindFirstValue(JwtRegisteredClaimNames.Iat), NumberStyles.Integer,
                    CultureInfo.InvariantCulture, out _))
            {
                context.Fail("Invalid token claims.");
            }

            return Task.CompletedTask;
        };
    }
}
