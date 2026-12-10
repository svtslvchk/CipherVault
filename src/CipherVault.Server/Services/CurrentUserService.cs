using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;

namespace CipherVault.Server.Services;

internal sealed class CurrentUserService(IHttpContextAccessor httpContextAccessor) : ICurrentUserService
{
    private ClaimsPrincipal? Principal => httpContextAccessor.HttpContext?.User;

    public bool IsAuthenticated => Principal?.Identity?.IsAuthenticated == true;
    public Guid? UserId => IsAuthenticated ? GetUserId(Principal) : null;
    public string? Username => IsAuthenticated ? Principal?.FindFirstValue(JwtRegisteredClaimNames.UniqueName) : null;

    internal static Guid? GetUserId(ClaimsPrincipal? principal) =>
        Guid.TryParse(principal?.FindFirstValue(JwtRegisteredClaimNames.Sub), out Guid id) && id != Guid.Empty ? id : null;
}
