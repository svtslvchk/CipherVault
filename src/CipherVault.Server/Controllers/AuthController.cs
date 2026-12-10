using CipherVault.Contracts.Authentication;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Mvc;

namespace CipherVault.Server.Controllers;

[ApiController]
[Route("api/auth")]
public sealed class AuthController(IAuthService authService) : ControllerBase
{
    [HttpPost("register")]
    [ProducesResponseType<RegisterResponse>(StatusCodes.Status201Created)]
    [ProducesResponseType<ValidationProblemDetails>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ProblemDetails>(StatusCodes.Status409Conflict)]
    public async Task<ActionResult<RegisterResponse>> Register(RegisterRequest request, CancellationToken cancellationToken)
    {
        RegistrationResult result = await authService.RegisterAsync(request, cancellationToken);
        if (result.ValidationError is { } error)
        {
            ModelState.AddModelError(error.Field, error.Message);
            return ValidationProblem(ModelState);
        }

        if (result.Response is null)
        {
            return Problem(statusCode: StatusCodes.Status409Conflict, title: "Username is already taken.");
        }

        return StatusCode(StatusCodes.Status201Created, result.Response);
    }
}
