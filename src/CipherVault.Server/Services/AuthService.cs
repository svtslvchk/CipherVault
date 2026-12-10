using System.Text;
using CipherVault.Contracts.Authentication;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CipherVault.Server.Services;

public sealed class AuthService(ApplicationDbContext db, IPasswordHasher passwordHasher, IJwtTokenService tokenService) : IAuthService
{
    private const int SqliteUniqueConstraint = 2067;
    private const int MinimumPasswordLength = 15;
    private const int MaximumPasswordLength = 128;
    private const string UsernameLengthError = "Username must contain 3 to 50 characters after normalization.";
    private const string PasswordLengthError = "Password must contain 15 to 128 characters.";
    private const string MissingUserPasswordHash =
        "pbkdf2-sha256$600000$AAECAwQFBgcICQoLDA0ODw==$t+a3av/ThU3O5pbgvQaZqHwbpLptrDgbkK9LG7GPoto=";

    public async Task<RegistrationResult> RegisterAsync(RegisterRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!UsernameNormalizer.TryNormalize(request.Username, out string? username))
        {
            return RegistrationResult.Invalid(nameof(request.Username), UsernameLengthError);
        }

        if (request.Password is not { Length: >= MinimumPasswordLength and <= MaximumPasswordLength } password)
        {
            return RegistrationResult.Invalid(nameof(request.Password), PasswordLengthError);
        }

        if (await db.Users.AnyAsync(user => user.Username == username, cancellationToken))
        {
            return RegistrationResult.UsernameTaken;
        }

        string passwordHash;
        try
        {
            passwordHash = passwordHasher.HashPassword(password);
        }
        catch (EncoderFallbackException)
        {
            return RegistrationResult.Invalid(nameof(request.Password), "Password contains invalid text.");
        }

        var user = new User
        {
            Id = Guid.NewGuid(),
            Username = username,
            PasswordHash = passwordHash,
            CreatedAtUtc = DateTime.UtcNow
        };
        db.Users.Add(user);
        try
        {
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception) when (exception.InnerException is SqliteException
            {
                SqliteExtendedErrorCode: SqliteUniqueConstraint
            }
            && exception.Entries.Count == 1
            && ReferenceEquals(exception.Entries[0].Entity, user))
        {
            db.Entry(user).State = EntityState.Detached;
            return RegistrationResult.UsernameTaken;
        }

        return new RegistrationResult(new RegisterResponse(user.Id, user.Username, user.CreatedAtUtc));
    }

    public async Task<LoginResult> LoginAsync(LoginRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!UsernameNormalizer.TryNormalize(request.Username, out string? username))
        {
            return LoginResult.Invalid(nameof(request.Username), UsernameLengthError);
        }

        if (request.Password is not { Length: >= MinimumPasswordLength and <= MaximumPasswordLength } password)
        {
            return LoginResult.Invalid(nameof(request.Password), PasswordLengthError);
        }

        User? user = await db.Users.AsNoTracking().SingleOrDefaultAsync(
            user => user.Username == username, cancellationToken);
        bool verified = passwordHasher.VerifyPassword(password, user?.PasswordHash ?? MissingUserPasswordHash);
        if (!verified || user is null)
        {
            return LoginResult.Unauthorized;
        }

        (string accessToken, int expiresIn) = tokenService.CreateToken(user.Id, user.Username);
        return new LoginResult(new LoginResponse(accessToken, "Bearer", expiresIn));
    }

    public Task<CurrentUserResponse?> GetUserAsync(Guid userId, CancellationToken cancellationToken = default) =>
        db.Users.AsNoTracking()
            .Where(user => user.Id == userId)
            .Select(user => new CurrentUserResponse(user.Id, user.Username, user.CreatedAtUtc))
            .SingleOrDefaultAsync(cancellationToken);
}
