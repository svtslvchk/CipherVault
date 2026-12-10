using System.Text;
using CipherVault.Contracts.Authentication;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CipherVault.Server.Services;

public sealed class AuthService(ApplicationDbContext db, IPasswordHasher passwordHasher) : IAuthService
{
    private const int SqliteUniqueConstraint = 2067;

    public async Task<RegistrationResult> RegisterAsync(RegisterRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!UsernameNormalizer.TryNormalize(request.Username, out string? username))
        {
            return RegistrationResult.Invalid(nameof(request.Username), "Username must contain 3 to 50 characters after normalization.");
        }

        if (request.Password is not { Length: >= 15 and <= 128 } password)
        {
            return RegistrationResult.Invalid(nameof(request.Password), "Password must contain 15 to 128 characters.");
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
}
