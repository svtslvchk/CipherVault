using System.Text.Json;
using CipherVault.Contracts.Authentication;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using CipherVault.Server.Services;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace CipherVault.Tests.Server;

public sealed class AuthServiceTests : IAsyncLifetime
{
    private const string Password = "  fixture password with spaces  ";
    private readonly SqliteConnection _connection = new("Data Source=:memory:;Foreign Keys=True");

    [Fact]
    public async Task RegisterAsync_StoresOnlyTheHashAndReturnsThePublicFields()
    {
        await using var db = CreateContext();
        var hasher = new PasswordHasher();
        IAuthService service = new AuthService(db, hasher, new TestTokenService());

        RegistrationResult result = await service.RegisterAsync(new RegisterRequest
        {
            Username = "  Cafe\u0301  ",
            Password = Password
        });

        RegisterResponse response = Assert.IsType<RegisterResponse>(result.Response);
        Assert.Null(result.ValidationError);
        db.ChangeTracker.Clear();
        User saved = await db.Users.SingleAsync();

        Assert.Equal("Caf\u00E9", saved.Username);
        Assert.Equal(saved.Id, response.Id);
        Assert.Equal(saved.Username, response.Username);
        Assert.Equal(saved.CreatedAtUtc, response.CreatedAt);
        Assert.Equal(DateTimeKind.Utc, response.CreatedAt.Kind);
        Assert.StartsWith("pbkdf2-sha256$600000$", saved.PasswordHash);
        Assert.DoesNotContain(Password, saved.PasswordHash);
        Assert.True(hasher.VerifyPassword(Password, saved.PasswordHash));
        Assert.False(hasher.VerifyPassword(Password.Trim(), saved.PasswordHash));

        JsonElement json = JsonSerializer.SerializeToElement(response, JsonSerializerOptions.Web);
        Assert.Equal(new[] { "createdAt", "id", "username" }, json.EnumerateObject().Select(property => property.Name).Order());
    }

    [Fact]
    public async Task RegisterAsync_RejectsAnExistingNormalizedUsernameBeforeHashing()
    {
        await using var db = CreateContext();
        var hasher = new TestPasswordHasher();
        IAuthService service = new AuthService(db, hasher, new TestTokenService());

        RegistrationResult first = await service.RegisterAsync(new RegisterRequest { Username = "  Cafe\u0301 ", Password = Password });
        RegistrationResult second = await service.RegisterAsync(new RegisterRequest { Username = "Caf\u00E9", Password = Password });

        Assert.NotNull(first.Response);
        Assert.Null(second.Response);
        Assert.Null(second.ValidationError);
        Assert.Equal(1, hasher.Calls);
        Assert.Equal(1, await db.Users.CountAsync());
    }

    [Fact]
    public async Task RegisterAsync_RejectsInvalidInputsBeforeHashing()
    {
        await using var db = CreateContext();
        var hasher = new TestPasswordHasher();
        IAuthService service = new AuthService(db, hasher, new TestTokenService());
        (string? Username, string? Password, string Field)[] cases =
        [
            ("   ", Password, "Username"),
            (" ab ", Password, "Username"),
            (new string('a', 51), Password, "Username"),
            ("valid-user", "", "Password"),
            ("valid-user", new string('p', 14), "Password"),
            ("valid-user", new string('p', 129), "Password")
        ];

        foreach (var (username, password, field) in cases)
        {
            RegistrationResult result = await service.RegisterAsync(new RegisterRequest
            {
                Username = username,
                Password = password
            });

            Assert.Null(result.Response);
            Assert.Equal(field, result.ValidationError?.Field);
        }

        Assert.Equal(0, hasher.Calls);
        Assert.Empty(await db.Users.ToListAsync());
    }

    [Fact]
    public async Task RegisterAsync_HandlesACompetingInsertAfterTheAvailabilityCheck()
    {
        await using var db = CreateContext();
        Guid winner = Guid.NewGuid();
        var hasher = new TestPasswordHasher(() =>
        {
            using ApplicationDbContext competing = CreateContext();
            competing.Users.Add(new User
            {
                Id = winner,
                Username = "alice",
                PasswordHash = "fixture-hash",
                CreatedAtUtc = DateTime.UtcNow
            });
            competing.SaveChanges();
        });
        IAuthService service = new AuthService(db, hasher, new TestTokenService());

        RegistrationResult result = await service.RegisterAsync(new RegisterRequest { Username = "alice", Password = Password });

        Assert.Null(result.Response);
        Assert.Null(result.ValidationError);
        Assert.Equal(1, hasher.Calls);
        Assert.Empty(db.ChangeTracker.Entries<User>());
        Assert.Equal(winner, (await db.Users.SingleAsync()).Id);
    }

    [Fact]
    public async Task LoginAsync_VerifiesTheOriginalPasswordAndUsesTheNormalizedUsername()
    {
        await using var db = CreateContext();
        var tokens = new TestTokenService();
        IAuthService service = new AuthService(db, new PasswordHasher(), tokens);
        RegistrationResult registration = await service.RegisterAsync(new RegisterRequest
        {
            Username = "Cafe\u0301",
            Password = Password
        });

        LoginResult login = await service.LoginAsync(new LoginRequest { Username = "  Caf\u00E9  ", Password = Password });

        LoginResponse response = Assert.IsType<LoginResponse>(login.Response);
        Assert.Null(login.ValidationError);
        Assert.Equal(new LoginResponse("fixture-token", "Bearer", 3600), response);
        Assert.Equal((registration.Response!.Id, "Caf\u00E9"), Assert.Single(tokens.Requests));
    }

    [Fact]
    public async Task LoginAsync_ChecksOneHashAndReturnsTheSameFailureForMissingAndExistingUsers()
    {
        await using var db = CreateContext();
        var hasher = new TestPasswordHasher();
        var tokens = new TestTokenService();
        IAuthService service = new AuthService(db, hasher, tokens);
        await service.RegisterAsync(new RegisterRequest { Username = "alice", Password = Password });

        LoginResult wrong = await service.LoginAsync(new LoginRequest { Username = "alice", Password = Password + "!" });
        LoginResult missing = await service.LoginAsync(new LoginRequest { Username = "other", Password = Password + "!" });

        Assert.Equal(wrong, missing);
        Assert.Null(wrong.Response);
        Assert.Null(wrong.ValidationError);
        Assert.Equal(2, hasher.CheckedHashes.Count);
        Assert.Equal("fixture-hash", hasher.CheckedHashes[0]);
        Assert.StartsWith("pbkdf2-sha256$600000$", hasher.CheckedHashes[1]);
        Assert.Empty(tokens.Requests);
    }

    [Fact]
    public async Task LoginAsync_RejectsInvalidInputBeforeCheckingCredentials()
    {
        await using var db = CreateContext();
        var hasher = new TestPasswordHasher();
        var tokens = new TestTokenService();
        IAuthService service = new AuthService(db, hasher, tokens);

        LoginResult invalid = await service.LoginAsync(new LoginRequest { Username = "alice", Password = "short" });

        Assert.Null(invalid.Response);
        Assert.Equal("Password", invalid.ValidationError?.Field);
        Assert.Empty(hasher.CheckedHashes);
        Assert.Empty(tokens.Requests);
    }

    public async Task InitializeAsync()
    {
        await _connection.OpenAsync();
        await using var db = CreateContext();
        await db.Database.MigrateAsync();
    }

    public Task DisposeAsync() => _connection.DisposeAsync().AsTask();

    private ApplicationDbContext CreateContext() =>
        new(new DbContextOptionsBuilder<ApplicationDbContext>().UseSqlite(_connection).Options);

    private sealed class TestPasswordHasher(Action? onHash = null) : IPasswordHasher
    {
        public int Calls { get; private set; }
        public List<string?> CheckedHashes { get; } = [];

        public string HashPassword(string password)
        {
            Calls++;
            onHash?.Invoke();
            return "fixture-hash";
        }

        public bool VerifyPassword(string password, string? passwordHash)
        {
            CheckedHashes.Add(passwordHash);
            return false;
        }
    }

    private sealed class TestTokenService : IJwtTokenService
    {
        public List<(Guid Id, string Username)> Requests { get; } = [];

        public (string AccessToken, int ExpiresIn) CreateToken(Guid userId, string username)
        {
            Requests.Add((userId, username));
            return ("fixture-token", 3600);
        }
    }
}
