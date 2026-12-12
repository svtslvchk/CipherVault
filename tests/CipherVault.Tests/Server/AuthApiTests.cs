using System.Globalization;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using CipherVault.Contracts.Authentication;
using CipherVault.Server.Configuration;
using CipherVault.Server.Controllers;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace CipherVault.Tests.Server;

public sealed class AuthApiTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private const string Password = "  CipherVault test password  ";

    [Fact]
    public async Task Health_ReturnsHealthyWithoutCredentials()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage response = await client.GetAsync("/api/health");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(new HealthResponse("Healthy"), await response.Content.ReadFromJsonAsync<HealthResponse>());
    }

    [Fact]
    public async Task RegisterLoginAndGetCurrentUser_ReturnOnlyPublicFields()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage registration = await PostCredentialsAsync(client, "register", "  Cafe\u0301  ", Password);
        Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
        CurrentUserResponse registered = await ReadPublicUserAsync(registration);
        Assert.Equal("Café", registered.Username);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        User stored = await db.Users.AsNoTracking().SingleAsync(user => user.Id == registered.Id);
        var hasher = scope.ServiceProvider.GetRequiredService<IPasswordHasher>();
        Assert.NotEqual(Password, stored.PasswordHash);
        Assert.StartsWith("pbkdf2-sha256$", stored.PasswordHash);
        Assert.True(hasher.VerifyPassword(Password, stored.PasswordHash));

        LoginResponse login = await LoginAsync(client, registered.Username, Password);
        using HttpResponseMessage response = await GetMeAsync(client, login.AccessToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(registered, await ReadPublicUserAsync(response));
    }

    [Fact]
    public async Task Register_RejectsDuplicateNormalizedUsername()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage registration = await PostCredentialsAsync(client, "register", "  duplicate-user  ", Password);
        Assert.Equal(HttpStatusCode.Created, registration.StatusCode);

        using HttpResponseMessage duplicate = await PostCredentialsAsync(client, "register", "duplicate-user", Password);

        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
    }

    [Theory]
    [InlineData("register", "  ", Password)]
    [InlineData("register", "valid-name", "short")]
    [InlineData("login", "valid-name", "short")]
    public async Task AuthEndpoints_RejectInvalidInput(string route, string username, string password)
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage response = await PostCredentialsAsync(client, route, username, password);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Login_ReturnsSameUnauthorizedErrorForWrongPasswordAndUnknownUser()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage wrongPassword = await PostCredentialsAsync(client, "login", AuthApiFactory.TokenUsername, "Different test password");
        using HttpResponseMessage unknown = await PostCredentialsAsync(client, "login", "missing-account", Password);

        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        using JsonDocument wrongBody = await ReadJsonAsync(wrongPassword);
        using JsonDocument unknownBody = await ReadJsonAsync(unknown);
        Assert.Equal(PublicError(wrongBody.RootElement), PublicError(unknownBody.RootElement));
        Assert.Equal(new[] { "status", "title", "type" }, PublicError(wrongBody.RootElement).Select(x => x.Name));
    }

    [Fact]
    public async Task GetMe_RejectsMissingToken()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage response = await GetMeAsync(client, null);

        AssertBearerChallenge(response);
    }

    [Theory]
    [InlineData(InvalidToken.Expired)]
    [InlineData(InvalidToken.BadSignature)]
    [InlineData(InvalidToken.WrongIssuer)]
    [InlineData(InvalidToken.WrongAudience)]
    [InlineData(InvalidToken.Unsigned)]
    [InlineData(InvalidToken.OtherAlgorithm)]
    [InlineData(InvalidToken.MissingExpiration)]
    [InlineData(InvalidToken.MissingSubject)]
    [InlineData(InvalidToken.InvalidSubject)]
    [InlineData(InvalidToken.EmptyGuidSubject)]
    [InlineData(InvalidToken.MissingUsername)]
    [InlineData(InvalidToken.MissingTokenId)]
    [InlineData(InvalidToken.MissingIssuedAt)]
    public async Task GetMe_RejectsInvalidToken(InvalidToken invalid)
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage response = await GetMeAsync(client, factory.CreateToken(invalid));

        AssertBearerChallenge(response);
    }

    [Fact]
    public async Task GetMe_RejectsValidTokenWhenUserWasDeleted()
    {
        const string username = "deleted-account";
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage registration = await PostCredentialsAsync(client, "register", username, Password);
        Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
        CurrentUserResponse registered = await ReadPublicUserAsync(registration);
        LoginResponse login = await LoginAsync(client, username, Password);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        Assert.Equal(1, await db.Users.Where(user => user.Id == registered.Id).ExecuteDeleteAsync());

        using HttpResponseMessage response = await GetMeAsync(client, login.AccessToken);
        AssertBearerChallenge(response);
    }

    [Fact]
    public async Task OpenApi_RequiresBearerOnlyForProtectedOperations()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage response = await client.GetAsync("/openapi/v1.json");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument document = await ReadJsonAsync(response);

        JsonElement scheme = document.RootElement.GetProperty("components").GetProperty("securitySchemes").GetProperty("Bearer");
        Assert.Equal("http", scheme.GetProperty("type").GetString());
        Assert.Equal("bearer", scheme.GetProperty("scheme").GetString());
        Assert.Equal("JWT", scheme.GetProperty("bearerFormat").GetString());
        JsonElement paths = document.RootElement.GetProperty("paths");
        JsonElement me = paths.GetProperty("/api/auth/me").GetProperty("get");
        Assert.True(me.GetProperty("security")[0].TryGetProperty("Bearer", out _));
        Assert.False(document.RootElement.TryGetProperty("security", out _));
        Assert.False(paths.GetProperty("/api/auth/register").GetProperty("post").TryGetProperty("security", out _));
        Assert.False(paths.GetProperty("/api/auth/login").GetProperty("post").TryGetProperty("security", out _));
    }

    private static Task<HttpResponseMessage> PostCredentialsAsync(HttpClient client, string route, string username, string password) =>
        client.PostAsJsonAsync($"/api/auth/{route}", new { username, password });

    private static async Task<LoginResponse> LoginAsync(HttpClient client, string username, string password)
    {
        using HttpResponseMessage response = await PostCredentialsAsync(client, "login", username, password);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument json = await ReadJsonAsync(response);
        Assert.Equal(new[] { "accessToken", "expiresIn", "tokenType" }, PropertyNames(json.RootElement));
        LoginResponse login = Assert.IsType<LoginResponse>(json.RootElement.Deserialize<LoginResponse>(JsonSerializerOptions.Web));
        Assert.Equal("Bearer", login.TokenType);
        Assert.Equal(3600, login.ExpiresIn);
        Assert.False(string.IsNullOrWhiteSpace(login.AccessToken));
        return login;
    }

    private static async Task<HttpResponseMessage> GetMeAsync(HttpClient client, string? token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/auth/me");
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return await client.SendAsync(request);
    }

    private static void AssertBearerChallenge(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
    }

    private static async Task<CurrentUserResponse> ReadPublicUserAsync(HttpResponseMessage response)
    {
        using JsonDocument json = await ReadJsonAsync(response);
        Assert.Equal(new[] { "createdAt", "id", "username" }, PropertyNames(json.RootElement));
        CurrentUserResponse user = Assert.IsType<CurrentUserResponse>(json.RootElement.Deserialize<CurrentUserResponse>(JsonSerializerOptions.Web));
        Assert.NotEqual(Guid.Empty, user.Id);
        Assert.Equal(DateTimeKind.Utc, user.CreatedAt.Kind);
        return user;
    }

    private static async Task<JsonDocument> ReadJsonAsync(HttpResponseMessage response) =>
        JsonDocument.Parse(await response.Content.ReadAsStringAsync());

    private static IEnumerable<string> PropertyNames(JsonElement json) =>
        json.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal);

    private static (string Name, string Value)[] PublicError(JsonElement json) => json.EnumerateObject()
        .Where(property => property.Name != "traceId")
        .Select(property => (property.Name, property.Value.GetRawText()))
        .OrderBy(property => property.Name, StringComparer.Ordinal).ToArray();

    public enum InvalidToken
    {
        Expired, BadSignature, WrongIssuer, WrongAudience, Unsigned, OtherAlgorithm, MissingExpiration,
        MissingSubject, InvalidSubject, EmptyGuidSubject, MissingUsername, MissingTokenId, MissingIssuedAt
    }
}

public class AuthApiFactory : WebApplicationFactory<AuthController>, IAsyncLifetime
{
    internal const string TokenUsername = "token-owner";
    internal const string TokenPassword = "Isolated test password";
    private const string Issuer = "CipherVault";
    private const string Audience = "CipherVault.Client";
    private readonly byte[] _key = RandomNumberGenerator.GetBytes(64);
    private readonly SqliteConnection _database = new($"Data Source=auth-{Guid.NewGuid():N};Mode=Memory;Cache=Shared;Pooling=False;Foreign Keys=True");
    private readonly DirectoryInfo _storage = Directory.CreateTempSubdirectory("ciphervault-api-");
    private Guid _tokenUserId;

    internal string StoragePath => _storage.FullName;

    protected override void ConfigureWebHost(IWebHostBuilder builder) => builder.UseEnvironment(Environments.Development);

    protected override IHost CreateHost(IHostBuilder builder)
    {
        builder.ConfigureHostConfiguration(config => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["ConnectionStrings:DefaultConnection"] = _database.ConnectionString,
            ["FileStorage:RootPath"] = StoragePath,
            ["Jwt:SecretKey"] = Convert.ToBase64String(_key),
            ["Jwt:Issuer"] = Issuer,
            ["Jwt:Audience"] = Audience,
            ["Jwt:ExpirationMinutes"] = "60"
        }));
        return base.CreateHost(builder);
    }

    async Task IAsyncLifetime.InitializeAsync()
    {
        await _database.OpenAsync();
        await using var scope = Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var configuration = new SqliteConnectionStringBuilder(db.Database.GetConnectionString());
        Assert.Equal(SqliteOpenMode.Memory, configuration.Mode);
        Assert.Equal(new SqliteConnectionStringBuilder(_database.ConnectionString).DataSource, configuration.DataSource);
        Assert.Equal(StoragePath, scope.ServiceProvider.GetRequiredService<IOptions<FileStorageOptions>>().Value.RootPath);
        await db.Database.MigrateAsync();
        var auth = scope.ServiceProvider.GetRequiredService<IAuthService>();
        RegistrationResult registration = await auth.RegisterAsync(new RegisterRequest
        {
            Username = TokenUsername,
            Password = TokenPassword
        });
        _tokenUserId = Assert.IsType<RegisterResponse>(registration.Response).Id;
    }

    async Task IAsyncLifetime.DisposeAsync()
    {
        try
        {
            await DisposeAsync();
        }
        finally
        {
            try
            {
                await _database.DisposeAsync();
            }
            finally
            {
                _storage.Delete(recursive: true);
            }
        }
    }

    internal string CreateToken(AuthApiTests.InvalidToken invalid)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var claims = new List<Claim>
        {
            new(JwtRegisteredClaimNames.Sub, _tokenUserId.ToString("D")),
            new(JwtRegisteredClaimNames.UniqueName, TokenUsername),
            new(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString("D")),
            new(JwtRegisteredClaimNames.Iat, now.AddMinutes(-1).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64)
        };
        switch (invalid)
        {
            case AuthApiTests.InvalidToken.MissingSubject: claims.RemoveAt(0); break;
            case AuthApiTests.InvalidToken.InvalidSubject: claims[0] = new Claim(JwtRegisteredClaimNames.Sub, "invalid-id"); break;
            case AuthApiTests.InvalidToken.EmptyGuidSubject: claims[0] = new Claim(JwtRegisteredClaimNames.Sub, Guid.Empty.ToString("D")); break;
            case AuthApiTests.InvalidToken.MissingUsername: claims.RemoveAt(1); break;
            case AuthApiTests.InvalidToken.MissingTokenId: claims.RemoveAt(2); break;
            case AuthApiTests.InvalidToken.MissingIssuedAt: claims.RemoveAt(3); break;
        }

        byte[] key = invalid == AuthApiTests.InvalidToken.BadSignature ? RandomNumberGenerator.GetBytes(_key.Length) : _key;
        string algorithm = invalid == AuthApiTests.InvalidToken.OtherAlgorithm ? SecurityAlgorithms.HmacSha384 : SecurityAlgorithms.HmacSha256;
        SigningCredentials? signing = invalid == AuthApiTests.InvalidToken.Unsigned
            ? null : new SigningCredentials(new SymmetricSecurityKey(key), algorithm);
        DateTime? expiration = invalid switch
        {
            AuthApiTests.InvalidToken.Expired => now.AddSeconds(-10).UtcDateTime,
            AuthApiTests.InvalidToken.MissingExpiration => null,
            _ => now.AddMinutes(10).UtcDateTime
        };
        var token = new JwtSecurityToken(
            issuer: invalid == AuthApiTests.InvalidToken.WrongIssuer ? "WrongIssuer" : Issuer,
            audience: invalid == AuthApiTests.InvalidToken.WrongAudience ? "WrongAudience" : Audience,
            claims: claims,
            expires: expiration,
            signingCredentials: signing);
        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
