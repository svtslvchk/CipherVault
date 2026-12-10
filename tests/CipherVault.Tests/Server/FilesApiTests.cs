using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using CipherVault.Contracts.Files;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using CipherVault.Server.Services;
using Microsoft.Extensions.DependencyInjection;

namespace CipherVault.Tests.Server;

public sealed class FilesApiTests(AuthApiFactory factory) : IClassFixture<AuthApiFactory>
{
    private static readonly DateTime UploadTime = new(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc);

    [Fact]
    public async Task GetFiles_ReturnsOwnMetadataNewestFirst()
    {
        StoredFile older = CreateFile("/documents/old.cv", 128, UploadTime);
        older.UpdatedAtUtc = UploadTime.AddDays(3);
        StoredFile newer = CreateFile("/documents/reports/résumé.cv", 256, UploadTime.AddDays(1));
        User owner = CreateUser("list-owner", older, newer);
        User other = CreateUser("list-other", CreateFile("/documents/reports/résumé.cv", 512, UploadTime.AddDays(2)));
        string token = await SaveUsersAndIssueTokenAsync(owner, other);
        using HttpClient client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, $"/api/files?userId={other.Id}");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Collection(body.RootElement.EnumerateArray(),
            item => AssertMetadata(item, new FileMetadataResponse(newer.Id, "résumé.cv", 256, UploadTime.AddDays(1))),
            item => AssertMetadata(item, new FileMetadataResponse(older.Id, "old.cv", 128, UploadTime)));
    }

    [Fact]
    public async Task GetFiles_ReturnsEmptyArrayForUserWithoutFiles()
    {
        User owner = CreateUser("empty-owner");
        User other = CreateUser("empty-other", CreateFile("/other.cv", 64, UploadTime));
        string token = await SaveUsersAndIssueTokenAsync(owner, other);
        using HttpClient client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/files");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Empty(body.RootElement.EnumerateArray());
    }

    [Theory]
    [InlineData(null)]
    [InlineData("invalid-token")]
    public async Task GetFiles_RejectsMissingOrInvalidToken(string? token)
    {
        using HttpClient client = factory.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/files");
        if (token is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
    }

    private async Task<string> SaveUsersAndIssueTokenAsync(User owner, User other)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        db.Users.AddRange(owner, other);
        await db.SaveChangesAsync();
        var tokens = scope.ServiceProvider.GetRequiredService<IJwtTokenService>();
        return tokens.CreateToken(owner.Id, owner.Username).AccessToken;
    }

    private static User CreateUser(string username, params StoredFile[] files)
    {
        var user = new User { Username = username, PasswordHash = "fixture-hash", CreatedAtUtc = UploadTime };
        foreach (StoredFile file in files)
        {
            user.Files.Add(file);
        }

        return user;
    }

    private static StoredFile CreateFile(string path, long size, DateTime uploadedAt) => new()
    {
        VirtualPath = path,
        StorageKey = Guid.NewGuid().ToString("N"),
        SizeBytes = size,
        CreatedAtUtc = uploadedAt,
        UpdatedAtUtc = uploadedAt
    };

    private static void AssertMetadata(JsonElement item, FileMetadataResponse expected)
    {
        Assert.Equal(new[] { "id", "name", "sizeBytes", "uploadedAtUtc" },
            item.EnumerateObject().Select(property => property.Name).Order(StringComparer.Ordinal));
        Assert.Equal(expected, item.Deserialize<FileMetadataResponse>(JsonSerializerOptions.Web));
        Assert.Equal(DateTimeKind.Utc, item.GetProperty("uploadedAtUtc").GetDateTime().Kind);
    }
}
