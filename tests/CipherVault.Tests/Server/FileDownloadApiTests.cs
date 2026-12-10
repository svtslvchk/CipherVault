using System.Net;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CipherVault.Tests.Server;

public sealed class FileDownloadApiTests(FileUploadApiFactory factory) : IClassFixture<FileUploadApiFactory>
{
    [Fact]
    public async Task Download_ReturnsNotFoundForUnknownFile()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();

        using HttpResponseMessage response = await client.GetAsync($"/api/files/{Guid.NewGuid():D}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Download_ReturnsNotFoundForAnotherUsersFile()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var other = new User { Username = "other-download-owner", PasswordHash = "fixture-hash", CreatedAtUtc = DateTime.UtcNow };
        StoredFile file = CreateFile();
        other.Files.Add(file);
        db.Users.Add(other);
        await db.SaveChangesAsync();
        await File.WriteAllBytesAsync(Path.Combine(factory.StoragePath, file.StorageKey), new byte[] { 0xA5 });
        using HttpClient client = await factory.CreateAuthorizedClientAsync();

        using HttpResponseMessage response = await client.GetAsync($"/api/files/{file.Id:D}");

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Download_RejectsRequestWithoutToken()
    {
        using HttpClient client = factory.CreateClient();

        using HttpResponseMessage response = await client.GetAsync($"/api/files/{Guid.NewGuid():D}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
    }

    [Fact]
    public async Task Download_ReturnsServerErrorWhenOwnedFileIsMissingFromStorage()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        User owner = await db.Users.SingleAsync(user => user.Username == AuthApiFactory.TokenUsername);
        StoredFile file = CreateFile();
        file.UserId = owner.Id;
        db.StoredFiles.Add(file);
        await db.SaveChangesAsync();
        using HttpClient client = await factory.CreateAuthorizedClientAsync();

        using HttpResponseMessage response = await client.GetAsync($"/api/files/{file.Id:D}");

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        string problem = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(file.StorageKey, problem);
        Assert.DoesNotContain(factory.StoragePath, problem);
    }

    private static StoredFile CreateFile()
    {
        Guid id = Guid.NewGuid();
        DateTime now = DateTime.UtcNow;
        return new StoredFile
        {
            Id = id,
            VirtualPath = $"/{id:N}/download.cv",
            StorageKey = id.ToString("N"),
            SizeBytes = 1,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        };
    }
}
