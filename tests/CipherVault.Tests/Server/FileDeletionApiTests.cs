using System.Net;
using System.Net.Http.Json;
using CipherVault.Contracts.Files;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CipherVault.Tests.Server;

public sealed class FileDeletionApiTests(FileUploadApiFactory factory) : IClassFixture<FileUploadApiFactory>
{
    private static readonly byte[] Ciphertext = [0x00, 0xD4, 0x82, 0xFF];

    [Fact]
    public async Task Delete_RemovesOwnFileAndMetadata_ThenReturnsNotFound()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        Guid id = await UploadAsync(client, "delete.cv");

        using HttpResponseMessage deleted = await client.DeleteAsync(Route(id));
        using HttpResponseMessage repeated = await client.DeleteAsync(Route(id));

        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Empty(await deleted.Content.ReadAsByteArrayAsync());
        Assert.Equal(HttpStatusCode.NotFound, repeated.StatusCode);
        await AssertRemovedAsync(id);
    }

    [Fact]
    public async Task Delete_HidesAnotherUsersFileAndPreservesIt()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var owner = new User { Username = "other-delete-owner", PasswordHash = "fixture-hash", CreatedAtUtc = DateTime.UtcNow };
        Guid id = Guid.NewGuid();
        DateTime now = DateTime.UtcNow;
        owner.Files.Add(new StoredFile
        {
            Id = id,
            VirtualPath = "/foreign.cv",
            StorageKey = id.ToString("N"),
            SizeBytes = Ciphertext.Length,
            CreatedAtUtc = now,
            UpdatedAtUtc = now
        });
        db.Users.Add(owner);
        await db.SaveChangesAsync();
        await File.WriteAllBytesAsync(PhysicalPath(id), Ciphertext);
        using HttpClient client = await factory.CreateAuthorizedClientAsync();

        using HttpResponseMessage response = await client.DeleteAsync(Route(id));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(Ciphertext, await File.ReadAllBytesAsync(PhysicalPath(id)));
        Assert.True(await db.StoredFiles.AnyAsync(file => file.Id == id && file.UserId == owner.Id));
    }

    [Fact]
    public async Task Delete_ReturnsNotFoundForUnknownFile()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();

        using HttpResponseMessage response = await client.DeleteAsync(Route(Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Delete_RejectsRequestWithoutToken()
    {
        using HttpClient client = factory.CreateClient();

        using HttpResponseMessage response = await client.DeleteAsync(Route(Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
    }

    [Fact]
    public async Task Delete_RestoresOriginalBytesWhenDatabaseRejectsDeletion()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        Guid id = await UploadAsync(client, "blocked-delete.cv");
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        await db.Database.ExecuteSqlRawAsync("""
            CREATE TRIGGER RejectFileDeletion BEFORE DELETE ON StoredFiles
            WHEN OLD.VirtualPath LIKE '%/blocked-delete.cv'
            BEGIN SELECT RAISE(ABORT, 'fixture rejected the deletion'); END;
            """);

        using HttpResponseMessage response = await client.DeleteAsync(Route(id));

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        string problem = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("fixture rejected", problem);
        Assert.DoesNotContain(factory.StoragePath, problem);
        Assert.True(await db.StoredFiles.AnyAsync(file => file.Id == id));
        Assert.Equal(Ciphertext, await File.ReadAllBytesAsync(PhysicalPath(id)));
        AssertNoStagedFile(id);
    }

    [Fact]
    public async Task Delete_RemovesMetadataWhenPhysicalFileIsMissing()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        Guid id = await UploadAsync(client, "missing-on-disk.cv");
        File.Delete(PhysicalPath(id));

        using HttpResponseMessage response = await client.DeleteAsync(Route(id));

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        await AssertRemovedAsync(id);
    }

    [Fact]
    public async Task Delete_ParallelRequestsHaveOneSuccessfulDeletion()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        Guid id = await UploadAsync(client, "parallel-delete.cv");

        var responses = await Task.WhenAll(client.DeleteAsync(Route(id)), client.DeleteAsync(Route(id)));
        using HttpResponseMessage first = responses[0];
        using HttpResponseMessage second = responses[1];

        Assert.Equal(new[] { HttpStatusCode.NoContent, HttpStatusCode.NotFound },
            responses.Select(response => response.StatusCode).Order());
        await AssertRemovedAsync(id);
    }

    private static async Task<Guid> UploadAsync(HttpClient client, string name)
    {
        using var form = new MultipartFormDataContent { { new ByteArrayContent(Ciphertext), "file", name } };
        using HttpResponseMessage response = await client.PostAsync("/api/files", form);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return Assert.IsType<FileMetadataResponse>(await response.Content.ReadFromJsonAsync<FileMetadataResponse>()).Id;
    }

    private async Task AssertRemovedAsync(Guid id)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        Assert.False(await db.StoredFiles.AnyAsync(file => file.Id == id));
        Assert.False(File.Exists(PhysicalPath(id)));
        AssertNoStagedFile(id);
    }

    private void AssertNoStagedFile(Guid id) =>
        Assert.DoesNotContain(Directory.EnumerateFiles(factory.StoragePath, id.ToString("N"), SearchOption.AllDirectories),
            file => file != PhysicalPath(id));

    private string PhysicalPath(Guid id) => Path.Combine(factory.StoragePath, id.ToString("N"));

    private static string Route(Guid id) => $"/api/files/{id:D}";
}
