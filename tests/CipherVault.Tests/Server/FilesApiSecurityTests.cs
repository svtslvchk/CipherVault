using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CipherVault.Contracts.Authentication;
using CipherVault.Contracts.Files;
using CipherVault.Server.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace CipherVault.Tests.Server;

public sealed class FilesApiSecurityTests(FileUploadApiFactory factory) : IClassFixture<FileUploadApiFactory>
{
    private static readonly byte[] Ciphertext = [0x00, 0xC6, 0x8B, 0xF5];
    private static readonly byte[] OtherCiphertext = [0x12, 0x34, 0x56];

    [Theory]
    [InlineData(null)]
    [InlineData("malformed")]
    [InlineData("expired")]
    [InlineData("bad-signature")]
    public async Task EveryFileEndpoint_RejectsUnauthenticatedRequests(string? credential)
    {
        string? token = credential switch
        {
            null => null,
            "expired" => factory.CreateToken(AuthApiTests.InvalidToken.Expired),
            "bad-signature" => factory.CreateToken(AuthApiTests.InvalidToken.BadSignature),
            _ => "invalid-token"
        };
        using HttpClient client = factory.CreateClient();
        if (credential == "malformed")
        {
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("text/html"));
        }

        if (token is not null)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        string path = $"/api/files/{Guid.NewGuid():D}";
        using var form = CreateUpload();
        using HttpResponseMessage list = await client.GetAsync("/api/files");
        using HttpResponseMessage upload = await client.PostAsync("/api/files", form);
        using HttpResponseMessage download = await client.GetAsync(path);
        using HttpResponseMessage delete = await client.DeleteAsync(path);

        foreach (HttpResponseMessage response in new[] { list, upload, download, delete })
        {
            await AssertProblemAsync(response, HttpStatusCode.Unauthorized);
            AuthenticationHeaderValue challenge = Assert.Single(response.Headers.WwwAuthenticate);
            Assert.Equal("Bearer", challenge.Scheme);
            Assert.Null(challenge.Parameter);
        }
    }

    [Fact]
    public async Task RegisteredUsers_CanOnlyAccessAndModifyTheirOwnFiles()
    {
        using HttpClient owner = factory.CreateClient();
        using HttpClient other = factory.CreateClient();
        Guid ownerId = await RegisterAndLoginAsync(owner, "file-api-user-a");
        Guid otherId = await RegisterAndLoginAsync(other, "file-api-user-b");

        using var foreignOwnerForm = CreateUpload();
        foreignOwnerForm.Add(new StringContent(otherId.ToString("D")), "userId");
        using HttpResponseMessage rejectedUpload = await owner.PostAsync("/api/files", foreignOwnerForm);
        await AssertProblemAsync(rejectedUpload, HttpStatusCode.BadRequest);

        using var form = CreateUpload();
        using HttpResponseMessage accepted = await owner.PostAsync($"/api/files?userId={otherId:D}", form);
        using var otherForm = CreateUpload(OtherCiphertext);
        using HttpResponseMessage otherAccepted = await other.PostAsync($"/api/files?userId={ownerId:D}", otherForm);
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
        Assert.Equal(HttpStatusCode.Created, otherAccepted.StatusCode);
        FileMetadataResponse uploaded = Assert.IsType<FileMetadataResponse>(await accepted.Content.ReadFromJsonAsync<FileMetadataResponse>());
        FileMetadataResponse otherUploaded = Assert.IsType<FileMetadataResponse>(await otherAccepted.Content.ReadFromJsonAsync<FileMetadataResponse>());
        Uri location = Assert.IsType<Uri>(accepted.Headers.Location);

        Assert.Equal(uploaded, Assert.Single(await ReadFileListAsync(owner, $"/api/files?userId={otherId:D}")));
        Assert.Equal(otherUploaded, Assert.Single(await ReadFileListAsync(other, $"/api/files?userId={ownerId:D}")));
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var metadata = await db.StoredFiles.AsNoTracking().SingleAsync(file => file.Id == uploaded.Id);
        var otherMetadata = await db.StoredFiles.AsNoTracking().SingleAsync(file => file.Id == otherUploaded.Id);
        Assert.Equal(ownerId, metadata.UserId);
        Assert.Equal(otherId, otherMetadata.UserId);
        string physicalPath = Path.Combine(factory.StoragePath, metadata.StorageKey);
        string otherPath = Path.Combine(factory.StoragePath, otherMetadata.StorageKey);

        using HttpResponseMessage downloaded = await owner.GetAsync(location, HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.OK, downloaded.StatusCode);
        Assert.Equal(Ciphertext, await downloaded.Content.ReadAsByteArrayAsync());
        Assert.Equal(Ciphertext, await File.ReadAllBytesAsync(physicalPath));

        string substitutedOwner = $"{location.AbsolutePath}?userId={ownerId:D}";
        using HttpResponseMessage foreignDownload = await other.GetAsync(substitutedOwner);
        using HttpResponseMessage foreignDelete = await other.DeleteAsync(substitutedOwner);
        await AssertProblemAsync(foreignDownload, HttpStatusCode.NotFound);
        await AssertProblemAsync(foreignDelete, HttpStatusCode.NotFound);
        Assert.True(await db.StoredFiles.AnyAsync(file => file.Id == uploaded.Id && file.UserId == ownerId));
        Assert.Equal(Ciphertext, await File.ReadAllBytesAsync(physicalPath));

        using HttpResponseMessage deleted = await owner.DeleteAsync(location);
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        using HttpResponseMessage afterDelete = await owner.GetAsync(location);
        await AssertProblemAsync(afterDelete, HttpStatusCode.NotFound);
        Assert.Empty(await ReadFileListAsync(owner, "/api/files"));
        Assert.Equal(otherUploaded, Assert.Single(await ReadFileListAsync(other, "/api/files")));
        Assert.False(await db.StoredFiles.AnyAsync(file => file.Id == uploaded.Id));
        Assert.False(File.Exists(physicalPath));
        Assert.Equal(OtherCiphertext, await File.ReadAllBytesAsync(otherPath));
    }

    private static async Task<Guid> RegisterAndLoginAsync(HttpClient client, string username)
    {
        var credentials = new { username, password = "File API integration password" };
        using HttpResponseMessage registration = await client.PostAsJsonAsync("/api/auth/register", credentials);
        Assert.Equal(HttpStatusCode.Created, registration.StatusCode);
        var user = Assert.IsType<RegisterResponse>(await registration.Content.ReadFromJsonAsync<RegisterResponse>());
        using HttpResponseMessage login = await client.PostAsJsonAsync("/api/auth/login", credentials);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var credentialsResult = Assert.IsType<LoginResponse>(await login.Content.ReadFromJsonAsync<LoginResponse>());
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", credentialsResult.AccessToken);
        return user.Id;
    }

    private static MultipartFormDataContent CreateUpload(byte[]? bytes = null) =>
        new() { { new ByteArrayContent(bytes ?? Ciphertext), "file", "secure.cv" } };

    private static async Task<FileMetadataResponse[]> ReadFileListAsync(HttpClient client, string path) =>
        Assert.IsType<FileMetadataResponse[]>(await client.GetFromJsonAsync<FileMetadataResponse[]>(path));

    private static async Task AssertProblemAsync(HttpResponseMessage response, HttpStatusCode status)
    {
        Assert.Equal(status, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        using JsonDocument problem = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal((int)status, problem.RootElement.GetProperty("status").GetInt32());
        Assert.True(problem.RootElement.TryGetProperty("title", out _));
    }
}
