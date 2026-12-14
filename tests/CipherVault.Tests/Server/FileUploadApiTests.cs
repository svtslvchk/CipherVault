using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using CipherVault.Contracts.Files;
using CipherVault.Server.Configuration;
using CipherVault.Server.Data;
using CipherVault.Server.Models;
using CipherVault.Server.Services;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace CipherVault.Tests.Server;

public sealed class FileUploadApiTests(FileUploadApiFactory factory) : IClassFixture<FileUploadApiFactory>
{
    [Fact]
    public async Task Upload_PreservesBytesAndPersistsMetadataWithServerGeneratedId()
    {
        byte[] ciphertext = [0x00, 0xFE, 0x1B, 0x70];
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        using var form = CreateForm(ciphertext, "résumé.cv");
        using HttpResponseMessage response = await client.PostAsync("/api/files", form);
        FileMetadataResponse uploaded = await ReadCreatedAsync(response);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        User owner = await db.Users.SingleAsync(user => user.Username == AuthApiFactory.TokenUsername);
        StoredFile saved = await db.StoredFiles.SingleAsync(file => file.Id == uploaded.Id);

        Assert.Equal(owner.Id, saved.UserId);
        Assert.Equal("résumé.cv", uploaded.Name);
        Assert.Equal($"/{uploaded.Id:N}/résumé.cv", saved.VirtualPath);
        Assert.Equal(saved.VirtualPath, uploaded.VirtualPath);
        Assert.Equal(ciphertext.Length, saved.SizeBytes);
        Assert.Equal(saved.SizeBytes, uploaded.SizeBytes);
        Assert.Equal(saved.CreatedAtUtc, uploaded.UploadedAtUtc);
        Assert.Equal(saved.CreatedAtUtc, saved.UpdatedAtUtc);
        Assert.Equal(DateTimeKind.Utc, uploaded.UploadedAtUtc.Kind);
        Assert.Equal(uploaded.Id.ToString("N"), saved.StorageKey);
        Assert.Equal(ciphertext, await File.ReadAllBytesAsync(Path.Combine(factory.StoragePath, saved.StorageKey)));

        FileMetadataResponse[]? listed = await client.GetFromJsonAsync<FileMetadataResponse[]>("/api/files");
        Assert.Contains(uploaded, Assert.IsType<FileMetadataResponse[]>(listed));

        Uri location = Assert.IsType<Uri>(response.Headers.Location);
        Assert.Equal($"/api/files/{uploaded.Id:D}", location.AbsolutePath);
        using HttpResponseMessage download = await client.GetAsync(location, HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal(HttpStatusCode.OK, download.StatusCode);
        Assert.Equal("application/octet-stream", download.Content.Headers.ContentType?.MediaType);
        ContentDispositionHeaderValue disposition = Assert.IsType<ContentDispositionHeaderValue>(download.Content.Headers.ContentDisposition);
        Assert.Equal("attachment", disposition.DispositionType);
        Assert.Equal(uploaded.Name, disposition.FileNameStar);
        Assert.Equal(ciphertext, await download.Content.ReadAsByteArrayAsync());
    }

    [Fact]
    public async Task Upload_SavesRepeatedUploadsAndIdenticalNamesSeparately()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        using var firstForm = CreateForm([0xA1], "duplicate.cv");
        using var secondForm = CreateForm([0xB2], "duplicate.cv");
        using var repeatForm = CreateForm([0xA1], "duplicate.cv");
        using HttpResponseMessage firstResponse = await client.PostAsync("/api/files", firstForm);
        using HttpResponseMessage secondResponse = await client.PostAsync("/api/files", secondForm);
        using HttpResponseMessage repeatResponse = await client.PostAsync("/api/files", repeatForm);
        FileMetadataResponse first = await ReadCreatedAsync(firstResponse);
        FileMetadataResponse second = await ReadCreatedAsync(secondResponse);
        FileMetadataResponse repeated = await ReadCreatedAsync(repeatResponse);

        Assert.Equal("duplicate.cv", first.Name);
        Assert.Equal(first.Name, second.Name);
        Assert.Equal(first.Name, repeated.Name);
        Assert.Equal(3, new[] { first.Id, second.Id, repeated.Id }.Distinct().Count());
        Assert.Equal(new byte[] { 0xA1 }, await File.ReadAllBytesAsync(Path.Combine(factory.StoragePath, first.Id.ToString("N"))));
        Assert.Equal(new byte[] { 0xB2 }, await File.ReadAllBytesAsync(Path.Combine(factory.StoragePath, second.Id.ToString("N"))));
        Assert.Equal(new byte[] { 0xA1 }, await File.ReadAllBytesAsync(Path.Combine(factory.StoragePath, repeated.Id.ToString("N"))));
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("missing")]
    [InlineData("invalid-media")]
    [InlineData("truncated-form")]
    public async Task Upload_RejectsInvalidRequest(string scenario)
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        using HttpContent content = scenario switch
        {
            "empty" => CreateForm([], "empty.cv"),
            "missing" => CreateForm([0xA1], "other.cv", "anotherField"),
            "invalid-media" => new StringContent("not a file"),
            "truncated-form" => new StringContent("--fixture\r\nContent-Disposition: form-data; name=\"file\"; filename=\"short.cv\"\r\n\r\ntruncated")
            {
                Headers = { ContentType = MediaTypeHeaderValue.Parse("multipart/form-data; boundary=fixture") }
            },
            _ => throw new ArgumentOutOfRangeException(nameof(scenario))
        };
        string[] before = factory.StoredNames();

        using HttpResponseMessage response = await client.PostAsync("/api/files", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(before, factory.StoredNames());
    }

    [Theory]
    [InlineData("../../file.txt")]
    [InlineData(@"..\..\file.txt")]
    [InlineData("/etc/passwd")]
    [InlineData(@"C:\Windows\file.txt")]
    public async Task Upload_RejectsNamesWithPathComponents(string name)
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        string[] before = factory.StoredNames();
        using var form = CreateForm([0xA1], name);

        using HttpResponseMessage response = await client.PostAsync("/api/files", form);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(before, factory.StoredNames());
    }

    [Fact]
    public async Task Upload_EnforcesConfiguredFileAndRequestLimits()
    {
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        using var allowed = CreateForm(new byte[FileUploadApiFactory.MaxUploadBytes], "allowed.cv");
        using HttpResponseMessage accepted = await client.PostAsync("/api/files", allowed);
        Assert.Equal(FileUploadApiFactory.MaxUploadBytes, (await ReadCreatedAsync(accepted)).SizeBytes);
        string[] before = factory.StoredNames();

        using var tooLarge = CreateForm(new byte[FileUploadApiFactory.MaxUploadBytes + 1], "oversized.cv");
        using HttpResponseMessage rejected = await client.PostAsync("/api/files", tooLarge);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, rejected.StatusCode);
        Assert.Equal("application/problem+json", rejected.Content.Headers.ContentType?.MediaType);

        using var oversizedRequest = CreateForm(new byte[FileUploadApiFactory.MaxUploadBytes + 70 * 1024], "oversized-request.cv");
        using HttpResponseMessage rejectedRequest = await client.PostAsync("/api/files", oversizedRequest);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, rejectedRequest.StatusCode);
        Assert.Equal(before, factory.StoredNames());
    }

    [Fact]
    public async Task Upload_RemovesStoredBytesWhenMetadataInsertFails()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        await db.Database.ExecuteSqlRawAsync("""
            CREATE TRIGGER RejectFileMetadata BEFORE INSERT ON StoredFiles
            WHEN NEW.VirtualPath LIKE '%/reject.cv'
            BEGIN SELECT RAISE(ABORT, 'fixture rejected the row'); END;
            """);
        string[] before = factory.StoredNames();
        int recordsBefore = await db.StoredFiles.CountAsync();
        using HttpClient client = await factory.CreateAuthorizedClientAsync();
        using var form = CreateForm([0xC3], "reject.cv");

        using HttpResponseMessage response = await client.PostAsync("/api/files", form);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.DoesNotContain("fixture rejected", await response.Content.ReadAsStringAsync());
        Assert.Equal(before, factory.StoredNames());
        Assert.Equal(recordsBefore, await db.StoredFiles.CountAsync());
    }

    [Fact]
    public async Task Upload_LeavesNoMetadataOrPartialFileWhenStorageCannotWrite()
    {
        string blockedPath = Path.Combine(factory.StoragePath, "blocked-storage");
        byte[] blocker = [0xA5];
        await File.WriteAllBytesAsync(blockedPath, blocker);
        try
        {
            await using var server = factory.WithWebHostBuilder(builder =>
                builder.ConfigureServices(services =>
                    services.PostConfigure<FileStorageOptions>(options => options.RootPath = blockedPath)));
            using HttpClient authorized = await factory.CreateAuthorizedClientAsync();
            using HttpClient client = server.CreateClient();
            client.DefaultRequestHeaders.Authorization = authorized.DefaultRequestHeaders.Authorization;
            await using var scope = server.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            string[] before = factory.StoredNames();
            int recordsBefore = await db.StoredFiles.CountAsync();
            using var form = CreateForm([0xC3], "blocked.cv");

            using HttpResponseMessage response = await client.PostAsync("/api/files", form);

            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
            Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
            Assert.DoesNotContain(blockedPath, await response.Content.ReadAsStringAsync());
            Assert.Equal(before, factory.StoredNames());
            Assert.Equal(blocker, await File.ReadAllBytesAsync(blockedPath));
            Assert.Equal(recordsBefore, await db.StoredFiles.CountAsync());
        }
        finally
        {
            File.Delete(blockedPath);
        }
    }

    [Fact]
    public async Task OpenApi_DescribesRequiredMultipartFileAndBearerAuthentication()
    {
        using HttpClient client = factory.CreateClient();
        using HttpResponseMessage response = await client.GetAsync("/openapi/v1.json");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using JsonDocument document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());

        JsonElement upload = document.RootElement.GetProperty("paths").GetProperty("/api/files").GetProperty("post");
        JsonElement schema = upload.GetProperty("requestBody").GetProperty("content").GetProperty("multipart/form-data").GetProperty("schema");
        Assert.True(schema.GetProperty("properties").TryGetProperty("file", out _));
        Assert.Contains(schema.GetProperty("required").EnumerateArray(), field => field.GetString() == "file");
        Assert.True(upload.GetProperty("security")[0].TryGetProperty("Bearer", out _));
    }

    private static MultipartFormDataContent CreateForm(byte[] bytes, string name, string field = "file")
    {
        var form = new MultipartFormDataContent();
        var file = new ByteArrayContent(bytes);
        file.Headers.ContentType = new MediaTypeHeaderValue("text/plain");
        form.Add(file, field, name);
        return form;
    }

    private static async Task<FileMetadataResponse> ReadCreatedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return Assert.IsType<FileMetadataResponse>(await response.Content.ReadFromJsonAsync<FileMetadataResponse>());
    }
}

public class FileUploadApiFactory : AuthApiFactory
{
    internal const int MaxUploadBytes = 1024;

    internal string[] StoredNames() => Directory.EnumerateFiles(StoragePath).Order(StringComparer.Ordinal).ToArray();

    internal async Task<HttpClient> CreateAuthorizedClientAsync()
    {
        await using var scope = Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        User user = await db.Users.SingleAsync(user => user.Username == TokenUsername);
        var tokens = scope.ServiceProvider.GetRequiredService<IJwtTokenService>();
        HttpClient client = CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateToken(user.Id, user.Username).AccessToken);
        return client;
    }

    protected override IHost CreateHost(IHostBuilder builder)
    {
        builder.ConfigureHostConfiguration(config => config.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["FileStorage:MaxUploadBytes"] = MaxUploadBytes.ToString(CultureInfo.InvariantCulture)
        }));
        return base.CreateHost(builder);
    }
}
