using System.Net;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Tests.Server;

namespace CipherVault.Tests.Client;

public sealed class ClientServerIntegrationTests(FileUploadApiFactory server) : IClassFixture<FileUploadApiFactory>
{
    [Fact]
    public async Task ClientRegistersSignsInAndManagesEncryptedFilesThroughServerApi()
    {
        using var client = new CipherVaultClient(new ClientOptions(), server.Server.CreateHandler());
        const string username = "client-api-user";
        const string password = "A password for integration tests";
        var registered = await client.Auth.RegisterAsync(new RegisterRequest { Username = username, Password = password });
        var signedIn = await client.Auth.LoginAsync(new LoginRequest { Username = username, Password = password });
        Assert.Equal(registered.Id, signedIn.Id);
        Assert.Equal(signedIn, await client.Auth.GetCurrentUserAsync());

        using var source = new MemoryStream([0x00, 0xD6, 0xFF, 0x25]);
        source.Position = 1;
        var uploaded = await client.Files.UploadAsync(source, "résumé.cv");
        Assert.True(source.CanRead);
        Assert.Equal("résumé.cv", uploaded.Name);
        Assert.Equal(3, uploaded.SizeBytes);
        Assert.Equal(uploaded, Assert.Single(await client.Files.ListAsync()));

        using var destination = new MemoryStream();
        await client.Files.DownloadAsync(uploaded.Id, destination);
        Assert.True(destination.CanWrite);
        Assert.Equal(new byte[] { 0xD6, 0xFF, 0x25 }, destination.ToArray());

        await client.Files.DeleteAsync(uploaded.Id);
        Assert.Empty(await client.Files.ListAsync());
        var missing = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Files.DownloadAsync(uploaded.Id, destination));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.True(client.Session.IsAuthenticated);
    }
}
