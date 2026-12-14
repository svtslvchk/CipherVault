using System.Net;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Contracts.Files;
using CipherVault.Tests.Server;

namespace CipherVault.Tests.Client;

public sealed class ConsoleFileListTests(FileUploadApiFactory server) : IClassFixture<FileUploadApiFactory>
{
    [Fact]
    public async Task SelectionAndConfirmedDeletionUseTheOwnersSnapshotAndRefreshTheList()
    {
        using var owner = new CipherVaultClient(new ClientOptions(), server.Server.CreateHandler());
        using var other = new CipherVaultClient(new ClientOptions(), server.Server.CreateHandler());
        await RegisterAndSignInAsync(owner);
        CurrentUserResponse otherUser = await RegisterAndSignInAsync(other);
        await UploadAsync(owner, "first.bin");
        await UploadAsync(owner, "second.bin");

        IReadOnlyList<FileMetadataResponse> entries = await owner.Files.ListAsync();
        Assert.Equal(2, entries.Count);
        FileMetadataResponse selected = entries[1];
        FileMetadataResponse remaining = entries[0];
        using var input = new StringReader("9\n2\n2\nнет\n2\nда\n");
        using var output = new StringWriter();
        var actions = new ConsoleFileList(owner.Files, input, output);

        Assert.Equal(selected, await actions.SelectAsync());
        Assert.Contains("Введите номер от 1 до 2", output.ToString());
        Assert.Contains(selected.Id.ToString("D"), output.ToString());
        Assert.Contains(selected.Name, output.ToString());
        Assert.Contains("Виртуальный путь", output.ToString());
        Assert.Contains($"/{selected.Id:N}/{selected.Name}", output.ToString());

        Assert.Empty(await other.Files.ListAsync());
        using var foreignDownload = new MemoryStream();
        var missing = await Assert.ThrowsAsync<CipherVaultApiException>(() => other.Files.DownloadAsync(selected.Id, foreignDownload));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        var foreignDelete = await Assert.ThrowsAsync<CipherVaultApiException>(() => other.Files.DeleteAsync(selected.Id));
        Assert.Equal(HttpStatusCode.NotFound, foreignDelete.StatusCode);

        await actions.DeleteAsync();
        Assert.Contains("Удаление отменено.", output.ToString());
        Assert.Equal(entries, await owner.Files.ListAsync());

        await actions.DeleteAsync();
        Assert.Equal(remaining, Assert.Single(await owner.Files.ListAsync()));
        string refreshed = output.ToString().Split("Файл удалён.", StringSplitOptions.None)[1];
        Assert.Contains("Всего файлов: 1.", refreshed);
        Assert.Contains(remaining.Name, refreshed);
        Assert.DoesNotContain(selected.Id.ToString("D"), refreshed);

        owner.Session.SignOut();
        Assert.False(owner.Session.IsAuthenticated);
        Assert.True(other.Session.IsAuthenticated);
        Assert.Equal(otherUser, await other.Auth.GetCurrentUserAsync());
    }

    [Fact]
    public async Task EmptyListAndReturnOptionDoNotSelectAFile()
    {
        using var client = new CipherVaultClient(new ClientOptions(), server.Server.CreateHandler());
        await RegisterAndSignInAsync(client);
        using var input = new StringReader("0\n");
        using var output = new StringWriter();
        var actions = new ConsoleFileList(client.Files, input, output);

        Assert.Null(await actions.SelectAsync());
        Assert.Contains("Всего файлов: 0.", output.ToString());
        Assert.DoesNotContain("Номер файла", output.ToString());

        await UploadAsync(client, "one.bin");
        Assert.Null(await actions.SelectAsync());
        Assert.Contains("Номер файла (0 — назад)", output.ToString());
        Assert.Single(await client.Files.ListAsync());
    }

    private static async Task UploadAsync(CipherVaultClient client, string name)
    {
        using var stream = new MemoryStream([0x37, 0xD4]);
        await client.Files.UploadAsync(stream, name);
    }

    private static async Task<CurrentUserResponse> RegisterAndSignInAsync(CipherVaultClient client)
    {
        string username = $"client-files-{Guid.NewGuid():N}";
        const string password = "A password for the console file tests";
        await client.Auth.RegisterAsync(new RegisterRequest { Username = username, Password = password });
        return await client.Auth.LoginAsync(new LoginRequest { Username = username, Password = password });
    }
}
