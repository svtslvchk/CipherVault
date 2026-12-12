using System.Net;
using System.Net.Sockets;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Contracts.Files;
using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Tests.Client;

public sealed class ClientServerIntegrationTests(KestrelFileUploadApiFactory server)
    : IClassFixture<KestrelFileUploadApiFactory>, IDisposable
{
    private const string AccountPassword = "A password for end-to-end testing";
    private const string FilePassword = "A separate end-to-end file password";
    private readonly DirectoryInfo _local = Directory.CreateTempSubdirectory("ciphervault-e2e-");

    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 24)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 16)]
    public async Task Client_RestoresLocalFileAndCompletesTheUserWorkflow(FileEncryptionAlgorithm algorithm, int keySizeInBytes)
    {
        using var client = new CipherVaultClient(server.ConnectionOptions());
        RegisterResponse registered = await RegisterAsync(client);
        CurrentUserResponse signedIn = await SignInAsync(client, registered);
        Assert.Equal(registered.Id, signedIn.Id);
        Assert.Equal(signedIn, await client.Auth.GetCurrentUserAsync());
        Assert.Empty(await client.Files.ListAsync());

        string sourcePath = Path.Combine(_local.FullName, "résumé.bin");
        string staging = _local.CreateSubdirectory("staging").FullName;
        string destinationDirectory = _local.CreateSubdirectory("output").FullName;
        byte[] sourceBytes = new byte[317];
        new Random(0x9400).NextBytes(sourceBytes);
        await File.WriteAllBytesAsync(sourcePath, sourceBytes);
        var uploader = new EncryptedFileUpload(client.Files, staging);
        FileMetadataResponse uploaded;
        await using (FileStream source = File.OpenRead(sourcePath))
        {
            char[] password = FilePassword.ToCharArray();
            uploaded = await uploader.UploadAsync(source, source.Length, Path.GetFileName(sourcePath), algorithm,
                keySizeInBytes, password, CancellationToken.None);
            Assert.All(password, character => Assert.Equal('\0', character));
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(staging));
        Assert.Equal(uploaded, Assert.Single(await client.Files.ListAsync()));
        Assert.Equal(Path.GetFileName(sourcePath), uploaded.Name);
        string storagePath = Path.Combine(server.StoragePath, uploaded.Id.ToString("N"));
        using (FileStream stored = File.OpenRead(storagePath))
        {
            EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(stored);
            Assert.Equal(algorithm, header.Algorithm);
            Assert.Equal(keySizeInBytes, header.KeySizeInBytes);
            Assert.Equal(stored.Length, uploaded.SizeBytes);
        }

        string destination;
        await using (var download = await EncryptedFileDownload.ReceiveAsync(client.Files, uploaded.Id, CancellationToken.None, staging))
        {
            Assert.Equal(uploaded.Name, download.Name);
            destination = download.ResolveDestination(destinationDirectory);
            Assert.Equal(Path.Combine(destinationDirectory, uploaded.Name), destination);
            char[] password = FilePassword.ToCharArray();
            await download.RestoreAsync(destination, overwrite: false, password, CancellationToken.None);
            Assert.All(password, character => Assert.Equal('\0', character));
        }

        Assert.Equal(sourceBytes, await File.ReadAllBytesAsync(sourcePath));
        Assert.Equal(sourceBytes, await File.ReadAllBytesAsync(destination));
        Assert.Equal(destination, Assert.Single(Directory.EnumerateFileSystemEntries(destinationDirectory)));
        Assert.Empty(Directory.EnumerateFileSystemEntries(staging));
        await client.Files.DeleteAsync(uploaded.Id);
        Assert.Empty(await client.Files.ListAsync());
        Assert.False(File.Exists(storagePath));
        client.Session.SignOut();
        Assert.Null(client.Session.CurrentUser);
        Assert.False(client.Session.IsAuthenticated);
    }

    [Fact]
    public async Task Client_TransfersFromTheCurrentPositionAndLeavesCallerStreamsOpen()
    {
        using var client = new CipherVaultClient(server.ConnectionOptions());
        await SignInAsync(client, await RegisterAsync(client));

        using var source = new MemoryStream([0x00, 0xD6, 0xFF, 0x25]);
        source.Position = 1;
        var uploaded = await client.Files.UploadAsync(source, "résumé.cv");
        Assert.True(source.CanRead);
        Assert.Equal("résumé.cv", uploaded.Name);
        Assert.Equal(3, uploaded.SizeBytes);

        using var destination = new MemoryStream();
        await client.Files.DownloadAsync(uploaded.Id, destination);
        Assert.True(destination.CanWrite);
        Assert.Equal(new byte[] { 0xD6, 0xFF, 0x25 }, destination.ToArray());
        await client.Files.DeleteAsync(uploaded.Id);
    }

    [Fact]
    public async Task SwitchingAccountsInOneClient_ChangesTheFilesAndRejectsForeignDownloads()
    {
        using var client = new CipherVaultClient(server.ConnectionOptions());
        string staging = _local.CreateSubdirectory("staging").FullName;
        RegisterResponse first = await RegisterAsync(client);
        RegisterResponse second = await RegisterAsync(client);
        await SignInAsync(client, first);
        FileMetadataResponse firstFile = await UploadSampleAsync(client, staging);

        client.Session.SignOut();
        var signedOut = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Files.ListAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, signedOut.StatusCode);
        Assert.Equal(second.Id, (await SignInAsync(client, second)).Id);
        Assert.Empty(await client.Files.ListAsync());
        FileMetadataResponse secondFile = await UploadSampleAsync(client, staging);
        Assert.Equal(secondFile, Assert.Single(await client.Files.ListAsync()));

        var missing = await Assert.ThrowsAsync<CipherVaultApiException>(() =>
            EncryptedFileDownload.ReceiveAsync(client.Files, firstFile.Id, CancellationToken.None, staging));
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal("Файл не найден или недоступен.", ConsoleErrors.Describe(missing));
        Assert.Equal(second.Id, client.Session.CurrentUser?.Id);

        client.Session.SignOut();
        Assert.Equal(first.Id, (await SignInAsync(client, first)).Id);
        Assert.Equal(firstFile, Assert.Single(await client.Files.ListAsync()));
        Assert.Empty(Directory.EnumerateFileSystemEntries(staging));
    }

    [Fact]
    public async Task WrongPasswordAndRejectedJwt_ClearOrKeepTheClientSignedOut()
    {
        using var client = new CipherVaultClient(server.ConnectionOptions());
        RegisterResponse registered = await RegisterAsync(client);
        var wrong = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Auth.LoginAsync(new LoginRequest
        {
            Username = registered.Username,
            Password = "A different end-to-end account password"
        }));
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Null(client.Session.CurrentUser);

        CurrentUserResponse user = await SignInAsync(client, registered);
        string token = client.Session.RequireToken();
        int signatureOffset = token.LastIndexOf('.') + 1;
        char replacement = token[signatureOffset] == 'A' ? 'B' : 'A';
        string damagedToken = token[..signatureOffset] + replacement + token[(signatureOffset + 1)..];
        (long version, DateTimeOffset issuedAt) = client.Session.BeginSignIn();
        client.Session.CompleteSignIn(version, damagedToken, issuedAt.AddMinutes(10), user);
        Assert.True(client.Session.IsAuthenticated);

        var rejected = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Files.ListAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, rejected.StatusCode);
        Assert.Null(client.Session.CurrentUser);
        Assert.False(client.Session.IsAuthenticated);
        Assert.Equal(user, await SignInAsync(client, registered));
    }

    [Fact]
    public async Task ServerUnavailable_ReportsConnectionErrorWithoutStartingSession()
    {
        using var address = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        address.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int port = Assert.IsType<IPEndPoint>(address.LocalEndPoint).Port;
        using var client = new CipherVaultClient(new ClientOptions
        {
            ServerUrl = new Uri($"http://127.0.0.1:{port}/"),
            RequestTimeout = TimeSpan.FromSeconds(5)
        });

        var failure = await Assert.ThrowsAsync<CipherVaultApiException>(() => client.Auth.LoginAsync(new LoginRequest
        {
            Username = "offline-user",
            Password = AccountPassword
        }));

        Assert.Null(failure.StatusCode);
        Assert.IsType<HttpRequestException>(failure.InnerException);
        Assert.Equal("Не удалось связаться с сервером.", ConsoleErrors.Describe(failure));
        Assert.Null(client.Session.CurrentUser);
    }

    [Fact]
    public async Task InterruptedDownload_CleansTemporaryFilesAndAllowsRetry()
    {
        using var client = new CipherVaultClient(server.ConnectionOptions());
        await SignInAsync(client, await RegisterAsync(client));
        string staging = _local.CreateSubdirectory("staging").FullName;
        FileMetadataResponse uploaded = await UploadSampleAsync(client, staging);
        server.DownloadToInterrupt = $"/api/files/{uploaded.Id:D}";
        try
        {
            var failure = await Assert.ThrowsAsync<CipherVaultApiException>(() =>
                EncryptedFileDownload.ReceiveAsync(client.Files, uploaded.Id, CancellationToken.None, staging));

            Assert.Null(failure.StatusCode);
            HttpIOException? responseError = failure.InnerException as HttpIOException ??
                failure.InnerException?.InnerException as HttpIOException;
            Assert.Equal(HttpRequestError.ResponseEnded, Assert.IsType<HttpIOException>(responseError).HttpRequestError);
            Assert.Equal("Не удалось связаться с сервером.", ConsoleErrors.Describe(failure));
            Assert.Empty(Directory.EnumerateFileSystemEntries(staging));
            Assert.True(client.Session.IsAuthenticated);
        }
        finally
        {
            server.DownloadToInterrupt = null;
        }

        await using (var retry = await EncryptedFileDownload.ReceiveAsync(client.Files, uploaded.Id, CancellationToken.None, staging))
        {
            Assert.Equal(uploaded.Name, retry.Name);
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(staging));
    }

    public void Dispose() => _local.Delete(recursive: true);

    private static Task<RegisterResponse> RegisterAsync(CipherVaultClient client) => client.Auth.RegisterAsync(new RegisterRequest
    {
        Username = $"e2e-{Guid.NewGuid():N}",
        Password = AccountPassword
    });

    private static Task<CurrentUserResponse> SignInAsync(CipherVaultClient client, RegisterResponse user) =>
        client.Auth.LoginAsync(new LoginRequest { Username = user.Username, Password = AccountPassword });

    private static async Task<FileMetadataResponse> UploadSampleAsync(CipherVaultClient client, string staging)
    {
        var uploader = new EncryptedFileUpload(client.Files, staging);
        using var source = new MemoryStream([0x00, 0xD6, 0xFF, 0x25]);
        return await uploader.UploadAsync(source, source.Length, "sample.bin", FileEncryptionAlgorithm.Rc6, 16,
            FilePassword.ToCharArray(), CancellationToken.None);
    }
}
