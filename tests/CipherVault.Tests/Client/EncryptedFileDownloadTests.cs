using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Contracts.Files;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Tests.Server;

namespace CipherVault.Tests.Client;

public sealed class EncryptedFileDownloadTests(KestrelFileUploadApiFactory server)
    : IClassFixture<KestrelFileUploadApiFactory>, IDisposable
{
    private const string FilePassword = "  Пароль файла для проверки  ";
    private const string FileName = "résumé.bin";
    private static readonly byte[] Plaintext = [0x00, 0xFE, 0xD6, 0x19, 0x42, 0x80];
    private readonly DirectoryInfo _local = Directory.CreateTempSubdirectory("ciphervault-download-tests-");
    private string StagingPath => Path.Combine(_local.FullName, "staging");

    [Fact]
    public async Task WrongPasswordLeavesNoOutput()
    {
        using var client = await SignInAsync();
        FileMetadataResponse uploaded = await UploadAsync(client, FileEncryptionAlgorithm.Rc6, 16);
        char[] password = "A different file password".ToCharArray();
        await using (var container = await ReceiveAsync(client, uploaded.Id))
        {
            string destination = container.ResolveDestination(_local.FullName);
            var failure = await Assert.ThrowsAsync<CryptographicException>(() =>
                container.RestoreAsync(destination, overwrite: false, password, CancellationToken.None));

            Assert.Equal("Неверный пароль или файл повреждён.", ConsoleErrors.Describe(failure));
        }

        Assert.All(password, character => Assert.Equal('\0', character));
        Assert.Empty(Directory.EnumerateFiles(_local.FullName, "*", SearchOption.AllDirectories));
        Assert.True(client.Session.IsAuthenticated);
    }

    [Theory]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(-1)]
    public async Task InvalidHeaderOrTagPreservesExistingDestination(int offset)
    {
        using var client = await SignInAsync();
        FileMetadataResponse uploaded = await UploadAsync(client, FileEncryptionAlgorithm.MacGuffin, 16);
        string stored = Path.Combine(server.StoragePath, uploaded.Id.ToString("N"));
        using (var file = new FileStream(stored, FileMode.Open, FileAccess.ReadWrite))
        {
            long position = offset < 0 ? file.Length + offset : offset;
            file.Position = position;
            int previous = file.ReadByte();
            file.Position = position;
            file.WriteByte((byte)(previous ^ 0x80));
        }

        string destination = Path.Combine(_local.FullName, "existing.bin");
        byte[] existing = [0x21, 0x37];
        await File.WriteAllBytesAsync(destination, existing);
        char[] password = FilePassword.ToCharArray();
        await using (var container = await ReceiveAsync(client, uploaded.Id))
        {
            Task Restore() => container.RestoreAsync(destination, overwrite: true, password, CancellationToken.None);

            if (offset >= 0)
            {
                var failure = await Assert.ThrowsAsync<InvalidDataException>(Restore);
                Assert.Equal("Контейнер повреждён либо использует неподдерживаемый формат или алгоритм.", ConsoleErrors.Describe(failure));
            }
            else
            {
                var failure = await Assert.ThrowsAsync<CryptographicException>(Restore);
                Assert.Equal("Неверный пароль или файл повреждён.", ConsoleErrors.Describe(failure));
            }
        }

        Assert.All(password, character => Assert.Equal('\0', character));
        Assert.Equal(existing, await File.ReadAllBytesAsync(destination));
        Assert.Equal(destination, Assert.Single(Directory.EnumerateFiles(_local.FullName, "*", SearchOption.AllDirectories)));
    }

    [Fact]
    public async Task DestinationOccupiedByDirectory_ReportsWriteFailureAndCleansTemporaryFiles()
    {
        using var client = await SignInAsync();
        FileMetadataResponse uploaded = await UploadAsync(client, FileEncryptionAlgorithm.Rc6, 32);
        string destination = _local.CreateSubdirectory("blocked.bin").FullName;

        await using (var container = await ReceiveAsync(client, uploaded.Id))
        {
            Exception? failure = await Record.ExceptionAsync(() =>
                container.RestoreAsync(destination, overwrite: false, FilePassword.ToCharArray(), CancellationToken.None));

            Assert.True(failure is IOException or UnauthorizedAccessException);
            Assert.Equal("Ошибка файловой системы. Проверьте путь, права доступа и свободное место.", ConsoleErrors.Describe(failure!));
        }

        Assert.Empty(Directory.EnumerateFileSystemEntries(destination));
        Assert.Empty(Directory.EnumerateFiles(_local.FullName, "*", SearchOption.AllDirectories));
        Assert.True(client.Session.IsAuthenticated);
    }

    [Fact]
    public async Task ExistingDestinationIsReplacedOnlyWithOverwriteEnabled()
    {
        using var client = await SignInAsync();
        FileMetadataResponse uploaded = await UploadAsync(client, FileEncryptionAlgorithm.Rc6, 24);
        await using var container = await ReceiveAsync(client, uploaded.Id);
        string destination = Path.Combine(_local.FullName, "chosen-name.bin");
        byte[] existing = [0x21, 0x37];
        await File.WriteAllBytesAsync(destination, existing);

        await Assert.ThrowsAsync<IOException>(() => container.RestoreAsync(destination, overwrite: false,
            FilePassword.ToCharArray(), CancellationToken.None));
        Assert.Equal(existing, await File.ReadAllBytesAsync(destination));

        await container.RestoreAsync(destination, overwrite: true, FilePassword.ToCharArray(), CancellationToken.None);

        Assert.Equal(Plaintext, await File.ReadAllBytesAsync(destination));
        Assert.Equal(destination, Assert.Single(Directory.EnumerateFiles(_local.FullName)));
    }

    [Fact]
    public async Task UnknownFileDoesNotLeaveAContainer()
    {
        using var client = await SignInAsync();

        var error = await Assert.ThrowsAsync<CipherVaultApiException>(() => ReceiveAsync(client, Guid.NewGuid()));

        Assert.Equal(HttpStatusCode.NotFound, error.StatusCode);
        Assert.Empty(Directory.EnumerateFiles(_local.FullName, "*", SearchOption.AllDirectories));
    }

    [Theory]
    [InlineData("../outside.bin")]
    [InlineData(@"C:\outside.bin")]
    public async Task UnsafeRemoteNameFallsBackToIdWithinChosenDirectory(string suggestedName)
    {
        using var client = await SignInAsync(new AlternateDownloadNameHandler(new SocketsHttpHandler(), suggestedName));
        FileMetadataResponse uploaded = await UploadAsync(client, FileEncryptionAlgorithm.Rc6, 16);
        await using var container = await ReceiveAsync(client, uploaded.Id);

        string destination = container.ResolveDestination(_local.FullName);

        Assert.Equal(Path.Combine(_local.FullName, $"{uploaded.Id:D}.bin"), destination);
    }

    public void Dispose() => _local.Delete(recursive: true);

    private Task<EncryptedFileDownload> ReceiveAsync(CipherVaultClient client, Guid id)
    {
        Directory.CreateDirectory(StagingPath);
        return EncryptedFileDownload.ReceiveAsync(client.Files, id, CancellationToken.None, StagingPath);
    }

    private async Task<FileMetadataResponse> UploadAsync(CipherVaultClient client, FileEncryptionAlgorithm algorithm, int keySizeInBytes)
    {
        var upload = new EncryptedFileUpload(client.Files, _local.FullName);
        using var source = new MemoryStream(Plaintext);
        return await upload.UploadAsync(source, source.Length, FileName, algorithm, keySizeInBytes, FilePassword.ToCharArray(),
            CancellationToken.None);
    }

    private async Task<CipherVaultClient> SignInAsync(HttpMessageHandler? handler = null)
    {
        var client = new CipherVaultClient(server.ConnectionOptions(), handler);
        try
        {
            await client.Auth.LoginAsync(new LoginRequest { Username = AuthApiFactory.TokenUsername, Password = AuthApiFactory.TokenPassword });
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private sealed class AlternateDownloadNameHandler(HttpMessageHandler inner, string name) : DelegatingHandler(inner)
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await base.SendAsync(request, cancellationToken);
            if (request.Method == HttpMethod.Get && request.RequestUri!.AbsolutePath.StartsWith("/api/files/", StringComparison.Ordinal) &&
                response.IsSuccessStatusCode)
            {
                response.Content.Headers.ContentDisposition = new ContentDispositionHeaderValue("attachment") { FileNameStar = name };
            }

            return response;
        }
    }
}
