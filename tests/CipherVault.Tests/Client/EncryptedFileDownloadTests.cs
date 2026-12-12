using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Contracts.Files;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Tests.Server;

namespace CipherVault.Tests.Client;

public sealed class EncryptedFileDownloadTests(FileUploadApiFactory server) : IClassFixture<FileUploadApiFactory>, IDisposable
{
    private const string FilePassword = "  Пароль файла для проверки  ";
    private const string FileName = "résumé.bin";
    private static readonly byte[] Plaintext = [0x00, 0xFE, 0xD6, 0x19, 0x42, 0x80];
    private readonly DirectoryInfo _local = Directory.CreateTempSubdirectory("ciphervault-download-tests-");
    private string StagingPath => Path.Combine(_local.FullName, "staging");

    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 32)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 16)]
    public async Task DownloadAndRestorePreserveOriginalBytes(FileEncryptionAlgorithm algorithm, int keySizeInBytes)
    {
        using var client = await SignInAsync();
        FileMetadataResponse uploaded = await UploadAsync(client, algorithm, keySizeInBytes);
        await using var container = await ReceiveAsync(client, uploaded.Id);
        Assert.Equal(FileName, container.Name);
        string destination = container.ResolveDestination(_local.FullName);
        Assert.Equal(Path.Combine(_local.FullName, FileName), destination);
        Assert.False(File.Exists(destination));

        char[] password = FilePassword.ToCharArray();
        await container.RestoreAsync(destination, overwrite: false, password, CancellationToken.None);

        Assert.Equal(Plaintext, await File.ReadAllBytesAsync(destination));
        Assert.All(password, character => Assert.Equal('\0', character));
        Assert.Equal(destination, Assert.Single(Directory.EnumerateFiles(_local.FullName)));
    }

    [Fact]
    public async Task WrongPasswordLeavesNoOutput()
    {
        using var client = await SignInAsync();
        FileMetadataResponse uploaded = await UploadAsync(client, FileEncryptionAlgorithm.Rc6, 16);
        await using var container = await ReceiveAsync(client, uploaded.Id);
        string destination = container.ResolveDestination(_local.FullName);
        char[] password = "A different file password".ToCharArray();

        await Assert.ThrowsAsync<CryptographicException>(() => container.RestoreAsync(destination, overwrite: false, password, CancellationToken.None));

        Assert.All(password, character => Assert.Equal('\0', character));
        Assert.Empty(Directory.EnumerateFiles(_local.FullName));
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

        await using var container = await ReceiveAsync(client, uploaded.Id);
        string destination = container.ResolveDestination(_local.FullName);
        byte[] existing = [0x21, 0x37];
        await File.WriteAllBytesAsync(destination, existing);
        char[] password = FilePassword.ToCharArray();
        Task Restore() => container.RestoreAsync(destination, overwrite: true, password, CancellationToken.None);

        if (offset >= 0)
        {
            await Assert.ThrowsAsync<InvalidDataException>(Restore);
        }
        else
        {
            await Assert.ThrowsAsync<CryptographicException>(Restore);
        }

        Assert.Equal(existing, await File.ReadAllBytesAsync(destination));
        Assert.Equal(destination, Assert.Single(Directory.EnumerateFiles(_local.FullName)));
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
        using var client = await SignInAsync(new AlternateDownloadNameHandler(server.Server.CreateHandler(), suggestedName));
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
        var client = new CipherVaultClient(new ClientOptions(), handler ?? server.Server.CreateHandler());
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
