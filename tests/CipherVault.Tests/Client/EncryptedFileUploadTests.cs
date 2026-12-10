using System.Net;
using System.Security.Cryptography;
using CipherVault.Client;
using CipherVault.Contracts.Authentication;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Tests.Server;

namespace CipherVault.Tests.Client;

public sealed class EncryptedFileUploadTests(FileUploadApiFactory server) : IClassFixture<FileUploadApiFactory>, IDisposable
{
    private const string FilePassword = "  Отдельный пароль файла  ";
    private readonly DirectoryInfo _local = Directory.CreateTempSubdirectory("ciphervault-upload-tests-");

    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 24, false)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 16, false)]
    [InlineData(FileEncryptionAlgorithm.Rc6, 32, true)]
    public async Task UploadPublishesDecryptableContainerAndPreservesSource(
        FileEncryptionAlgorithm algorithm, int keySizeInBytes, bool empty)
    {
        using var client = await SignInAsync(server.Server.CreateHandler());
        string temporary = _local.CreateSubdirectory("staging").FullName;
        var upload = new EncryptedFileUpload(client.Files, temporary);
        string sourcePath = Path.Combine(_local.FullName, "original.bin");
        byte[] plaintext = empty ? [] : Enumerable.Range(0, 131).Select(value => (byte)value).ToArray();
        await File.WriteAllBytesAsync(sourcePath, plaintext);
        char[] password = FilePassword.ToCharArray();

        await using var source = File.OpenRead(sourcePath);
        var uploaded = await upload.UploadAsync(source, source.Length, Path.GetFileName(sourcePath), algorithm,
            keySizeInBytes, password, CancellationToken.None);

        Assert.Equal("original.bin", uploaded.Name);
        Assert.Equal(plaintext, await File.ReadAllBytesAsync(sourcePath));
        Assert.Empty(Directory.EnumerateFileSystemEntries(temporary));
        Assert.All(password, character => Assert.Equal('\0', character));

        string storedPath = Path.Combine(server.StoragePath, uploaded.Id.ToString("N"));
        Assert.Equal(uploaded.SizeBytes, new FileInfo(storedPath).Length);
        Assert.True(uploaded.SizeBytes > plaintext.Length);
        byte[] masterKey;
        await using (var container = File.OpenRead(storedPath))
        {
            EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(container);
            Assert.Equal(algorithm, header.Algorithm);
            Assert.Equal(keySizeInBytes, header.KeySizeInBytes);
            masterKey = Rfc2898DeriveBytes.Pbkdf2(FilePassword, header.Salt, 600_000, HashAlgorithmName.SHA256,
                StreamingFileCipher.MasterKeySizeInBytes);
        }

        string decryptedPath = Path.Combine(_local.FullName, "decrypted.bin");
        try
        {
            await StreamingFileCipher.DecryptFileAsync(storedPath, decryptedPath, masterKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }

        Assert.Equal(plaintext, await File.ReadAllBytesAsync(decryptedPath));
    }

    [Fact]
    public async Task ServerSizeRejectionRemovesTemporaryContainer()
    {
        using var client = await SignInAsync(server.Server.CreateHandler());
        var upload = new EncryptedFileUpload(client.Files, _local.FullName);
        using var source = new MemoryStream(new byte[FileUploadApiFactory.MaxUploadBytes]);
        char[] password = FilePassword.ToCharArray();

        var error = await Assert.ThrowsAsync<CipherVaultApiException>(() => upload.UploadAsync(source, source.Length,
            "too-large.bin", FileEncryptionAlgorithm.Rc6, 16, password, CancellationToken.None));

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, error.StatusCode);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_local.FullName));
        Assert.All(password, character => Assert.Equal('\0', character));
        Assert.Empty(await client.Files.ListAsync());
    }

    [Fact]
    public async Task CancellationDuringUploadRemovesTemporaryContainer()
    {
        var handler = new PausedUploadHandler(server.Server.CreateHandler());
        using var client = await SignInAsync(handler);
        var upload = new EncryptedFileUpload(client.Files, _local.FullName);
        using var source = new MemoryStream([0x29, 0x7B]);
        using var cancellation = new CancellationTokenSource();
        char[] password = FilePassword.ToCharArray();

        var pending = upload.UploadAsync(source, source.Length, "cancel.bin", FileEncryptionAlgorithm.MacGuffin, 16, password,
            cancellation.Token);
        await handler.UploadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        cancellation.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.Empty(Directory.EnumerateFileSystemEntries(_local.FullName));
        Assert.All(password, character => Assert.Equal('\0', character));
        Assert.Empty(await client.Files.ListAsync());
    }

    public void Dispose() => _local.Delete(recursive: true);

    private static async Task<CipherVaultClient> SignInAsync(HttpMessageHandler handler)
    {
        var client = new CipherVaultClient(new ClientOptions(), handler);
        string username = $"upload-{Guid.NewGuid():N}";
        const string accountPassword = "Temporary account password";
        try
        {
            await client.Auth.RegisterAsync(new RegisterRequest { Username = username, Password = accountPassword });
            await client.Auth.LoginAsync(new LoginRequest { Username = username, Password = accountPassword });
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private sealed class PausedUploadHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        public TaskCompletionSource UploadStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method != HttpMethod.Post || request.RequestUri!.AbsolutePath != "/api/files")
            {
                return await base.SendAsync(request, cancellationToken);
            }

            await request.Content!.CopyToAsync(Stream.Null, cancellationToken);
            UploadStarted.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("The upload was expected to be cancelled.");
        }
    }
}
