using CipherVault.Server.Configuration;
using CipherVault.Server.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace CipherVault.Tests.Server;

public sealed class LocalFileStorageTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("ciphervault-storage-");

    [Fact]
    public async Task SaveReadAndDeletePreserveBytesAndUseAnOpaqueKey()
    {
        string root = Path.Combine(_directory.FullName, "storage");
        IFileStorage storage = CreateStorage(root);
        byte[] expected = new byte[140_017];
        new Random(23).NextBytes(expected);
        using var source = new MemoryStream(expected);

        string key = await storage.SaveAsync(source);

        Assert.True(Guid.TryParseExact(key, "N", out _));
        Assert.True(await storage.ExistsAsync(key));
        await using (Stream saved = await storage.OpenReadAsync(key))
        {
            byte[] actual = new byte[expected.Length];
            await saved.ReadExactlyAsync(actual);
            Assert.Equal(expected, actual);
            Assert.Equal(-1, saved.ReadByte());
        }

        await storage.DeleteAsync(key);

        Assert.False(await storage.ExistsAsync(key));
        Assert.Empty(Directory.GetFiles(root));
    }

    [Fact]
    public async Task SaveDoesNotOverwriteAFileCreatedBeforePublication()
    {
        byte[] occupied = [3, 5, 7];
        string? destination = null;
        IFileStorage storage = CreateStorage(_directory.FullName);
        using var source = new CallbackStream(async (output, token) =>
        {
            string temporary = Assert.Single(_directory.GetFiles(".upload-*.tmp")).Name;
            string key = temporary[".upload-".Length..^".tmp".Length];
            destination = Path.Combine(_directory.FullName, key);
            await File.WriteAllBytesAsync(destination, occupied, token);
            await output.WriteAsync(new byte[] { 8, 9 }, token);
        });

        await Assert.ThrowsAsync<IOException>(() => storage.SaveAsync(source));

        Assert.NotNull(destination);
        Assert.Equal(occupied, await File.ReadAllBytesAsync(destination));
        Assert.Empty(_directory.GetFiles(".upload-*.tmp"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SaveCleansUpAfterFailureOrCancellation(bool cancel)
    {
        IFileStorage storage = CreateStorage(_directory.FullName);
        using var cancellation = new CancellationTokenSource();
        using var source = new CallbackStream(async (output, token) =>
        {
            await output.WriteAsync(new byte[] { 0xA5 }, token);
            if (cancel)
            {
                cancellation.Cancel();
                token.ThrowIfCancellationRequested();
            }

            throw new IOException("Fixture read error.");
        });

        if (cancel)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => storage.SaveAsync(source, cancellation.Token));
        }
        else
        {
            await Assert.ThrowsAsync<IOException>(() => storage.SaveAsync(source, cancellation.Token));
        }

        Assert.Empty(_directory.GetFiles());
    }

    [Theory]
    [InlineData("../outside")]
    [InlineData("/tmp/outside")]
    [InlineData("C:\\outside")]
    [InlineData("00000000-0000-0000-0000-000000000001")]
    public async Task AllOperationsWithAnExistingKeyRejectInvalidKeys(string key)
    {
        IFileStorage storage = CreateStorage(_directory.FullName);

        await Assert.ThrowsAsync<ArgumentException>(() => storage.ExistsAsync(key));
        await Assert.ThrowsAsync<ArgumentException>(() => storage.OpenReadAsync(key));
        await Assert.ThrowsAsync<ArgumentException>(() => storage.DeleteAsync(key));
        Assert.Throws<ArgumentException>(() => storage.StageDeletion(key));
        Assert.Throws<ArgumentException>(() => storage.RestoreStagedDeletion(key));
        Assert.Throws<ArgumentException>(() => storage.CompleteStagedDeletion(key));
    }

    [UnixSymlinkFact]
    public async Task StorageRejectsDirectoryLinkIntroducedAfterInitialization()
    {
        string storagePath = Path.Combine(_directory.FullName, "storage");
        IFileStorage storage = CreateStorage(storagePath);
        string outside = _directory.CreateSubdirectory("outside").FullName;
        Directory.CreateSymbolicLink(storagePath, outside);
        Guid id = Guid.NewGuid();
        string key = id.ToString("N");
        byte[] expected = [0x58, 0xC2];
        string sentinel = Path.Combine(outside, key);
        await File.WriteAllBytesAsync(sentinel, expected);

        using var source = new MemoryStream([0xA1]);
        await Assert.ThrowsAsync<IOException>(() => storage.SaveAsync(source));
        await Assert.ThrowsAsync<IOException>(() => storage.OpenReadAsync(key));
        await Assert.ThrowsAsync<IOException>(() => storage.DeleteAsync(key));
        Assert.Throws<IOException>(() => storage.StageDeletion(key));
        Assert.Equal(expected, await File.ReadAllBytesAsync(sentinel));
        Assert.Single(Directory.EnumerateFiles(outside));
    }

    [UnixSymlinkFact]
    public async Task StorageRejectsLinkedFileAndLinkedPendingDeletionDirectory()
    {
        string root = _directory.CreateSubdirectory("storage").FullName;
        string outside = _directory.CreateSubdirectory("outside").FullName;
        IFileStorage storage = CreateStorage(root);
        byte[] expected = [0x58, 0xC2];
        string sentinel = Path.Combine(outside, "sentinel");
        await File.WriteAllBytesAsync(sentinel, expected);
        string linkKey = Guid.NewGuid().ToString("N");
        File.CreateSymbolicLink(Path.Combine(root, linkKey), sentinel);

        await Assert.ThrowsAsync<FileNotFoundException>(() => storage.OpenReadAsync(linkKey));
        Assert.Throws<IOException>(() => storage.StageDeletion(linkKey));

        using var source = new MemoryStream([0xA1]);
        string stored = await storage.SaveAsync(source);
        Directory.CreateSymbolicLink(Path.Combine(root, ".pending-deletion"), outside);
        Assert.Throws<IOException>(() => storage.StageDeletion(stored));
        Assert.True(await storage.ExistsAsync(stored));
        Assert.Equal(expected, await File.ReadAllBytesAsync(sentinel));
        Assert.Single(Directory.EnumerateFiles(outside));
    }

    public void Dispose() => _directory.Delete(recursive: true);

    private static LocalFileStorage CreateStorage(string root) =>
        new(Options.Create(new FileStorageOptions { RootPath = root }), NullLogger<LocalFileStorage>.Instance);

    private sealed class CallbackStream(Func<Stream, CancellationToken, Task> copy) : MemoryStream
    {
        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken) =>
            copy(destination, cancellationToken);
    }

    private sealed class UnixSymlinkFactAttribute : FactAttribute
    {
        public UnixSymlinkFactAttribute()
        {
            if (OperatingSystem.IsWindows())
            {
                Skip = "Creating symbolic links on Windows can require additional privileges.";
            }
        }
    }
}
