using CipherVault.Contracts.Files;
using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Client;

internal sealed class EncryptedFileUpload(FilesApiClient files, string? temporaryDirectory = null)
{
    internal async Task<FileMetadataResponse> UploadAsync(
        Stream source, long length, string name, FileEncryptionAlgorithm algorithm, int keySizeInBytes,
        Memory<char> password, CancellationToken cancellationToken)
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using FileStream container = OpenTemporaryContainer();
            await StreamingFileCipher.EncryptWithPasswordAsync(source, container, length, algorithm, keySizeInBytes,
                password, cancellationToken).ConfigureAwait(false);
            password.Span.Clear();

            container.Position = 0;
            return await files.UploadAsync(container, name, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            password.Span.Clear();
        }
    }

    private FileStream OpenTemporaryContainer()
    {
        string path = Path.Combine(temporaryDirectory ?? Path.GetTempPath(), $".ciphervault-upload-{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.ReadWrite,
            Share = FileShare.None,
            BufferSize = 64 * 1024,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan | FileOptions.DeleteOnClose
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }
}
