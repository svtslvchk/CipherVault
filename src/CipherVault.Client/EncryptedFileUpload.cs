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
            await using FileStream container = TemporaryContainer.Open(temporaryDirectory);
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
}
