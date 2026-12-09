using System.Security.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Cryptography.FileFormat;

internal static class StreamingFileCipher
{
    internal const int BufferSize = 64 * 1024;

    internal static Task EncryptFileAsync(
        string sourcePath, string destinationPath, FileEncryptionAlgorithm algorithm,
        ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> salt, CancellationToken cancellationToken = default)
    {
        return ProcessFileAsync(sourcePath, destinationPath,
            (source, destination) => EncryptAsync(source, destination, source.Length, algorithm, key, salt, cancellationToken),
            cancellationToken);
    }

    internal static Task DecryptFileUnauthenticatedAsync(
        string sourcePath, string destinationPath, ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        return ProcessFileAsync(sourcePath, destinationPath,
            (source, destination) => DecryptUnauthenticatedAsync(source, destination, key, cancellationToken),
            cancellationToken);
    }

    internal static async Task EncryptAsync(
        Stream source, Stream destination, long plaintextLength, FileEncryptionAlgorithm algorithm,
        ReadOnlyMemory<byte> key, ReadOnlyMemory<byte> salt, CancellationToken cancellationToken = default)
    {
        ValidateStreams(source, destination);
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        cancellationToken.ThrowIfCancellationRequested();

        ISymmetricCipher cipher = CreateCipher(algorithm, key.Span);
        int blockSize = cipher.BlockSizeInBytes;
        byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
        long ciphertextLength = checked(plaintextLength + (blockSize - plaintextLength % blockSize));
        var header = new EncryptedFileHeader(
            algorithm, FileEncryptionMode.Cbc, cipher.KeySizeInBytes, salt.Span, iv, ciphertextLength);

        await destination.WriteAsync(header.Serialize(), cancellationToken).ConfigureAwait(false);
        await EncryptPayloadAsync(source, destination, plaintextLength, new CbcMode(cipher, iv), iv, cancellationToken)
            .ConfigureAwait(false);

        // Reserve the format's authentication tag field until HMAC is integrated.
        await destination.WriteAsync(new byte[EncryptedFileHeader.AuthenticationTagSizeInBytes], cancellationToken)
            .ConfigureAwait(false);
    }

    internal static async Task DecryptUnauthenticatedAsync(
        Stream source, Stream destination, ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
    {
        ValidateStreams(source, destination);
        cancellationToken.ThrowIfCancellationRequested();

        EncryptedFileHeader header = await EncryptedFileHeader.ReadFileHeaderAsync(source, cancellationToken)
            .ConfigureAwait(false);
        if (key.Length != header.KeySizeInBytes)
        {
            throw new ArgumentException("The key length does not match the file header.", nameof(key));
        }

        ISymmetricCipher cipher = CreateCipher(header.Algorithm, key.Span);
        byte[] iv = header.Iv.ToArray();
        await DecryptPayloadAsync(source, destination, header.CiphertextLength, new CbcMode(cipher, iv), iv, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task EncryptPayloadAsync(
        Stream source, Stream destination, long plaintextLength, CbcMode mode, byte[] previous,
        CancellationToken cancellationToken)
    {
        int blockSize = mode.BlockSizeInBytes;
        byte[] input = new byte[BufferSize];
        byte[] output = new byte[BufferSize];
        int tailLength = (int)(plaintextLength % blockSize);

        for (long remaining = plaintextLength - tailLength; remaining > 0;)
        {
            int count = (int)Math.Min(remaining, BufferSize);
            await source.ReadExactlyAsync(input.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            mode.EncryptBlocks(input.AsSpan(0, count), output.AsSpan(0, count), previous);
            output.AsSpan(count - blockSize, blockSize).CopyTo(previous);
            await destination.WriteAsync(output.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            remaining -= count;
        }

        await source.ReadExactlyAsync(input.AsMemory(0, tailLength), cancellationToken).ConfigureAwait(false);
        if (await source.ReadAsync(output.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) != 0)
        {
            throw new InvalidDataException("The input exceeds the declared plaintext length.");
        }

        byte[] padded = Pkcs7Padding.Pad(input.AsSpan(0, tailLength), blockSize);
        mode.EncryptBlocks(padded, output.AsSpan(0, blockSize), previous);
        await destination.WriteAsync(output.AsMemory(0, blockSize), cancellationToken).ConfigureAwait(false);
    }

    private static async Task DecryptPayloadAsync(
        Stream source, Stream destination, long ciphertextLength, CbcMode mode, byte[] previous,
        CancellationToken cancellationToken)
    {
        int blockSize = mode.BlockSizeInBytes;
        byte[] input = new byte[BufferSize];
        byte[] output = new byte[BufferSize];

        for (long remaining = ciphertextLength - blockSize; remaining > 0;)
        {
            int count = (int)Math.Min(remaining, BufferSize);
            await source.ReadExactlyAsync(input.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            mode.DecryptBlocks(input.AsSpan(0, count), output.AsSpan(0, count), previous);
            input.AsSpan(count - blockSize, blockSize).CopyTo(previous);
            await destination.WriteAsync(output.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            remaining -= count;
        }

        await source.ReadExactlyAsync(input.AsMemory(0, blockSize), cancellationToken).ConfigureAwait(false);
        mode.DecryptBlocks(input.AsSpan(0, blockSize), output.AsSpan(0, blockSize), previous);
        byte[] tail = Pkcs7Padding.Unpad(output.AsSpan(0, blockSize), blockSize);
        await source.ReadExactlyAsync(input.AsMemory(0, EncryptedFileHeader.AuthenticationTagSizeInBytes), cancellationToken)
            .ConfigureAwait(false);
        if (await source.ReadAsync(input.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) != 0)
        {
            throw new InvalidDataException("The file contains unexpected data after the authentication tag.");
        }

        await destination.WriteAsync(tail, cancellationToken).ConfigureAwait(false);
    }

    private static async Task ProcessFileAsync(
        string sourcePath, string destinationPath, Func<FileStream, FileStream, Task> transform,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string destination = Path.GetFullPath(destinationPath);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".ciphervault-{Guid.NewGuid():N}.tmp");
        bool temporaryCreated = false;
        try
        {
            await using var source = new FileStream(
                sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            await using (var output = new FileStream(
                temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, BufferSize,
                FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                temporaryCreated = true;
                await transform(source, output).ConfigureAwait(false);
                await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: false);
            temporaryCreated = false;
        }
        finally
        {
            if (temporaryCreated)
            {
                File.Delete(temporary);
            }
        }
    }

    private static ISymmetricCipher CreateCipher(FileEncryptionAlgorithm algorithm, ReadOnlySpan<byte> key) => algorithm switch
    {
        FileEncryptionAlgorithm.Rc6 => new Rc6Cipher(key),
        FileEncryptionAlgorithm.MacGuffin => new MacGuffinCipher(key),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };

    private static void ValidateStreams(Stream source, Stream destination)
    {
        ArgumentNullException.ThrowIfNull(source);
        ArgumentNullException.ThrowIfNull(destination);

        if (!source.CanRead)
        {
            throw new ArgumentException("The source stream must be readable.", nameof(source));
        }

        if (!destination.CanWrite || ReferenceEquals(source, destination))
        {
            throw new ArgumentException("The destination stream must be writable and separate from the source.", nameof(destination));
        }
    }
}
