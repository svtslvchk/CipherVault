using System.Security.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Cryptography.FileFormat;

public static class StreamingFileCipher
{
    public const int MasterKeySizeInBytes = 32;
    internal const int BufferSize = 64 * 1024;

    private const int PasswordIterations = 600_000;
    private const string InvalidFileMessage = "The CipherVault file could not be authenticated or decrypted.";

    public static byte[] GenerateMasterKey() => RandomNumberGenerator.GetBytes(MasterKeySizeInBytes);

    public static Task EncryptFileAsync(
        string sourcePath, string destinationPath, FileEncryptionAlgorithm algorithm, int keySizeInBytes,
        ReadOnlyMemory<byte> masterKey, CancellationToken cancellationToken = default)
    {
        ValidateMasterKey(masterKey);
        return ProcessFileAsync(sourcePath, destinationPath,
            (source, destination) => EncryptAsync(source, destination, source.Length, algorithm, keySizeInBytes, masterKey, cancellationToken),
            cancellationToken);
    }

    public static Task DecryptFileAsync(
        string sourcePath, string destinationPath, ReadOnlyMemory<byte> masterKey, CancellationToken cancellationToken = default)
    {
        ValidateMasterKey(masterKey);
        return ProcessFileAsync(sourcePath, destinationPath,
            (source, destination) => DecryptAsync(source, destination, masterKey, cancellationToken),
            cancellationToken);
    }

    public static async Task EncryptWithPasswordAsync(
        Stream source, Stream destination, long plaintextLength, FileEncryptionAlgorithm algorithm, int keySizeInBytes,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken = default)
    {
        ValidatePassword(password);
        cancellationToken.ThrowIfCancellationRequested();
        byte[] salt = RandomNumberGenerator.GetBytes(EncryptedFileHeader.SaltSizeInBytes);
        byte[] masterKey = new byte[MasterKeySizeInBytes];
        try
        {
            DerivePasswordMasterKey(password.Span, salt, masterKey);
            await EncryptAsync(source, destination, plaintextLength, algorithm, keySizeInBytes, masterKey, salt, cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    public static Task DecryptWithPasswordAsync(
        Stream source, string destinationPath, ReadOnlyMemory<char> password, bool overwrite = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ValidatePassword(password);
        return WriteOutputAsync(destinationPath,
            destination => DecryptAsync(source, destination, ReadOnlyMemory<byte>.Empty, password, cancellationToken),
            overwrite, cancellationToken);
    }

    internal static Task EncryptAsync(
        Stream source, Stream destination, long plaintextLength, FileEncryptionAlgorithm algorithm, int keySizeInBytes,
        ReadOnlyMemory<byte> masterKey, CancellationToken cancellationToken = default) =>
        EncryptAsync(source, destination, plaintextLength, algorithm, keySizeInBytes, masterKey, salt: null, cancellationToken);

    private static async Task EncryptAsync(
        Stream source, Stream destination, long plaintextLength, FileEncryptionAlgorithm algorithm, int keySizeInBytes,
        ReadOnlyMemory<byte> masterKey, byte[]? salt, CancellationToken cancellationToken)
    {
        ValidateStreams(source, destination);
        ValidateMasterKey(masterKey);
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        cancellationToken.ThrowIfCancellationRequested();

        int blockSize = EncryptedFileHeader.GetBlockSize(algorithm);
        if (blockSize == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(algorithm));
        }

        byte[] iv = RandomNumberGenerator.GetBytes(blockSize);
        salt ??= RandomNumberGenerator.GetBytes(EncryptedFileHeader.SaltSizeInBytes);
        long ciphertextLength = checked(plaintextLength + (blockSize - plaintextLength % blockSize));
        var header = new EncryptedFileHeader(
            algorithm, FileEncryptionMode.Cbc, keySizeInBytes, salt, iv, ciphertextLength);
        ISymmetricCipher cipher = CreateCipher(header, masterKey.Span);
        using IncrementalHash mac = CreateMac(masterKey.Span, salt);

        byte[] headerBytes = header.Serialize();
        mac.AppendData(headerBytes);
        await destination.WriteAsync(headerBytes, cancellationToken).ConfigureAwait(false);
        await EncryptPayloadAsync(source, destination, plaintextLength, new CbcMode(cipher, iv), iv, mac, cancellationToken)
            .ConfigureAwait(false);

        await destination.WriteAsync(mac.GetHashAndReset(), cancellationToken).ConfigureAwait(false);
    }

    internal static Task DecryptAsync(
        Stream source, Stream destination, ReadOnlyMemory<byte> masterKey, CancellationToken cancellationToken = default) =>
        DecryptAsync(source, destination, masterKey, ReadOnlyMemory<char>.Empty, cancellationToken);

    private static async Task DecryptAsync(Stream source, Stream destination, ReadOnlyMemory<byte> masterKey,
        ReadOnlyMemory<char> password, CancellationToken cancellationToken)
    {
        ValidateStreams(source, destination);
        bool usesPassword = !password.IsEmpty;
        if (!usesPassword)
        {
            ValidateMasterKey(masterKey);
        }

        cancellationToken.ThrowIfCancellationRequested();

        await using FileStream snapshot = OpenCiphertextSnapshot();
        byte[] operationKey = usesPassword ? new byte[MasterKeySizeInBytes] : masterKey.ToArray();
        EncryptedFileHeader header;
        ISymmetricCipher cipher;
        try
        {
            (EncryptedFileHeader parsedHeader, ReadOnlyMemory<byte> headerBytes) =
                await EncryptedFileHeader.ReadFileHeaderAsync(source, cancellationToken).ConfigureAwait(false);
            header = parsedHeader;
            if (usesPassword)
            {
                cancellationToken.ThrowIfCancellationRequested();
                DerivePasswordMasterKey(password.Span, header.Salt, operationKey);
            }

            using IncrementalHash mac = CreateMac(operationKey, header.Salt);
            mac.AppendData(headerBytes.Span);
            try
            {
                await CopyAndVerifyCiphertextAsync(source, snapshot, header.CiphertextLength, mac, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (EndOfStreamException)
            {
                throw new CryptographicException(InvalidFileMessage);
            }

            cancellationToken.ThrowIfCancellationRequested();
            cipher = CreateCipher(header, operationKey);
        }
        catch (Exception exception) when (!usesPassword && (exception is InvalidDataException or EndOfStreamException))
        {
            throw new CryptographicException(InvalidFileMessage);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(operationKey);
        }

        snapshot.Position = 0;
        byte[] iv = header.Iv.ToArray();
        await DecryptPayloadAsync(snapshot, destination, header.CiphertextLength, new CbcMode(cipher, iv), iv, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task CopyAndVerifyCiphertextAsync(
        Stream source, Stream snapshot, long ciphertextLength, IncrementalHash mac, CancellationToken cancellationToken)
    {
        byte[] buffer = new byte[BufferSize];
        for (long remaining = ciphertextLength; remaining > 0;)
        {
            int count = (int)Math.Min(remaining, buffer.Length);
            await source.ReadExactlyAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            mac.AppendData(buffer.AsSpan(0, count));
            await snapshot.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            remaining -= count;
        }

        byte[] tag = new byte[EncryptedFileHeader.AuthenticationTagSizeInBytes];
        await source.ReadExactlyAsync(tag, cancellationToken).ConfigureAwait(false);
        if (await source.ReadAsync(buffer.AsMemory(0, 1), cancellationToken).ConfigureAwait(false) != 0
            || !CryptographicOperations.FixedTimeEquals(tag, mac.GetHashAndReset()))
        {
            throw new CryptographicException(InvalidFileMessage);
        }
    }

    private static async Task EncryptPayloadAsync(
        Stream source, Stream destination, long plaintextLength, CbcMode mode, byte[] previous,
        IncrementalHash mac, CancellationToken cancellationToken)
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
            mac.AppendData(output.AsSpan(0, count));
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
        mac.AppendData(output.AsSpan(0, blockSize));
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
        byte[] tail;
        try
        {
            tail = Pkcs7Padding.Unpad(output.AsSpan(0, blockSize), blockSize);
        }
        catch (ArgumentException)
        {
            throw new CryptographicException(InvalidFileMessage);
        }

        await destination.WriteAsync(tail, cancellationToken).ConfigureAwait(false);
    }

    private static async Task ProcessFileAsync(
        string sourcePath, string destinationPath, Func<FileStream, FileStream, Task> transform,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        await using var source = new FileStream(
            sourcePath, FileMode.Open, FileAccess.Read, FileShare.Read, BufferSize,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        await WriteOutputAsync(destinationPath, output => transform(source, output), overwrite: false, cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task WriteOutputAsync(string destinationPath, Func<FileStream, Task> transform,
        bool overwrite, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        string destination = Path.GetFullPath(destinationPath);
        string temporary = Path.Combine(Path.GetDirectoryName(destination)!, $".ciphervault-{Guid.NewGuid():N}.tmp");
        bool temporaryCreated = false;
        try
        {
            await using (FileStream output = OpenPrivateFile(temporary, FileAccess.Write, FileOptions.None))
            {
                temporaryCreated = true;
                await transform(output).ConfigureAwait(false);
                await output.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite);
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

    private static FileStream OpenCiphertextSnapshot()
    {
        string path = Path.Combine(Path.GetTempPath(), $".ciphervault-{Guid.NewGuid():N}.tmp");
        if (OperatingSystem.IsWindows())
        {
            return OpenPrivateFile(path, FileAccess.ReadWrite, FileOptions.DeleteOnClose);
        }

        FileStream snapshot = OpenPrivateFile(path, FileAccess.ReadWrite, FileOptions.None);
        try
        {
            File.Delete(path);
            return snapshot;
        }
        catch
        {
            snapshot.Dispose();
            throw;
        }
    }

    private static FileStream OpenPrivateFile(string path, FileAccess access, FileOptions extraOptions)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = access,
            Share = FileShare.None,
            BufferSize = BufferSize,
            Options = FileOptions.Asynchronous | FileOptions.SequentialScan | extraOptions
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }

    private static ISymmetricCipher CreateCipher(EncryptedFileHeader header, ReadOnlySpan<byte> masterKey)
    {
        Span<byte> key = stackalloc byte[header.KeySizeInBytes];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key, header.Salt, "CipherVault/v1/encryption"u8);
            return header.Algorithm switch
            {
                FileEncryptionAlgorithm.Rc6 => new Rc6Cipher(key),
                FileEncryptionAlgorithm.MacGuffin => new MacGuffinCipher(key),
                _ => throw new CryptographicException(InvalidFileMessage)
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static IncrementalHash CreateMac(ReadOnlySpan<byte> masterKey, ReadOnlySpan<byte> salt)
    {
        Span<byte> key = stackalloc byte[EncryptedFileHeader.AuthenticationTagSizeInBytes];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key, salt, "CipherVault/v1/authentication"u8);
            return IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static void ValidateMasterKey(ReadOnlyMemory<byte> masterKey)
    {
        if (masterKey.Length != MasterKeySizeInBytes)
        {
            throw new ArgumentException("The master key must contain exactly 32 bytes.", nameof(masterKey));
        }
    }

    private static void ValidatePassword(ReadOnlyMemory<char> password)
    {
        if (password.IsEmpty)
        {
            throw new ArgumentException("The file password must not be empty.", nameof(password));
        }
    }

    private static void DerivePasswordMasterKey(ReadOnlySpan<char> password, ReadOnlySpan<byte> salt, Span<byte> masterKey) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, masterKey, PasswordIterations, HashAlgorithmName.SHA256);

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
