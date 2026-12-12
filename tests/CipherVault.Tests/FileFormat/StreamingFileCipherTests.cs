using System.IO;
using System.Security.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Tests.FileFormat;

public sealed class StreamingFileCipherTests
{
    public enum FileContent
    {
        Binary,
        Text,
        Zeros,
        Repeating,
        AllByteValues,
        Random
    }

    public static TheoryData<FileEncryptionAlgorithm, int, int, FileContent> FileRoundTripCases
    {
        get
        {
            TheoryData<FileEncryptionAlgorithm, int, int, FileContent> cases = new();
            foreach (FileEncryptionAlgorithm algorithm in new[] { FileEncryptionAlgorithm.Rc6, FileEncryptionAlgorithm.MacGuffin })
            {
                int blockSize = EncryptedFileHeader.GetBlockSize(algorithm);
                bool isRc6 = algorithm == FileEncryptionAlgorithm.Rc6;
                int longerKey = isRc6 ? 24 : 16;
                int longestKey = isRc6 ? 32 : 16;
                cases.Add(algorithm, 0, 16, FileContent.Binary);
                cases.Add(algorithm, 1, longerKey, FileContent.Binary);
                cases.Add(algorithm, blockSize - 1, 16, FileContent.Zeros);
                cases.Add(algorithm, blockSize, 16, FileContent.Random);
                cases.Add(algorithm, blockSize + 1, longerKey, FileContent.Binary);
                cases.Add(algorithm, 3 * blockSize, longestKey, FileContent.Repeating);
                cases.Add(algorithm, 3 * blockSize + 3, 16, FileContent.Text);
                cases.Add(algorithm, StreamingFileCipher.BufferSize + 3, longestKey, FileContent.Random);
                cases.Add(algorithm, 1_000_000, longerKey, FileContent.AllByteValues);
                cases.Add(algorithm, 10_000_000, longestKey, FileContent.Random);
            }

            return cases;
        }
    }

    [Theory]
    [MemberData(nameof(FileRoundTripCases))]
    public async Task FileRoundTrip_RestoresEveryByte(
        FileEncryptionAlgorithm algorithm, int length, int keySizeInBytes, FileContent content)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-tests-");
        try
        {
            string original = Path.Combine(directory.FullName, "original.bin");
            string encrypted = Path.Combine(directory.FullName, "encrypted.cvlt");
            string recovered = Path.Combine(directory.FullName, "recovered.bin");
            byte[] masterKey = StreamingFileCipher.GenerateMasterKey();
            await WriteFixtureAsync(original, length, content);

            await StreamingFileCipher.EncryptFileAsync(original, encrypted, algorithm, keySizeInBytes, masterKey);
            await StreamingFileCipher.DecryptFileAsync(encrypted, recovered, masterKey);

            await AssertFilesEqualAsync(original, recovered, length);
            using var container = File.Open(encrypted, FileMode.Open, FileAccess.Read, FileShare.None);
            EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(container);
            int blockSize = EncryptedFileHeader.GetBlockSize(algorithm);
            long expectedCiphertextLength = ((long)length / blockSize + 1) * blockSize;

            Assert.Equal(EncryptedFileHeader.CurrentVersion, header.Version);
            Assert.Equal(algorithm, header.Algorithm);
            Assert.Equal(FileEncryptionMode.Cbc, header.Mode);
            Assert.Equal(keySizeInBytes, header.KeySizeInBytes);
            Assert.Equal(EncryptedFileHeader.SaltSizeInBytes, header.Salt.Length);
            Assert.Equal(blockSize, header.Iv.Length);
            Assert.Equal(expectedCiphertextLength, header.CiphertextLength);
            Assert.Equal(expectedCiphertextLength + EncryptedFileHeader.AuthenticationTagSizeInBytes, container.Length - container.Position);
            Assert.Empty(directory.GetFiles(".ciphervault-*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 32)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 16)]
    public async Task Streams_HandleShortReadsAndMatchWholeMessageCbc(FileEncryptionAlgorithm algorithm, int keySizeInBytes)
    {
        byte[] masterKey = Convert.FromHexString("00112233445566778899AABBCCDDEEFF102132435465768798A9BACBDCEDFE0F");
        byte[] plaintext = new byte[StreamingFileCipher.BufferSize + 13];
        new Random(0x4243).NextBytes(plaintext);
        using var source = new FragmentedStream(plaintext, 503);
        using var encrypted = new BoundedWriteStream();

        await StreamingFileCipher.EncryptAsync(
            source, encrypted, plaintext.Length, algorithm, keySizeInBytes, masterKey);

        encrypted.Position = 0;
        EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(encrypted);
        byte[] expected = new byte[header.CiphertextLength];
        byte[] key = new byte[header.KeySizeInBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key, header.Salt, "CipherVault/v1/encryption"u8);
        ISymmetricCipher cipher = algorithm == FileEncryptionAlgorithm.Rc6 ? new Rc6Cipher(key) : new MacGuffinCipher(key);
        var mode = new CbcMode(cipher, header.Iv);
        mode.EncryptBlocks(Pkcs7Padding.Pad(plaintext, mode.BlockSizeInBytes), expected);
        byte[] actual = new byte[expected.Length];
        await encrypted.ReadExactlyAsync(actual);
        Assert.Equal(expected, actual);

        using var fragmentedFile = new FragmentedStream(encrypted.ToArray(), 7);
        using var recovered = new BoundedWriteStream();
        await StreamingFileCipher.DecryptAsync(fragmentedFile, recovered, masterKey);

        Assert.Equal(plaintext, recovered.ToArray());
    }

    [Fact]
    public async Task EncryptAsync_ObservesCancellationDuringReading()
    {
        using var cancellation = new CancellationTokenSource();
        byte[] plaintext = new byte[StreamingFileCipher.BufferSize + 1];
        using var source = new FragmentedStream(plaintext, 5, cancellation.Cancel);
        using var output = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StreamingFileCipher.EncryptAsync(
            source, output, plaintext.Length, FileEncryptionAlgorithm.Rc6, 16, new byte[32], cancellation.Token));
    }

    [Fact]
    public async Task DecryptAsync_RejectsAuthenticatedInvalidPaddingWithoutDisclosingItsCause()
    {
        using var plaintext = new MemoryStream(new byte[8]);
        using var encrypted = new MemoryStream();
        byte[] masterKey = new byte[32];
        await StreamingFileCipher.EncryptAsync(
            plaintext, encrypted, plaintext.Length, FileEncryptionAlgorithm.MacGuffin, 16, masterKey);
        encrypted.Position = 0;
        EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(encrypted);
        byte[] file = encrypted.ToArray();
        file[(int)encrypted.Position + 7] ^= 8;
        int tagOffset = file.Length - EncryptedFileHeader.AuthenticationTagSizeInBytes;
        byte[] macKey = new byte[32];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, macKey, header.Salt, "CipherVault/v1/authentication"u8);
        HMACSHA256.HashData(macKey, file.AsSpan(0, tagOffset), file.AsSpan(tagOffset));

        using var invalidFile = new MemoryStream(file);
        using var recovered = new MemoryStream();
        CryptographicException exception = await Assert.ThrowsAsync<CryptographicException>(() =>
            StreamingFileCipher.DecryptAsync(invalidFile, recovered, masterKey));

        Assert.Equal("The CipherVault file could not be authenticated or decrypted.", exception.Message);
        Assert.Null(exception.InnerException);
        Assert.Equal(8L, recovered.Length);

        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-padding-tests-");
        try
        {
            string encryptedPath = Path.Combine(directory.FullName, "invalid-padding.cvlt");
            string outputPath = Path.Combine(directory.FullName, "recovered.bin");
            await File.WriteAllBytesAsync(encryptedPath, file);

            CryptographicException fileException = await Assert.ThrowsAsync<CryptographicException>(() =>
                StreamingFileCipher.DecryptFileAsync(encryptedPath, outputPath, masterKey));

            Assert.Equal(exception.Message, fileException.Message);
            Assert.False(File.Exists(outputPath));
            Assert.Empty(directory.GetFiles(".ciphervault-*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task EncryptFileAsync_CannotOverwriteItsSource()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-tests-");
        try
        {
            string source = Path.Combine(directory.FullName, "original.bin");
            string unchanged = Path.Combine(directory.FullName, "unchanged.bin");
            await WriteFixtureAsync(source, 19, FileContent.Random);
            await WriteFixtureAsync(unchanged, 19, FileContent.Random);

            await Assert.ThrowsAsync<IOException>(() => StreamingFileCipher.EncryptFileAsync(
                source, source, FileEncryptionAlgorithm.Rc6, 16, new byte[32]));

            await AssertFilesEqualAsync(unchanged, source, 19);
            Assert.Equal(2, directory.GetFiles().Length);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task WriteFixtureAsync(string path, int length, FileContent content)
    {
        await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, useAsync: true);
        byte[] buffer = new byte[4096];
        var random = new Random(0xC0BC);
        byte[] pattern = content switch
        {
            FileContent.Binary => [0xA7, 0x00, 0xFE, 0x13, 0x80],
            FileContent.Text => "CipherVault test file.\r\nSecond line.\n"u8.ToArray(),
            FileContent.Zeros => [0],
            FileContent.Repeating => "CVLT"u8.ToArray(),
            FileContent.AllByteValues => Enumerable.Range(0, 256).Select(value => (byte)value).ToArray(),
            FileContent.Random => [],
            _ => throw new ArgumentOutOfRangeException(nameof(content))
        };

        for (int offset = 0; offset < length;)
        {
            int count = Math.Min(length - offset, buffer.Length);
            if (content == FileContent.Random)
            {
                random.NextBytes(buffer.AsSpan(0, count));
            }
            else
            {
                for (int index = 0; index < count; index++)
                {
                    buffer[index] = pattern[(offset + index) % pattern.Length];
                }
            }

            await file.WriteAsync(buffer.AsMemory(0, count));
            offset += count;
        }
    }

    private static async Task AssertFilesEqualAsync(string expectedPath, string actualPath, int length)
    {
        await using var expected = new FileStream(expectedPath, FileMode.Open, FileAccess.Read, FileShare.None, 4096, useAsync: true);
        await using var actual = new FileStream(actualPath, FileMode.Open, FileAccess.Read, FileShare.None, 4096, useAsync: true);
        Assert.Equal((long)length, expected.Length);
        Assert.Equal(expected.Length, actual.Length);

        byte[] expectedBuffer = new byte[4096];
        byte[] actualBuffer = new byte[4096];
        for (int offset = 0; offset < length;)
        {
            int count = Math.Min(length - offset, expectedBuffer.Length);
            await expected.ReadExactlyAsync(expectedBuffer.AsMemory(0, count));
            await actual.ReadExactlyAsync(actualBuffer.AsMemory(0, count));
            Assert.True(expectedBuffer.AsSpan(0, count).SequenceEqual(actualBuffer.AsSpan(0, count)),
                $"Files differ in the chunk starting at byte {offset}.");
            offset += count;
        }
    }

    private sealed class FragmentedStream(byte[] data, int maxReadSize, Action? beforeRead = null) : MemoryStream(data)
    {
        public override bool CanSeek => false;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Assert.InRange(buffer.Length, 0, StreamingFileCipher.BufferSize);
            beforeRead?.Invoke();
            return base.ReadAsync(buffer[..Math.Min(maxReadSize, buffer.Length)], cancellationToken);
        }
    }

    private sealed class BoundedWriteStream : MemoryStream
    {
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Assert.InRange(buffer.Length, 0, StreamingFileCipher.BufferSize);
            return base.WriteAsync(buffer, cancellationToken);
        }
    }
}
