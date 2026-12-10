using System.IO;
using System.Security.Cryptography;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Tests.FileFormat;

public sealed class StreamingFileCipherTests
{
    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 0, 16)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 3, 16)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 8, 16)]
    [InlineData(FileEncryptionAlgorithm.Rc6, 19, 24)]
    [InlineData(FileEncryptionAlgorithm.Rc6, 2 * StreamingFileCipher.BufferSize + 9, 32)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, StreamingFileCipher.BufferSize + 3, 16)]
    public async Task FileRoundTrip_RestoresEveryByte(FileEncryptionAlgorithm algorithm, int length, int keySizeInBytes)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-tests-");
        try
        {
            string original = Path.Combine(directory.FullName, "original.bin");
            string encrypted = Path.Combine(directory.FullName, "encrypted.cvlt");
            string recovered = Path.Combine(directory.FullName, "recovered.bin");
            byte[] masterKey = StreamingFileCipher.GenerateMasterKey();
            await WritePatternAsync(original, length);

            await StreamingFileCipher.EncryptFileAsync(original, encrypted, algorithm, keySizeInBytes, masterKey);
            await StreamingFileCipher.DecryptFileAsync(encrypted, recovered, masterKey);

            await AssertFilesEqualAsync(original, recovered, length);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task Streams_HandleShortReadsAndMatchWholeMessageCbc()
    {
        byte[] masterKey = Convert.FromHexString("00112233445566778899AABBCCDDEEFF102132435465768798A9BACBDCEDFE0F");
        byte[] plaintext = new byte[StreamingFileCipher.BufferSize + 13];
        new Random(0x4243).NextBytes(plaintext);
        using var source = new FragmentedStream(plaintext, 503);
        using var encrypted = new MemoryStream();

        await StreamingFileCipher.EncryptAsync(
            source, encrypted, plaintext.Length, FileEncryptionAlgorithm.MacGuffin, 16, masterKey);

        encrypted.Position = 0;
        EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(encrypted);
        byte[] expected = new byte[header.CiphertextLength];
        byte[] key = new byte[header.KeySizeInBytes];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, key, header.Salt, "CipherVault/v1/encryption"u8);
        var mode = new CbcMode(new MacGuffinCipher(key), header.Iv);
        mode.EncryptBlocks(Pkcs7Padding.Pad(plaintext, mode.BlockSizeInBytes), expected);
        byte[] actual = new byte[expected.Length];
        await encrypted.ReadExactlyAsync(actual);
        Assert.Equal(expected, actual);

        using var fragmentedFile = new FragmentedStream(encrypted.ToArray(), 7);
        using var recovered = new MemoryStream();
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
            await WritePatternAsync(source, 19);
            await WritePatternAsync(unchanged, 19);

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

    private static async Task WritePatternAsync(string path, int length)
    {
        await using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, useAsync: true);
        byte[] buffer = new byte[4096];
        var random = new Random(0xC0BC);
        for (int remaining = length; remaining > 0;)
        {
            random.NextBytes(buffer);
            int count = Math.Min(remaining, buffer.Length);
            await file.WriteAsync(buffer.AsMemory(0, count));
            remaining -= count;
        }
    }

    private static async Task AssertFilesEqualAsync(string expectedPath, string actualPath, int length)
    {
        await using var expected = new FileStream(expectedPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
        await using var actual = new FileStream(actualPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
        Assert.Equal((long)length, expected.Length);
        Assert.Equal(expected.Length, actual.Length);

        byte[] expectedBuffer = new byte[4096];
        byte[] actualBuffer = new byte[4096];
        for (int remaining = length; remaining > 0;)
        {
            int count = Math.Min(remaining, expectedBuffer.Length);
            await expected.ReadExactlyAsync(expectedBuffer.AsMemory(0, count));
            await actual.ReadExactlyAsync(actualBuffer.AsMemory(0, count));
            Assert.True(expectedBuffer.AsSpan(0, count).SequenceEqual(actualBuffer.AsSpan(0, count)));
            remaining -= count;
        }
    }

    private sealed class FragmentedStream(byte[] data, int maxReadSize, Action? beforeRead = null) : MemoryStream(data)
    {
        public override bool CanSeek => false;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            beforeRead?.Invoke();
            return base.ReadAsync(buffer[..Math.Min(maxReadSize, buffer.Length)], cancellationToken);
        }
    }
}
