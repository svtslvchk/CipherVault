using System.IO;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.FileFormat;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Tests.FileFormat;

public sealed class StreamingFileCipherTests
{
    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 0)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 3)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 8)]
    [InlineData(FileEncryptionAlgorithm.Rc6, 19)]
    [InlineData(FileEncryptionAlgorithm.Rc6, 2 * StreamingFileCipher.BufferSize + 9)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, StreamingFileCipher.BufferSize + 3)]
    public async Task FileRoundTrip_RestoresEveryByte(FileEncryptionAlgorithm algorithm, int length)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-tests-");
        try
        {
            string original = Path.Combine(directory.FullName, "original.bin");
            string encrypted = Path.Combine(directory.FullName, "encrypted.cvlt");
            string recovered = Path.Combine(directory.FullName, "recovered.bin");
            byte[] key = new byte[16];
            byte[] salt = new byte[32];
            await WritePatternAsync(original, length);

            await StreamingFileCipher.EncryptFileAsync(original, encrypted, algorithm, key, salt);
            await StreamingFileCipher.DecryptFileUnauthenticatedAsync(encrypted, recovered, key);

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
        byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        byte[] salt = new byte[32];
        byte[] plaintext = new byte[StreamingFileCipher.BufferSize + 13];
        new Random(0x4243).NextBytes(plaintext);
        using var source = new FragmentedStream(plaintext, 503);
        using var encrypted = new MemoryStream();

        await StreamingFileCipher.EncryptAsync(
            source, encrypted, plaintext.Length, FileEncryptionAlgorithm.MacGuffin, key, salt);

        encrypted.Position = 0;
        EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(encrypted);
        byte[] expected = new byte[header.CiphertextLength];
        var mode = new CbcMode(new MacGuffinCipher(key), header.Iv);
        mode.EncryptBlocks(Pkcs7Padding.Pad(plaintext, mode.BlockSizeInBytes), expected);
        byte[] actual = new byte[expected.Length];
        await encrypted.ReadExactlyAsync(actual);
        Assert.Equal(expected, actual);

        using var fragmentedFile = new FragmentedStream(encrypted.ToArray(), 7);
        using var recovered = new MemoryStream();
        await StreamingFileCipher.DecryptUnauthenticatedAsync(fragmentedFile, recovered, key);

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
            source, output, plaintext.Length, FileEncryptionAlgorithm.Rc6, new byte[16], new byte[32], cancellation.Token));
    }

    [Fact]
    public async Task DecryptAsync_RejectsInvalidPaddingBeforeWritingTheLastBlock()
    {
        using var plaintext = new MemoryStream(new byte[8]);
        using var encrypted = new MemoryStream();
        byte[] key = new byte[16];
        await StreamingFileCipher.EncryptAsync(
            plaintext, encrypted, plaintext.Length, FileEncryptionAlgorithm.MacGuffin, key, new byte[32]);
        encrypted.Position = 0;
        EncryptedFileHeader.ReadFileHeader(encrypted);
        encrypted.GetBuffer()[(int)encrypted.Position + 7] ^= 8;
        encrypted.Position = 0;
        using var recovered = new MemoryStream();

        await Assert.ThrowsAsync<ArgumentException>(() =>
            StreamingFileCipher.DecryptUnauthenticatedAsync(encrypted, recovered, key));

        Assert.Equal(8L, recovered.Length);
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
                source, source, FileEncryptionAlgorithm.Rc6, new byte[16], new byte[32]));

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
