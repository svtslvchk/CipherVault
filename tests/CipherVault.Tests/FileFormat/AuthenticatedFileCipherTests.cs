using System.Security.Cryptography;
using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Tests.FileFormat;

public sealed class AuthenticatedFileCipherTests
{
    private static ReadOnlySpan<byte> TestPlaintext => "CipherVault integration test, several blocks."u8;

    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, "master key")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "magic")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "version")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "key size")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "salt")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "IV")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "ciphertext")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "HMAC")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "truncated HMAC")]
    [InlineData(FileEncryptionAlgorithm.Rc6, "appended")]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, "master key")]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, "IV")]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, "ciphertext")]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, "truncated ciphertext")]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, "missing HMAC")]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, "unsupported format")]
    public async Task DecryptFileAsync_RejectsInvalidFilesAndLeavesExistingFilesIntact(
        FileEncryptionAlgorithm algorithm, string change)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-auth-tests-");
        try
        {
            string original = Path.Combine(directory.FullName, "original.bin");
            string encrypted = Path.Combine(directory.FullName, "encrypted.cvlt");
            string recovered = Path.Combine(directory.FullName, "recovered.bin");
            byte[] masterKey = StreamingFileCipher.GenerateMasterKey();
            byte[] plaintext = TestPlaintext.ToArray();
            await File.WriteAllBytesAsync(original, plaintext);
            int keySizeInBytes = algorithm == FileEncryptionAlgorithm.Rc6 ? 24 : 16;
            await StreamingFileCipher.EncryptFileAsync(original, encrypted, algorithm, keySizeInBytes, masterKey);
            byte[] artifact = await ReadFixtureAsync(encrypted);
            using var container = new MemoryStream(artifact);
            EncryptedFileHeader header = EncryptedFileHeader.ReadFileHeader(container);
            int ciphertextOffset = (int)container.Position;
            int tagOffset = ciphertextOffset + (int)header.CiphertextLength;

            byte[] keyForDecryption = (byte[])masterKey.Clone();
            switch (change)
            {
                case "master key": keyForDecryption[0] ^= 1; break;
                case "magic": artifact[0] ^= 1; break;
                case "version": artifact[4] = EncryptedFileHeader.CurrentVersion + 1; break;
                case "key size": artifact[7] = 32; break;
                case "salt": artifact[8] ^= 1; break;
                case "IV": artifact[ciphertextOffset - sizeof(long) - header.Iv.Length] ^= 1; break;
                case "ciphertext": artifact[ciphertextOffset] ^= 1; break;
                case "HMAC": artifact[^1] ^= 1; break;
                case "truncated HMAC": artifact = artifact[..^1]; break;
                case "truncated ciphertext": artifact = [.. artifact.AsSpan(0, tagOffset - 1), .. artifact.AsSpan(tagOffset)]; break;
                case "missing HMAC": artifact = artifact[..tagOffset]; break;
                case "appended": artifact = [.. artifact, 0xA5]; break;
                case "unsupported format": artifact = "An ordinary text file with no CipherVault container header."u8.ToArray(); break;
                default: throw new ArgumentOutOfRangeException(nameof(change));
            }

            await File.WriteAllBytesAsync(encrypted, artifact);
            if (change == "key size")
            {
                using var changedHeader = new MemoryStream(artifact);
                Assert.Equal(32, EncryptedFileHeader.ReadFileHeader(changedHeader).KeySizeInBytes);
            }

            CryptographicException error = await Assert.ThrowsAsync<CryptographicException>(() =>
                StreamingFileCipher.DecryptFileAsync(encrypted, recovered, keyForDecryption));

            Assert.Equal("The CipherVault file could not be authenticated or decrypted.", error.Message);
            Assert.Null(error.InnerException);
            Assert.False(File.Exists(recovered));
            if (change == "master key")
            {
                byte[] existingDestination = [0xA5, 0x5A];
                await File.WriteAllBytesAsync(recovered, existingDestination);
                await Assert.ThrowsAsync<CryptographicException>(() =>
                    StreamingFileCipher.DecryptFileAsync(encrypted, recovered, keyForDecryption));
                Assert.Equal(existingDestination, await ReadFixtureAsync(recovered));
            }

            Assert.Equal(artifact, await ReadFixtureAsync(encrypted));
            Assert.Equal(plaintext, await ReadFixtureAsync(original));
            Assert.Empty(directory.GetFiles(".ciphervault-*.tmp"));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData(FileEncryptionAlgorithm.Rc6, 24)]
    [InlineData(FileEncryptionAlgorithm.MacGuffin, 16)]
    public async Task EncryptFileAsync_UsesFreshSaltAndIvAndAuthenticatesEveryStoredByte(
        FileEncryptionAlgorithm algorithm, int keySizeInBytes)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-auth-tests-");
        try
        {
            string original = Path.Combine(directory.FullName, "original.bin");
            string firstPath = Path.Combine(directory.FullName, "first.cvlt");
            string secondPath = Path.Combine(directory.FullName, "second.cvlt");
            byte[] masterKey = StreamingFileCipher.GenerateMasterKey();
            await File.WriteAllBytesAsync(original, TestPlaintext.ToArray());

            await StreamingFileCipher.EncryptFileAsync(original, firstPath, algorithm, keySizeInBytes, masterKey);
            await StreamingFileCipher.EncryptFileAsync(original, secondPath, algorithm, keySizeInBytes, masterKey);
            byte[] first = await ReadFixtureAsync(firstPath);
            byte[] second = await ReadFixtureAsync(secondPath);
            using var firstStream = new MemoryStream(first);
            using var secondStream = new MemoryStream(second);
            EncryptedFileHeader firstHeader = EncryptedFileHeader.ReadFileHeader(firstStream);
            EncryptedFileHeader secondHeader = EncryptedFileHeader.ReadFileHeader(secondStream);
            int tagOffset = first.Length - EncryptedFileHeader.AuthenticationTagSizeInBytes;
            byte[] macKey = new byte[32];
            HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, macKey, firstHeader.Salt, "CipherVault/v1/authentication"u8);

            Assert.Equal(32, masterKey.Length);
            Assert.NotEqual(firstHeader.Salt.ToArray(), secondHeader.Salt.ToArray());
            Assert.NotEqual(firstHeader.Iv.ToArray(), secondHeader.Iv.ToArray());
            Assert.NotEqual(first[(int)firstStream.Position..tagOffset], second[(int)secondStream.Position..tagOffset]);
            Assert.Equal(HMACSHA256.HashData(macKey, first.AsSpan(0, tagOffset)), first[tagOffset..]);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task DecryptAsync_UsesTheVerifiedCopyEvenWhenTheInputChanges()
    {
        byte[] key = StreamingFileCipher.GenerateMasterKey();
        byte[] plaintext = TestPlaintext.ToArray();
        using var source = new MemoryStream(plaintext);
        using var file = new MemoryStream();
        await StreamingFileCipher.EncryptAsync(source, file, plaintext.Length, FileEncryptionAlgorithm.Rc6, 32, key);
        using var changingSource = new ChangingStream(file.ToArray());
        using var output = new MemoryStream();

        await StreamingFileCipher.DecryptAsync(changingSource, output, key);

        Assert.True(changingSource.WasChanged);
        Assert.Equal(plaintext, output.ToArray());
    }

    [Fact]
    public async Task DecryptAsync_CancellationDuringAuthenticationWritesNoPlaintext()
    {
        byte[] key = StreamingFileCipher.GenerateMasterKey();
        byte[] plaintext = TestPlaintext.ToArray();
        using var source = new MemoryStream(plaintext);
        using var file = new MemoryStream();
        await StreamingFileCipher.EncryptAsync(source, file, plaintext.Length, FileEncryptionAlgorithm.Rc6, 16, key);
        using var cancellation = new CancellationTokenSource();
        using var interrupted = new ChangingStream(file.ToArray(), cancellation);
        using var output = new MemoryStream();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            StreamingFileCipher.DecryptAsync(interrupted, output, key, cancellation.Token));

        Assert.Equal(0L, output.Length);
    }

    private static async Task<byte[]> ReadFixtureAsync(string path)
    {
        await using var stream = File.OpenRead(path);
        byte[] bytes = new byte[stream.Length];
        await stream.ReadExactlyAsync(bytes);
        return bytes;
    }

    private sealed class ChangingStream : MemoryStream
    {
        private readonly byte[] _bytes;
        private readonly CancellationTokenSource? _cancellation;

        public ChangingStream(byte[] bytes, CancellationTokenSource? cancellation = null) : base(bytes)
        {
            _bytes = bytes;
            _cancellation = cancellation;
        }
        public bool WasChanged { get; private set; }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Position >= 64 && _cancellation is not null)
            {
                _cancellation.Cancel();
            }

            int count = await base.ReadAsync(buffer, cancellationToken);
            if (count == 0 && !WasChanged)
            {
                _bytes[64] ^= 1;
                WasChanged = true;
            }

            return count;
        }
    }
}
