using System.Security.Cryptography;
using CipherVault.Cryptography.FileFormat;

namespace CipherVault.Tests.FileFormat;

public sealed class AuthenticatedFileCipherTests
{
    private static ReadOnlySpan<byte> TestPlaintext => "CipherVault integration test, several blocks."u8;

    [Theory]
    [InlineData("master key")]
    [InlineData("magic")]
    [InlineData("salt")]
    [InlineData("IV")]
    [InlineData("ciphertext")]
    [InlineData("HMAC")]
    [InlineData("truncated")]
    [InlineData("appended")]
    public async Task DecryptFileAsync_RejectsInvalidFilesAndLeavesExistingFilesIntact(string change)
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
            await StreamingFileCipher.EncryptFileAsync(original, encrypted, FileEncryptionAlgorithm.Rc6, 24, masterKey);
            byte[] artifact = await ReadFixtureAsync(encrypted);

            byte[] keyForDecryption = (byte[])masterKey.Clone();
            switch (change)
            {
                case "master key": keyForDecryption[0] ^= 1; break;
                case "magic": artifact[0] ^= 1; break;
                case "salt": artifact[8] ^= 1; break;
                case "IV": artifact[40] ^= 1; break;
                case "ciphertext": artifact[64] ^= 1; break;
                case "HMAC": artifact[^1] ^= 1; break;
                case "truncated": artifact = artifact[..^1]; break;
                case "appended": artifact = [.. artifact, 0xA5]; break;
                default: throw new ArgumentOutOfRangeException(nameof(change));
            }

            await File.WriteAllBytesAsync(encrypted, artifact);
            byte[] existingDestination = [0xA5, 0x5A];
            if (change == "master key")
            {
                await File.WriteAllBytesAsync(recovered, existingDestination);
            }

            CryptographicException error = await Assert.ThrowsAsync<CryptographicException>(() =>
                StreamingFileCipher.DecryptFileAsync(encrypted, recovered, keyForDecryption));

            Assert.Equal("The CipherVault file could not be authenticated or decrypted.", error.Message);
            Assert.Null(error.InnerException);
            if (change == "master key")
            {
                Assert.Equal(existingDestination, await ReadFixtureAsync(recovered));
            }
            else
            {
                Assert.False(File.Exists(recovered));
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

    [Fact]
    public async Task EncryptFileAsync_UsesFreshSaltAndIvAndAuthenticatesEveryStoredByte()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("ciphervault-auth-tests-");
        try
        {
            string original = Path.Combine(directory.FullName, "original.bin");
            string firstPath = Path.Combine(directory.FullName, "first.cvlt");
            string secondPath = Path.Combine(directory.FullName, "second.cvlt");
            byte[] masterKey = StreamingFileCipher.GenerateMasterKey();
            await File.WriteAllBytesAsync(original, TestPlaintext.ToArray());

            await StreamingFileCipher.EncryptFileAsync(original, firstPath, FileEncryptionAlgorithm.MacGuffin, 16, masterKey);
            await StreamingFileCipher.EncryptFileAsync(original, secondPath, FileEncryptionAlgorithm.MacGuffin, 16, masterKey);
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
