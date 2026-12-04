using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinCipherTests
{
    [Fact]
    public void Cipher_ExposesMacGuffinSizesThroughTheInterface()
    {
        ISymmetricCipher cipher = new MacGuffinCipher(new byte[16]);

        Assert.Equal(8, cipher.BlockSizeInBytes);
        Assert.Equal(16, cipher.KeySizeInBytes);
    }

    [Fact]
    public void BlockOperations_ReuseOneInstanceAndPreserveBothInputs()
    {
        byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        ISymmetricCipher cipher = new MacGuffinCipher(key);
        byte[] first = Convert.FromHexString("0123456789ABCDEF");
        byte[] second = Convert.FromHexString("FEDCBA9876543210");
        byte[] originalFirst = (byte[])first.Clone();
        byte[] originalSecond = (byte[])second.Clone();
        byte[] firstEncrypted = new byte[8];
        byte[] secondEncrypted = new byte[8];

        cipher.EncryptBlock(first, firstEncrypted);
        cipher.EncryptBlock(second, secondEncrypted);

        Assert.Equal(originalFirst, first);
        Assert.Equal(originalSecond, second);

        byte[] originalFirstEncrypted = (byte[])firstEncrypted.Clone();
        byte[] originalSecondEncrypted = (byte[])secondEncrypted.Clone();
        byte[] recovered = new byte[8];

        cipher.DecryptBlock(firstEncrypted, recovered);
        Assert.Equal(originalFirst, recovered);
        cipher.DecryptBlock(secondEncrypted, recovered);
        Assert.Equal(originalSecond, recovered);
        Assert.Equal(originalFirstEncrypted, firstEncrypted);
        Assert.Equal(originalSecondEncrypted, secondEncrypted);

        cipher.EncryptBlock(first, recovered);
        Assert.Equal(originalFirstEncrypted, recovered);
    }

    [Fact]
    public void Constructor_PreservesTheKeyAndUsesTheScheduleCreatedAtConstruction()
    {
        byte[] key = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");
        byte[] originalKey = (byte[])key.Clone();
        ISymmetricCipher cipher = new MacGuffinCipher(key);
        byte[] plaintext = Convert.FromHexString("0123456789ABCDEF");
        byte[] first = new byte[8];
        byte[] second = new byte[8];

        Assert.Equal(originalKey, key);
        cipher.EncryptBlock(plaintext, first);
        Assert.Equal(originalKey, key);

        Array.Fill(key, byte.MaxValue);
        cipher.EncryptBlock(plaintext, second);

        Assert.Equal(first, second);
    }

    [Theory]
    [InlineData(15)]
    [InlineData(17)]
    public void Constructor_RejectsInvalidKeyLength(int length)
    {
        byte[] key = new byte[length];

        Assert.Throws<ArgumentException>("key", () => new MacGuffinCipher(key));
    }

    [Theory]
    [InlineData(7, 8, "input")]
    [InlineData(9, 8, "input")]
    [InlineData(8, 7, "output")]
    [InlineData(8, 9, "output")]
    public void BlockOperations_RejectInvalidLengthsWithoutWriting(int inputLength, int outputLength, string parameter)
    {
        ISymmetricCipher cipher = new MacGuffinCipher(new byte[16]);
        byte[] input = new byte[inputLength];
        byte[] output = new byte[outputLength];
        Array.Fill(output, (byte)0xA5);
        byte[] originalOutput = (byte[])output.Clone();

        Assert.Throws<ArgumentException>(parameter, () => cipher.EncryptBlock(input, output));
        Assert.Equal(originalOutput, output);
        Assert.Throws<ArgumentException>(parameter, () => cipher.DecryptBlock(input, output));
        Assert.Equal(originalOutput, output);
    }

    [Fact]
    public void BlockOperations_RejectCoincidentAndPartiallyOverlappingBuffersWithoutWriting()
    {
        ISymmetricCipher cipher = new MacGuffinCipher(new byte[16]);
        byte[] buffer = Convert.FromHexString("001122334455667788");
        byte[] original = (byte[])buffer.Clone();

        for (int outputOffset = 0; outputOffset <= 1; outputOffset++)
        {
            Assert.Throws<ArgumentException>("output", () =>
                cipher.EncryptBlock(buffer.AsSpan(0, 8), buffer.AsSpan(outputOffset, 8)));
            Assert.Equal(original, buffer);
            Assert.Throws<ArgumentException>("output", () =>
                cipher.DecryptBlock(buffer.AsSpan(0, 8), buffer.AsSpan(outputOffset, 8)));
            Assert.Equal(original, buffer);
        }
    }
}
