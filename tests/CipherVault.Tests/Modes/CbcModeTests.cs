using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;
using CipherVault.Cryptography.Modes;

namespace CipherVault.Tests.Modes;

public sealed class CbcModeTests
{
    [Theory]
    [InlineData(true, "00112233445566778899AABBCCDDEEFF", "8FC3A53656B1F778C129DF4E9848A41E")]
    [InlineData(false, "0011223344556677", "A560AE037FDC2DB4")]
    public void Cbc_MatchesTwoBlockVectorDerivedFromIndependentZeroBlockEncryption(
        bool useRc6, string ivHex, string zeroBlockCiphertext)
    {
        byte[] iv = Convert.FromHexString(ivHex);
        byte[] plaintext = Convert.FromHexString(ivHex + zeroBlockCiphertext);
        byte[] expected = Convert.FromHexString(zeroBlockCiphertext + zeroBlockCiphertext);
        IBlockCipherMode mode = new CbcMode(CreateCipher(useRc6), iv);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] recovered = new byte[plaintext.Length];
        iv[0] ^= 0xFF;

        mode.EncryptBlocks(plaintext, ciphertext);
        Assert.Equal(expected, ciphertext);

        mode.DecryptBlocks(expected, recovered);
        Assert.Equal(plaintext, recovered);

        mode.EncryptBlocks(plaintext, ciphertext);
        Assert.Equal(expected, ciphertext);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Cbc_UsesTheIvAndChainsEqualPlaintextBlocks(bool useRc6)
    {
        ISymmetricCipher cipher = CreateCipher(useRc6);
        int blockSize = cipher.BlockSizeInBytes;
        byte[] firstIv = new byte[blockSize];
        byte[] secondIv = new byte[blockSize];
        secondIv[0] = 1;
        byte[] plaintext = new byte[2 * blockSize];
        byte[] first = new byte[plaintext.Length];
        byte[] second = new byte[plaintext.Length];

        new CbcMode(cipher, firstIv).EncryptBlocks(plaintext, first);
        new CbcMode(cipher, secondIv).EncryptBlocks(plaintext, second);

        Assert.NotEqual(first[..blockSize], second[..blockSize]);
        Assert.NotEqual(first[..blockSize], first[blockSize..]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Cbc_RejectsInvalidIvLengths(bool useRc6)
    {
        ISymmetricCipher cipher = CreateCipher(useRc6);
        int blockSize = cipher.BlockSizeInBytes;
        var paddedCipher = new CbcCipher(cipher);
        byte[] ciphertext = new byte[blockSize];

        Assert.Throws<ArgumentException>("iv", () => new CbcMode(cipher, new byte[blockSize - 1]));
        Assert.Throws<ArgumentException>("iv", () => paddedCipher.Decrypt(ciphertext, new byte[blockSize + 1]));
    }

    [Theory]
    [InlineData(true, 0)]
    [InlineData(false, 0)]
    [InlineData(true, 19)]
    [InlineData(false, 11)]
    public void PaddedCbc_RoundTripsWithAFreshIvOnEveryEncryption(bool useRc6, int length)
    {
        ISymmetricCipher cipher = CreateCipher(useRc6);
        var paddedCipher = new CbcCipher(cipher);
        int blockSize = cipher.BlockSizeInBytes;
        byte[] plaintext = Enumerable.Range(0, length).Select(value => (byte)value).ToArray();

        var first = paddedCipher.Encrypt(plaintext);
        var second = paddedCipher.Encrypt(plaintext);

        Assert.Equal(blockSize, first.IV.Length);
        Assert.Equal(blockSize, second.IV.Length);
        Assert.Equal((length / blockSize + 1) * blockSize, first.Ciphertext.Length);
        Assert.NotEqual(first.IV, second.IV);
        Assert.NotEqual(first.Ciphertext, second.Ciphertext);
        Assert.Equal(plaintext, paddedCipher.Decrypt(first.Ciphertext, first.IV));
        Assert.Equal(plaintext, paddedCipher.Decrypt(second.Ciphertext, second.IV));
    }

    [Fact]
    public void Cbc_RejectsInvalidBuffersBeforeWriting()
    {
        ISymmetricCipher cipher = CreateCipher(false);
        IBlockCipherMode mode = new CbcMode(cipher, new byte[8]);
        byte[] buffer = Convert.FromHexString("001122334455667788");
        byte[] original = (byte[])buffer.Clone();

        Assert.Throws<ArgumentException>("input", () => mode.EncryptBlocks(new byte[7], buffer));
        Assert.Throws<ArgumentException>("output", () => mode.DecryptBlocks(new byte[8], buffer));
        Assert.Throws<ArgumentException>("output", () => mode.EncryptBlocks(buffer.AsSpan(0, 8), buffer.AsSpan(1, 8)));
        Assert.Throws<ArgumentException>("output", () => mode.DecryptBlocks(buffer.AsSpan(0, 8), buffer.AsSpan(1, 8)));
        Assert.Equal(original, buffer);
    }

    private static ISymmetricCipher CreateCipher(bool useRc6)
    {
        byte[] key = new byte[16];
        return useRc6 ? new Rc6Cipher(key) : new MacGuffinCipher(key);
    }
}
