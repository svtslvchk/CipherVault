using CipherVault.Cryptography;
using CipherVault.Cryptography.Abstractions;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Algorithms.Rc6;
using CipherVault.Cryptography.Modes;

namespace CipherVault.Tests.Modes;

public sealed class EcbModeTests
{
    [Theory]
    [InlineData(true, 16)]
    [InlineData(false, 8)]
    public void Ecb_TransformsOneBlockLikeTheUnderlyingCipher(bool useRc6, int blockSize)
    {
        ISymmetricCipher cipher = CreateCipher(useRc6);
        IBlockCipherMode mode = new EcbMode(cipher);
        byte[] plaintext = new byte[blockSize];
        byte[] expected = new byte[blockSize];
        byte[] ciphertext = new byte[blockSize];
        byte[] recovered = new byte[blockSize];

        cipher.EncryptBlock(plaintext, expected);
        mode.EncryptBlocks(plaintext, ciphertext);
        mode.DecryptBlocks(expected, recovered);

        Assert.Equal(blockSize, mode.BlockSizeInBytes);
        Assert.Equal(expected, ciphertext);
        Assert.Equal(plaintext, recovered);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Ecb_EncryptsAndDecryptsSeveralBlocksIndependently(bool useRc6)
    {
        ISymmetricCipher cipher = CreateCipher(useRc6);
        IBlockCipherMode mode = new EcbMode(cipher);
        int blockSize = mode.BlockSizeInBytes;
        byte[] plaintext = Enumerable.Range(0, 3 * blockSize).Select(value => (byte)value).ToArray();
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] independentlyEncrypted = new byte[plaintext.Length];
        byte[] recovered = new byte[plaintext.Length];

        for (int offset = 0; offset < plaintext.Length; offset += blockSize)
        {
            cipher.EncryptBlock(plaintext.AsSpan(offset, blockSize), independentlyEncrypted.AsSpan(offset, blockSize));
        }

        mode.EncryptBlocks(plaintext, ciphertext);
        mode.DecryptBlocks(independentlyEncrypted, recovered);

        Assert.Equal(independentlyEncrypted, ciphertext);
        Assert.Equal(plaintext, recovered);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Ecb_ProducesEqualCiphertextBlocksForEqualPlaintextBlocks(bool useRc6)
    {
        IBlockCipherMode mode = new EcbMode(CreateCipher(useRc6));
        int blockSize = mode.BlockSizeInBytes;
        byte[] plaintext = new byte[2 * blockSize];
        byte[] ciphertext = new byte[plaintext.Length];
        Array.Fill(plaintext, (byte)0xA5);

        mode.EncryptBlocks(plaintext, ciphertext);

        Assert.Equal(ciphertext[..blockSize], ciphertext[blockSize..]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PaddedEcb_RoundTripsDataThatIsNotBlockAligned(bool useRc6)
    {
        IBlockCipherMode mode = new EcbMode(CreateCipher(useRc6));
        var paddedCipher = new PaddedBlockCipher(mode);
        byte[] plaintext = Enumerable.Range(0, mode.BlockSizeInBytes + 3).Select(value => (byte)value).ToArray();

        byte[] ciphertext = paddedCipher.Encrypt(plaintext);

        Assert.Equal(2 * mode.BlockSizeInBytes, ciphertext.Length);
        Assert.Equal(plaintext, paddedCipher.Decrypt(ciphertext));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void PaddedEcb_EncryptsEmptyPlaintextAsOnePaddingBlock(bool useRc6)
    {
        ISymmetricCipher cipher = CreateCipher(useRc6);
        var paddedCipher = new PaddedBlockCipher(new EcbMode(cipher));
        byte[] paddingBlock = new byte[cipher.BlockSizeInBytes];
        byte[] expected = new byte[paddingBlock.Length];
        Array.Fill(paddingBlock, (byte)paddingBlock.Length);
        cipher.EncryptBlock(paddingBlock, expected);

        byte[] ciphertext = paddedCipher.Encrypt([]);

        Assert.Equal(expected, ciphertext);
        Assert.Empty(paddedCipher.Decrypt(ciphertext));
        Assert.Throws<ArgumentException>("ciphertext", () => paddedCipher.Decrypt([]));
    }

    [Fact]
    public void Ecb_RejectsInvalidBuffersBeforeWriting()
    {
        IBlockCipherMode mode = new EcbMode(new MacGuffinCipher(new byte[16]));
        byte[] buffer = new byte[mode.BlockSizeInBytes * 2];
        Array.Fill(buffer, (byte)0xA5);
        byte[] original = (byte[])buffer.Clone();

        Assert.Throws<ArgumentException>("input", () => mode.EncryptBlocks(new byte[7], buffer));
        Assert.Throws<ArgumentException>("output", () => mode.DecryptBlocks(new byte[8], buffer));
        Assert.Throws<ArgumentException>("output", () => mode.EncryptBlocks(buffer.AsSpan(0, 8), buffer.AsSpan(1, 8)));
        Assert.Equal(original, buffer);
    }

    private static ISymmetricCipher CreateCipher(bool useRc6)
    {
        byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");
        return useRc6 ? new Rc6Cipher(key) : new MacGuffinCipher(key);
    }
}
