using System.Security.Cryptography;
using CipherVault.Cryptography;
using CipherVault.Cryptography.Algorithms.MacGuffin;
using CipherVault.Cryptography.Modes;
using CipherVault.Cryptography.Padding;

namespace CipherVault.Tests.Padding;

public sealed class BlockPaddingTests
{
    [Theory]
    [InlineData(PaddingMode.Zeros, "0102000000000000")]
    [InlineData(PaddingMode.ANSIX923, "0102000000000005")]
    public void Pad_MatchesExpectedBytesAndPreservesTrailingPlaintextZeros(PaddingMode mode, string expectedHex)
    {
        byte[] data = [1, 2, 0];
        byte[] padded = BlockPadding.Pad(data, 8, mode);

        Assert.Equal(Convert.FromHexString(expectedHex), padded);
        Assert.Equal(data, BlockPadding.Unpad(padded, 8, mode, data.Length));
    }

    [Theory]
    [InlineData(PaddingMode.Zeros, 0, 0)]
    [InlineData(PaddingMode.Zeros, 8, 8)]
    [InlineData(PaddingMode.ANSIX923, 0, 8)]
    [InlineData(PaddingMode.ANSIX923, 8, 16)]
    [InlineData(PaddingMode.ISO10126, 0, 8)]
    [InlineData(PaddingMode.ISO10126, 8, 16)]
    public void Pad_UsesTheRequiredLengthForEmptyAndAlignedData(PaddingMode mode, int length, int paddedLength)
    {
        byte[] data = new byte[length];
        byte[] padded = BlockPadding.Pad(data, 8, mode);
        Assert.Equal(paddedLength, padded.Length);
        Assert.Equal(data, BlockPadding.Unpad(padded, 8, mode, mode == PaddingMode.Zeros ? length : null));
    }

    [Fact]
    public void Iso10126_UnpadsArbitraryFillerAndValidatesTheTrailingLength()
    {
        byte[] sample = [1, 2, 3, 0xA3, 0xEF, 0x2F, 0x00, 5];
        Assert.Equal(new byte[] { 1, 2, 3 }, BlockPadding.Unpad(sample, 8, PaddingMode.ISO10126));
        sample[^1] = 9;
        Assert.Throws<ArgumentException>("data", () => BlockPadding.Unpad(sample, 8, PaddingMode.ISO10126));
    }

    [Fact]
    public void Unpad_RejectsInvalidLengthsAndNonzeroFillerInZeroBasedSchemes()
    {
        byte[] sample = [1, 2, 3, 0, 1, 0, 0, 4];
        Assert.Throws<ArgumentException>("data", () => BlockPadding.Unpad(sample, 8, PaddingMode.ANSIX923));
        Assert.Throws<ArgumentException>("data", () => BlockPadding.Unpad(sample, 8, PaddingMode.Zeros, 3));
        Assert.Throws<ArgumentNullException>("originalLength", () => BlockPadding.Unpad(sample, 8, PaddingMode.Zeros));
        Assert.Throws<ArgumentOutOfRangeException>("originalLength", () => BlockPadding.Unpad(sample, 8, PaddingMode.Zeros, 0));
        Assert.Throws<ArgumentOutOfRangeException>("blockSize", () => BlockPadding.Pad(sample, 256, PaddingMode.ISO10126));
        Assert.Throws<ArgumentOutOfRangeException>("mode", () => BlockPadding.Pad(sample, 8, PaddingMode.None));
    }

    [Fact]
    public void PaddedBlockCipher_UsesOriginalLengthToRecoverZerosAndEmptyMessages()
    {
        var cipher = new PaddedBlockCipher(new MacGuffinCipher(new byte[16]), BlockCipherMode.Ecb, PaddingMode.Zeros);
        byte[] data = [1, 2, 0, 0];
        byte[] encrypted = cipher.Encrypt(data);

        Assert.Equal(data, cipher.Decrypt(encrypted, data.Length));
        Assert.Throws<ArgumentNullException>("originalLength", () => cipher.Decrypt(encrypted));
        Assert.Empty(cipher.Decrypt(cipher.Encrypt([]), 0));
    }
}
