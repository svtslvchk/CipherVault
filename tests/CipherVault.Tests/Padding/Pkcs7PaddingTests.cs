using CipherVault.Cryptography.Padding;

namespace CipherVault.Tests.Padding;

public sealed class Pkcs7PaddingTests
{
    [Theory]
    [InlineData(8, "010203", "0102030505050505")]
    [InlineData(16, "0102030405060708090A0B0C0D0E0F10", "0102030405060708090A0B0C0D0E0F1010101010101010101010101010101010")]
    [InlineData(8, "000102030405060708090A0B0C0D0E0F", "000102030405060708090A0B0C0D0E0F0808080808080808")]
    [InlineData(16, "", "10101010101010101010101010101010")]
    public void PadAndUnpad_MatchExpectedBytes(int blockSize, string dataHex, string paddedHex)
    {
        byte[] data = Convert.FromHexString(dataHex);
        byte[] expected = Convert.FromHexString(paddedHex);

        byte[] padded = Pkcs7Padding.Pad(data, blockSize);

        Assert.Equal(expected, padded);
        Assert.Equal(data, Pkcs7Padding.Unpad(padded, blockSize));
    }

    [Fact]
    public void PadAndUnpad_SupportTheLargestBlockSize()
    {
        byte[] padded = Pkcs7Padding.Pad([], 255);

        Assert.Equal(255, padded.Length);
        Assert.All(padded, value => Assert.Equal(byte.MaxValue, value));
        Assert.Empty(Pkcs7Padding.Unpad(padded, 255));
    }

    [Fact]
    public void Unpad_RejectsMalformedPadding()
    {
        Assert.Throws<ArgumentException>("data", () => Pkcs7Padding.Unpad([], 8));
        Assert.Throws<ArgumentException>("data", () => Pkcs7Padding.Unpad([0x01], 8));
        Assert.Throws<ArgumentException>("data", () => Pkcs7Padding.Unpad([1, 2, 3, 4, 5, 6, 7, 0], 8));
        Assert.Throws<ArgumentException>("data", () => Pkcs7Padding.Unpad([1, 2, 3, 4, 5, 6, 7, 9], 8));
        Assert.Throws<ArgumentException>("data", () => Pkcs7Padding.Unpad([1, 2, 3, 4, 5, 3, 4, 4], 8));
    }

    [Fact]
    public void PadAndUnpad_RejectInvalidBlockSizes()
    {
        foreach (int blockSize in new[] { -1, 0, 1, 256 })
        {
            Assert.Throws<ArgumentOutOfRangeException>("blockSize", () => Pkcs7Padding.Pad([], blockSize));
            Assert.Throws<ArgumentOutOfRangeException>("blockSize", () => Pkcs7Padding.Unpad([], blockSize));
        }
    }
}
