using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinKeyExpansionTests
{
    [Fact]
    public void ExpandKey_IsDeterministicAndPreservesTheSecretKey()
    {
        byte[] key = Convert.FromHexString("0123456789ABCDEF1032547698BADCFE");
        byte[] original = (byte[])key.Clone();

        ushort[] first = MacGuffinKeyExpansion.ExpandKey(key);
        Assert.Equal(original, key);
        ushort[] second = MacGuffinKeyExpansion.ExpandKey(key);

        Assert.Equal(original, key);
        Assert.Equal(first, second);
        Assert.NotSame(first, second);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(15)]
    [InlineData(17)]
    public void ExpandKey_RejectsInvalidKeyLength(int keyLength)
    {
        byte[] key = new byte[keyLength];

        Assert.Throws<ArgumentException>("key", () => MacGuffinKeyExpansion.ExpandKey(key));
    }
}
