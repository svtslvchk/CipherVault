using CipherVault.Cryptography.Algorithms.MacGuffin;

namespace CipherVault.Tests.Algorithms.MacGuffin;

public sealed class MacGuffinKeyExpansionTests
{
    [Theory]
    [InlineData("00000000000000000000000000000000", (ushort)0x345F, (ushort)0x45A3, (ushort)0xEDA3)]
    [InlineData("000102030405060708090A0B0C0D0E0F", (ushort)0x1FA0, (ushort)0x2CCB, (ushort)0xE618)]
    [InlineData("FFEEDDCCBBAA99887766554433221100", (ushort)0x7DFB, (ushort)0xEFAE, (ushort)0xF7E0)]
    public void ExpandKey_MatchesReferenceAtTheStartMiddleAndEnd(
        string keyHex, ushort first, ushort middle, ushort last)
    {
        byte[] key = Convert.FromHexString(keyHex);

        ushort[] roundKeys = MacGuffinKeyExpansion.ExpandKey(key);

        Assert.Equal(96, roundKeys.Length);
        Assert.Equal(first, roundKeys[0]);
        Assert.Equal(middle, roundKeys[47]);
        Assert.Equal(last, roundKeys[95]);
    }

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
