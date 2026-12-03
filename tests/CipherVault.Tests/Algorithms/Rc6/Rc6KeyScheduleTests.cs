using CipherVault.Cryptography.Algorithms.Rc6;

namespace CipherVault.Tests.Algorithms.Rc6;

public sealed class Rc6KeyScheduleTests
{
    [Theory]
    [InlineData(16)]
    [InlineData(24)]
    [InlineData(32)]
    public void ExpandKey_Returns44DeterministicSubkeysWithoutChangingTheKey(int keyLength)
    {
        byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF102132435465768798A9BACBDCEDFE0F");
        ReadOnlySpan<byte> keySlice = key.AsSpan(0, keyLength);
        byte[] original = (byte[])key.Clone();

        uint[] first = Rc6KeySchedule.ExpandKey(keySlice);
        Assert.Equal(original, key);
        uint[] second = Rc6KeySchedule.ExpandKey(keySlice);
        Assert.Equal(original, key);

        Assert.Equal(44, first.Length);
        Assert.Equal(first, second);
        Assert.NotSame(first, second);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(20)]
    public void ExpandKey_RejectsUnsupportedKeyLengths(int keyLength)
    {
        byte[] key = new byte[keyLength];

        Assert.Throws<ArgumentException>("key", () => Rc6KeySchedule.ExpandKey(key));
    }

    [Fact]
    public void ExpandKey_MatchesIndependentlyCalculatedSubkeys()
    {
        byte[] key = Convert.FromHexString("00112233445566778899AABBCCDDEEFF");

        uint[] subkeys = Rc6KeySchedule.ExpandKey(key);

        Assert.Equal(0xF4FA2086u, subkeys[0]);
        Assert.Equal(0xB4044BA4u, subkeys[21]);
        Assert.Equal(0x416A259Au, subkeys[43]);
    }
}
