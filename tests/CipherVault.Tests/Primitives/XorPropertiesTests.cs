using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class XorPropertiesTests
{
    [Fact]
    public void Xor_SatisfiesBinaryVectorIdentities()
    {
        const uint a = 0x12345678u;
        const uint b = 0xAAAAAAAAu;
        const uint c = 0xDEADBEEFu;
        uint ab = a ^ b;
        uint bc = b ^ c;

        Assert.Equal(b ^ a, ab);
        Assert.Equal(ab ^ c, a ^ bc);
        Assert.Equal(a, a ^ 0u);
        Assert.Equal(0u, a ^ a);
        Assert.Equal(a, ab ^ b);
        Assert.Equal(bc, ab ^ (a ^ c));
        Assert.Equal((a & b) ^ (a & c), a & bc);
        Assert.Equal(~a, a ^ uint.MaxValue);
    }

    [Theory]
    [InlineData(0x00000007u, 0x00000001u, 0x00000006u, 0x00000008u)]
    [InlineData(0xFFFFFFFFu, 0x00000001u, 0xFFFFFFFEu, 0x00000000u)]
    [InlineData(0x000000F0u, 0x0000000Fu, 0x000000FFu, 0x000000FFu)]
    public void XorAndModularAddition_HaveDistinctCarryBehavior(uint left, uint right, uint xor, uint sum)
    {
        Assert.Equal(xor, left ^ right);
        Assert.Equal(sum, ModularArithmetic.Add(left, right));
    }
}
