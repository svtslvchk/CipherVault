using System.Numerics;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class ModularArithmeticTests
{
    [Theory]
    [InlineData(0x0000000Au, 0x00000014u)]
    [InlineData(0x00000000u, 0xFFFFFFFFu)]
    [InlineData(0xFFFFFFFFu, 0xFFFFFFFFu)]
    public void Operations_MatchBigIntegerModuloTwoToThe32(uint left, uint right)
    {
        BigInteger a = left;
        BigInteger b = right;
        uint sum = ModularArithmetic.Add(left, right);
        uint difference = ModularArithmetic.Subtract(left, right);

        Assert.Equal(ReduceToWord(a + b), sum);
        Assert.Equal(ReduceToWord(a - b), difference);
        Assert.Equal(ReduceToWord(a * b), ModularArithmetic.Multiply(left, right));
        Assert.Equal(left, ModularArithmetic.Subtract(sum, right));
        Assert.Equal(left, ModularArithmetic.Add(difference, right));
    }

    [Fact]
    public void AdditionAndMultiplication_SatisfyRingIdentities()
    {
        const uint a = 0xFFFFFFFFu;
        const uint b = 0x80000000u;
        const uint c = 0x00000003u;
        uint abSum = ModularArithmetic.Add(a, b);
        uint bcSum = ModularArithmetic.Add(b, c);
        uint abProduct = ModularArithmetic.Multiply(a, b);
        uint bcProduct = ModularArithmetic.Multiply(b, c);

        Assert.Equal(abSum, ModularArithmetic.Add(b, a));
        Assert.Equal(ModularArithmetic.Add(abSum, c), ModularArithmetic.Add(a, bcSum));
        Assert.Equal(a, ModularArithmetic.Add(a, 0u));
        Assert.Equal(0u, ModularArithmetic.Add(a, ModularArithmetic.Subtract(0u, a)));

        Assert.Equal(abProduct, ModularArithmetic.Multiply(b, a));
        Assert.Equal(ModularArithmetic.Multiply(abProduct, c), ModularArithmetic.Multiply(a, bcProduct));
        Assert.Equal(a, ModularArithmetic.Multiply(a, 1u));
        Assert.Equal(
            ModularArithmetic.Multiply(a, bcSum),
            ModularArithmetic.Add(abProduct, ModularArithmetic.Multiply(a, c)));
    }

    private static uint ReduceToWord(BigInteger value)
    {
        BigInteger modulus = BigInteger.One << 32;
        BigInteger remainder = value % modulus;

        return (uint)(remainder.Sign < 0 ? remainder + modulus : remainder);
    }
}
