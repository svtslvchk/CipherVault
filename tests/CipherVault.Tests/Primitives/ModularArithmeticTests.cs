using System.Numerics;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class ModularArithmeticTests
{
    [Theory]
    [InlineData(0u, 0u, 0u)]
    [InlineData(10u, 20u, 30u)]
    [InlineData(uint.MaxValue, 1u, 0u)]
    [InlineData(uint.MaxValue, uint.MaxValue, 0xFFFFFFFEu)]
    public void Add_ReturnsWrappedSum(uint left, uint right, uint expected)
    {
        Assert.Equal(expected, ModularArithmetic.Add(left, right));
    }

    [Theory]
    [InlineData(10u, 3u, 7u)]
    [InlineData(0u, 1u, uint.MaxValue)]
    [InlineData(1u, 2u, uint.MaxValue)]
    [InlineData(uint.MaxValue, uint.MaxValue, 0u)]
    public void Subtract_ReturnsWrappedDifference(uint left, uint right, uint expected)
    {
        Assert.Equal(expected, ModularArithmetic.Subtract(left, right));
    }

    [Theory]
    [InlineData(0u, uint.MaxValue, 0u)]
    [InlineData(10u, 20u, 200u)]
    [InlineData(0x80000000u, 2u, 0u)]
    [InlineData(0xFFFFFFFFu, 2u, 0xFFFFFFFEu)]
    [InlineData(uint.MaxValue, uint.MaxValue, 1u)]
    public void Multiply_ReturnsWrappedProduct(uint left, uint right, uint expected)
    {
        Assert.Equal(expected, ModularArithmetic.Multiply(left, right));
    }

    [Theory]
    [InlineData(10u, 20u)]
    [InlineData(uint.MaxValue, 1u)]
    [InlineData(0x80000001u, 0xFFFFFFFFu)]
    public void AddAndSubtract_InEitherOrder_RestoreOriginalValue(uint left, uint right)
    {
        uint sum = ModularArithmetic.Add(left, right);
        uint difference = ModularArithmetic.Subtract(left, right);

        Assert.Equal(left, ModularArithmetic.Subtract(sum, right));
        Assert.Equal(left, ModularArithmetic.Add(difference, right));
    }

    [Theory]
    [InlineData(0x00000000u, 0xFFFFFFFFu)]
    [InlineData(0xFFFFFFFFu, 0x00000000u)]
    [InlineData(0xFFFFFFFFu, 0xFFFFFFFFu)]
    [InlineData(0xFFFFFFFFu, 0x00000001u)]
    [InlineData(0x80000000u, 0x00000002u)]
    [InlineData(0x12345678u, 0xDEADBEEFu)]
    public void Operations_MatchBigIntegerModuloTwoToThe32(uint left, uint right)
    {
        BigInteger wideLeft = left;
        BigInteger wideRight = right;

        Assert.Equal(ReduceToWord(wideLeft + wideRight), ModularArithmetic.Add(left, right));
        Assert.Equal(ReduceToWord(wideLeft - wideRight), ModularArithmetic.Subtract(left, right));
        Assert.Equal(ReduceToWord(wideLeft * wideRight), ModularArithmetic.Multiply(left, right));
    }

    [Theory]
    [InlineData(0x00000000u, 0x00000000u, 0x00000000u)]
    [InlineData(0xFFFFFFFFu, 0x00000001u, 0x80000000u)]
    [InlineData(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu)]
    [InlineData(0x80000000u, 0x7FFFFFFFu, 0x00000002u)]
    [InlineData(0x12345678u, 0xDEADBEEFu, 0x55555555u)]
    public void Operations_SatisfyRingIdentities(uint a, uint b, uint c)
    {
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
