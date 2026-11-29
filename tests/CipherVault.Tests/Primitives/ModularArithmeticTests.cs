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
    public void Subtract_AfterAdd_RestoresOriginalValue(uint left, uint right)
    {
        uint sum = ModularArithmetic.Add(left, right);

        Assert.Equal(left, ModularArithmetic.Subtract(sum, right));
    }
}
