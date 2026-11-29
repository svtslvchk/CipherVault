using System.Numerics;
using CipherVault.Cryptography.Primitives;

namespace CipherVault.Tests.Primitives;

public sealed class BitPrimitivesTests
{
    [Theory]
    [InlineData(0, 0x00000000u)]
    [InlineData(1, 0x00000001u)]
    [InlineData(8, 0x000000FFu)]
    [InlineData(16, 0x0000FFFFu)]
    [InlineData(31, 0x7FFFFFFFu)]
    [InlineData(32, 0xFFFFFFFFu)]
    public void CreateMask_ReturnsRequestedNumberOfLowBits(int count, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.CreateMask(count));
    }

    [Theory]
    [InlineData(0x00000001u, 0, 1u)]
    [InlineData(0x80000000u, 0, 0u)]
    [InlineData(0x80000000u, 31, 1u)]
    [InlineData(0x00000001u, 31, 0u)]
    public void GetBit_ReturnsBitAtIndex(uint value, int index, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.GetBit(value, index));
    }

    [Theory]
    [InlineData(0, 32, 0xDEADBEEFu)]
    [InlineData(8, 8, 0xBEu)]
    [InlineData(28, 4, 0xDu)]
    [InlineData(0, 0, 0u)]
    [InlineData(32, 0, 0u)]
    public void ExtractBits_ReturnsRequestedRange(int offset, int count, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.ExtractBits(0xDEADBEEFu, offset, count));
    }

    [Theory]
    [InlineData(0, 0x12345679u)]
    [InlineData(31, 0x92345678u)]
    public void SetBit_SetsOnlyTheRequestedBit(int index, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.SetBit(0x12345678u, index));
    }

    [Theory]
    [InlineData(0, 0x92345678u)]
    [InlineData(31, 0x12345679u)]
    public void ClearBit_ClearsOnlyTheRequestedBit(int index, uint expected)
    {
        Assert.Equal(expected, BitPrimitives.ClearBit(0x92345679u, index));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(33)]
    [InlineData(int.MinValue)]
    [InlineData(int.MaxValue)]
    public void CreateMask_ThrowsForInvalidCount(int count)
    {
        Assert.Throws<ArgumentOutOfRangeException>("count", () => BitPrimitives.CreateMask(count));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(32)]
    [InlineData(int.MinValue)]
    [InlineData(int.MaxValue)]
    public void SingleBitMethods_ThrowForInvalidIndex(int index)
    {
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.GetBit(0u, index));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.SetBit(0u, index));
        Assert.Throws<ArgumentOutOfRangeException>("index", () => BitPrimitives.ClearBit(0u, index));
    }

    [Theory]
    [InlineData(-1, 0, "offset")]
    [InlineData(33, 0, "offset")]
    [InlineData(int.MinValue, 0, "offset")]
    [InlineData(0, -1, "count")]
    [InlineData(1, 32, "count")]
    [InlineData(32, 1, "count")]
    [InlineData(31, int.MaxValue, "count")]
    [InlineData(int.MaxValue, 1, "offset")]
    [InlineData(32, int.MinValue, "count")]
    public void ExtractBits_ThrowsForInvalidRange(int offset, int count, string parameterName)
    {
        Assert.Throws<ArgumentOutOfRangeException>(
            parameterName,
            () => BitPrimitives.ExtractBits(0u, offset, count));
    }

    [Fact]
    public void CreateMask_CoversEveryLengthWithOnlyLowBitsSet()
    {
        for (int count = 0; count <= 32; count++)
        {
            uint mask = BitPrimitives.CreateMask(count);

            Assert.Equal(count, BitOperations.PopCount(mask));
            Assert.Equal(32 - count, BitOperations.LeadingZeroCount(mask));
        }
    }

    [Theory]
    [InlineData(0x00000000u)]
    [InlineData(0xFFFFFFFFu)]
    [InlineData(0x80000001u)]
    [InlineData(0xAAAAAAAAu)]
    [InlineData(0xDEADBEEFu)]
    public void SingleBitMethods_MatchArithmeticAtEveryIndex(uint value)
    {
        for (int index = 0; index < 32; index++)
        {
            ulong weight = 1UL << index;
            uint expectedBit = (uint)(value / weight % 2);
            uint set = BitPrimitives.SetBit(value, index);
            uint cleared = BitPrimitives.ClearBit(value, index);

            Assert.Equal(expectedBit, BitPrimitives.GetBit(value, index));
            Assert.Equal(value + (1u - expectedBit) * weight, (ulong)set);
            Assert.Equal(value - expectedBit * weight, (ulong)cleared);
            Assert.Equal(set, BitPrimitives.SetBit(set, index));
            Assert.Equal(cleared, BitPrimitives.ClearBit(cleared, index));
        }
    }

    [Theory]
    [InlineData(0x00000000u)]
    [InlineData(0xFFFFFFFFu)]
    [InlineData(0x80000001u)]
    [InlineData(0xAAAAAAAAu)]
    [InlineData(0xDEADBEEFu)]
    public void ExtractBits_MatchesArithmeticForEveryValidRange(uint value)
    {
        for (int offset = 0; offset <= 32; offset++)
        {
            ulong shifted = value / (1UL << offset);
            for (int count = 0; count <= 32 - offset; count++)
            {
                uint expected = (uint)(shifted % (1UL << count));

                Assert.Equal(expected, BitPrimitives.ExtractBits(value, offset, count));
            }
        }
    }
}
